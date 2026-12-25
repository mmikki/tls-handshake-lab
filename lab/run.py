"""Run one handshake between the lab's client and server, and keep what both
said as one timeline (RUN-1 to RUN-4).

    python3 lab/run.py                                    # api.example, hello/2
    python3 lab/run.py --sni shop.example --alpn hello/1
    python3 lab/run.py --hosts www.my.example --sni www.my.example
    python3 lab/run.py --sni other.example                # a name nobody serves
    python3 lab/run.py --tls 1.2
    python3 lab/run.py --broken missing-intermediate
    python3 lab/run.py --key rsa2048 --intermediates 2 --names wildcard
    python3 lab/run.py --sni none                         # the client doesn't say which host it wants
    python3 lab/run.py --broken wrong-name --checks no-name
    python3 lab/run.py --psk same                         # a key that both have, and no certificates
    python3 lab/run.py --psk same --fresh none --leak later  # it leaks, and someone has recorded the connection
    python3 lab/run.py --psk same --leak between          # someone in between has the key too
    python3 lab/run.py --stolen between                   # someone in between has the key of the server's certificate
    python3 lab/run.py --stolen-ca root                   # someone in between has the root's key, and makes one
    python3 lab/run.py --client-auth required --client-cert good --stolen-client posing  # someone has the client's
    python3 lab/run.py --tls 1.2 --resume id              # the server remembers the session, without a ticket
    python3 lab/run.py --setup my-setup.json              # a saved one; other options change it

Each run gets its own directory under runs/, with its certificates and keys, the
sequence diagram (handshake.html), events.jsonl, and capture.pcapng for
Wireshark. The keys are made for the
run and never used again (SEC-2).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import json
import os
import secrets
import subprocess
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import IO

from certificates import BROKEN, Certificates
from compare import worked
from messages import PEERS, messages
from report import write_report
from scenario import (
    ALONE_SUITES,
    AUTHORITIES,
    CHOICES,
    DEVICE,
    GROUPS,
    NO_ALPN,
    NO_SNI,
    PSK_SUITES,
    SUITES,
    agreed,
    checked,
    dump,
    load,
    wanted,
)
from wireshark import CAPTURE, sent, write_capture

ROOT = Path(__file__).parents[1]
# The tests keep their runs elsewhere, so that they can delete them.
RUNS = Path(os.environ.get("LAB_RUNS") or ROOT / "runs")
# scripts/try-mbedtls.sh has one of its own, with another Mbed TLS.
IMAGE = os.environ.get("LAB_IMAGE") or "tls-handshake-lab-unsafe"
PORT, BETWEEN = "4433", "4434"  # the server's, and that of an attacker in between
TIMEOUT = 20
# On every container of the lab's. A run that is killed can't remove its own, so a later one does, when they
# are older than any run gets: another run may be going on.
LABEL, LEFT_OVER = "tls-handshake-lab", "10m"
CLEARED = {"next": 0.0}  # when a run looks for them again: not each time, as every command to Podman takes a while
# What the server does with early data, as its program takes it.
EARLY_DATA = {"": "no", "yes": "take", "refused": "refuse", "replayed": "replay", "once": "replay-once",
              "late": "replay"}  # fmt: skip
LATE = 7  # seconds: Mbed TLS takes a ticket whose age is up to 6 seconds off (MBEDTLS_SSL_TLS1_3_TICKET_AGE_TOLERANCE)
JUST_AFTER = 1e-6  # seconds
# Podman's own timer rounds to whole seconds, and can end up to a quarter of a second early.
EARLY = 0.3


def closed(network: str) -> list[str]:
    """How every container of a run starts (SEC-4)."""
    # Never pulled: a run needs no network (QUA-2), and uses only the image that was built here.
    # No log: Podman's own can be the system's, and what the programs print has keys and secrets in it (SEC-2).
    return ["podman", "run", "--pull", "never", "--init", "--timeout", str(TIMEOUT), "--network", network, "--label", LABEL,
            "--cap-drop", "all", "--security-opt", "no-new-privileges", "--read-only", "--log-driver", "none"]  # fmt: skip


def container(name: str, network: str, certs: Path, *command: str) -> list[str]:
    return [*closed(network), "--name", name, "--volume", f"{certs}:/certs:ro,Z", IMAGE, *command]


def clear_left_over() -> None:
    """Removes the stopped containers of earlier runs that were killed or interrupted (RUN-3).
    A server's goes only after those that use its network, so in a second turn."""
    if time.monotonic() < CLEARED["next"]:
        return
    CLEARED["next"] = time.monotonic() + 600
    for _ in range(2):
        gone = subprocess.run(["podman", "container", "prune", "--force", "--filter", f"label={LABEL}", "--filter", f"until={LEFT_OVER}"],
                              check=False, capture_output=True)  # fmt: skip
        if not gone.stdout.strip():
            break


def make_certificates(directory: Path, wanted: Certificates) -> None:
    """Writes a run's certificates and keys, made in a container of their own
    (RUN-6). They come on its standard output, so it can write nowhere."""
    command = [*closed("none"), "--rm", "--interactive",
               IMAGE, "python3", "/lab/make_certificates.py"]  # fmt: skip
    made = subprocess.run(command, input=json.dumps(asdict(wanted)), capture_output=True, text=True, check=False)
    if made.returncode != 0:
        raise OSError(f"The certificates couldn't be made. {made.stderr.strip()}")
    for name, text in json.loads(made.stdout).items():
        path = directory / name
        path.write_text(text)
        path.chmod(0o644)  # the containers' own user reads it, the keys too: they are thrown away


def numbers(ciphers: str, groups: str, psk: str, fresh: str) -> tuple[str, str]:
    """A side's cipher suites and groups, as its program takes them."""
    ids = [GROUPS[g] for g in groups.split(",") if g]
    suites = SUITES.get(ciphers, ())
    if psk:  # Mbed TLS's own list would let the server choose one with certificates
        known = ALONE_SUITES if fresh else PSK_SUITES
        suites = known[ciphers] if ciphers else [suite for kind in known.values() for suite in kind]
    return tuple(",".join(map(str, found)) or "-" for found in (suites, ids))


def first_flight(timeline: list[dict], number: int) -> list[bytes]:
    """The records that the client sent on a connection before the server had answered."""
    connections, found = sent(timeline), []
    for _, program, data in connections[number - 1] if len(connections) >= number else []:
        if program != "client":
            break
        found.append(data)
    return found


def make_psks(directory: Path, psk: str) -> None:
    """Writes the key that each side has beforehand, and the identity it is for."""
    key = secrets.token_hex(32)
    (directory / "client.psk").write_text(f"device-1:{key}\n")
    identity = "device-2" if psk == "unknown" else "device-1"
    (directory / "server.psk").write_text(f"{identity}:{key if psk == 'same' else secrets.token_hex(32)}\n")


def replay(name: str, server: str, records: list[bytes], wait: int, log: Path) -> None:
    """Someone on the path sends the client's records again (LES-8). It gets
    nothing but them: no key, no certificate, not even the run's directory.
    They may `wait` first, for some seconds."""
    with open(log, "w") as out:
        subprocess.run(
            [*closed(f"container:{server}"), "--interactive", "--name", name, IMAGE,
             "python3", "/lab/attacker.py", "localhost", PORT, str(wait)],
            input="".join(record.hex() + "\n" for record in records), text=True, stderr=out, check=False, timeout=2 * TIMEOUT,
        )  # fmt: skip


def listen(name: str, records: list[tuple[float, str, bytes]], got: dict[str, str], log: Path) -> None:
    """Someone who recorded the connection `got` a key, and tries to read it
    (LES-9, LES-12). They get nothing else, and have no network."""
    given = got | {"records": [(program, data.hex()) for _, program, data in records]}
    with open(log, "w") as out:
        subprocess.run([*closed("none"), "--rm", "--interactive", "--name", name, IMAGE, "python3", "/lab/eavesdropper.py"],
                       input=json.dumps(given), text=True, stderr=out, check=False, timeout=2 * TIMEOUT)  # fmt: skip


def leak(directory: Path, *files: str) -> Path:
    """What someone has who got a key (LES-9, LES-12): of the run's files, these and no other."""
    leaked = directory / "leaked"
    leaked.mkdir()
    for name in files:
        (leaked / name).write_text((directory / "certs" / name).read_text())
    return leaked


def forge(name: str, certs: Path, shown: str, out: IO) -> dict[str, str]:
    """Someone with a CA's stolen key makes a certificate like the one that `shown` has (LES-14). They
    get the CA's certificate and key, and what the server shows anyone, and have no network."""
    given = {
        "issuers": (certs / "stolen-ca.crt").read_text(),
        "key": (certs / "stolen-ca.key").read_text(),
        "shown": (certs / f"{shown}.crt").read_text(),
    }
    made = subprocess.run([*closed("none"), "--rm", "--interactive", "--name", name, IMAGE, "python3", "/lab/forger.py"],
                          input=json.dumps(given), text=True, stdout=subprocess.PIPE, stderr=out, check=True, timeout=2 * TIMEOUT)  # fmt: skip
    return json.loads(made.stdout)


def pose(name: str, server: str, files: Path, arguments: list[str], log: Path) -> None:
    """They connect as the client, with the lab's own client and `files`, what they got."""
    with open(log, "w") as out:
        subprocess.run(container(name, f"container:{server}", files, "lab-client", "localhost", PORT, *arguments),
                       stderr=out, check=False, timeout=2 * TIMEOUT)  # fmt: skip


def wait_for(path: Path, text: str, process: subprocess.Popen) -> None:
    deadline = time.monotonic() + TIMEOUT
    while text not in path.read_text() and process.poll() is None and time.monotonic() < deadline:
        time.sleep(0.02)


def events(program: str, log: Path) -> list[dict]:
    found = []
    for line in log.read_text().splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            event = {"event": "lab.text", "text": line.rstrip()}
        found.append({"program": program, **event})
    return found


def stopped(name: str, asked: float) -> float | None:
    """When Podman stopped a container for taking too long, or None if it ended
    by itself: Podman's exit status doesn't tell. `asked` is when the lab asked
    for it. Podman's own start can be late, and the time from it too short."""
    form = "{{.State.FinishedAt.UnixMilli}}"
    found = subprocess.run(["podman", "inspect", "--format", form, name], check=False, capture_output=True, text=True)
    if found.returncode != 0:
        return None  # it was never made
    ended = int(found.stdout) / 1000 - (time.time() - time.monotonic())  # by the programs' clock
    return ended if ended - asked >= TIMEOUT - EARLY else None


def silent(program: str, log: Path) -> bool:
    """Whether a program ended without a word of how. One that said it had only its connection left to close."""
    return not {e["event"] for e in events(program, log)} & {"lab.done", "lab.failed"}


def overlooked(timeline: list[dict], depth: int) -> list[dict]:
    """That the certificate at `depth` was revoked, and the client accepted it without a list: only
    the lab can tell. A client that checks nothing says so itself."""
    done = {e["event"] for e in timeline if e["program"] == "client"}
    accepted = [e for e in timeline if (e["program"], e["event"]) == ("client", "cert.checked") and e["depth"] == depth]
    if "tls.connected" not in done:  # it refused the certificate for another reason
        return []
    return [
        {
            "program": "client",
            "t": e["t"] + JUST_AFTER,
            "event": "cert.unchecked",
            "skipped": "revocation",
            "subject": e["subject"],
        }
        for e in accepted
    ]


def got_the_client_s(timeline: list[dict], subject: str) -> list[dict]:
    """That the attacker has the client's certificate and key: they run an ordinary client, which doesn't
    tell. They got them once the client had been served, and before anyone could revoke anything."""
    if not any(e["program"] == "attacker" for e in timeline):
        return []
    return [
        {"program": "attacker", "t": e["t"] + JUST_AFTER, "event": "lab.stolen", "whose": "client", "subject": f"CN={subject}"}
        for e in timeline
        if (e["program"], e["event"]) == ("server", "lab.reconnect")
    ]  # fmt: skip


def run(given: dict[str, str]) -> tuple[Path, list[dict]]:
    """Runs a setup, and returns the run's directory and events. Whoever asks,
    the setup is checked here, before anything reaches a container (SEC-3)."""
    setup = checked(given)
    clear_left_over()
    tls, served = agreed(setup), setup["hosts"].split(",")
    ident = f"{datetime.datetime.now():%Y%m%d-%H%M%S}-{secrets.token_hex(4)}"
    directory = RUNS / ident
    certs = directory / "certs"
    certs.mkdir(parents=True)
    (directory / "setup.json").write_text(dump(setup))
    make_certificates(certs, Certificates(
        setup["key"], setup["ca_key"], int(setup["intermediates"]), setup["names"], setup["broken"] or None,
        setup["client_cert"] or None, setup["trusts"], setup["server_trusts"],
        tuple(served), setup["subject"], setup["valid_from"], setup["valid_until"],
        **{name: setup[name] for name in (*AUTHORITIES, *DEVICE, "usage", "key_usage")
           if name not in ("ca_key", "intermediates")},
        lists=setup["lists"], stolen_ca=setup["stolen_ca"], client_revoked=setup["stolen_client"] == "revoked",
    ))  # fmt: skip
    if setup["psk"]:
        make_psks(certs, setup["psk"])
    server_name, client_name, attacker_name = (f"lab-{ident}-{p}" for p in ("server", "client", "attacker"))
    # The server has no network but its own loopback, and the client joins it:
    # there is no route outside to close (SEC-1).
    # Each program's output goes to a file: at Mbed TLS's full debug level it
    # is more than a pipe holds, and a program that waits on a full pipe hangs.
    logs = {name: directory / f"{name}.log" for name in ("server", "client", "attacker")}
    own = ("/certs/device.crt", "/certs/device.key") if setup["client_cert"] else ("-", "-")
    host = wanted(setup)
    ca = "-" if setup["checks"] == "nothing" else "/certs/ca.crt"
    lists = "/certs/ca.crl" if setup["lists"] else "-"
    names = ("-" if setup["sni"] == NO_SNI else host, "-" if setup["checks"] else host)  # said, and checked
    offered = "" if setup["alpn"] == NO_ALPN else setup["alpn"]
    hosts = [part for h in served for part in (h, f"/certs/{h}.crt", f"/certs/{h}.key")]
    # Of the server's certificates, the one that it shows this client.
    shown = host if setup["sni"] != NO_SNI and host in served else served[0]
    between = "between" in (setup["leak"], setup["stolen"]) or bool(setup["stolen_ca"])
    posing = setup["leak"] == "posing" or bool(setup["stolen_client"])
    fresh = "without" if setup["fresh"] else "with"
    of_the_server = [setup["server_tls"], setup["server_alpn"],
                     *numbers(setup["server_ciphers"], setup["server_groups"], setup["psk"], setup["fresh"])]  # fmt: skip
    of_the_client = [offered, *numbers(setup["ciphers"], setup["groups"], setup["psk"], setup["fresh"])]
    server, attacker, late = None, None, {}
    try:
        with (
            open(logs["server"], "w") as server_log,
            open(logs["client"], "w") as client_log,
            open(logs["attacker"], "w") if between or setup["path"] else contextlib.nullcontext() as attacker_log,
        ):
            asked = {"server": time.monotonic()}
            server = subprocess.Popen(
                container(
                    server_name,
                    "none",
                    certs,
                    "lab-server",
                    PORT,
                    *of_the_server,
                    setup["client_auth"] or "no",
                    "/certs/devices.crt",
                    {"": "none", "yes": "keep", "lost": "lose", "id": "remember", "id-lost": "forget"}[setup["resume"]]
                    if not posing
                    else "again",
                    "ignore" if setup["broken"] == "wrong-usage-sent" else "mind",
                    "/certs/server.psk" if setup["psk"] else "-",
                    fresh,
                    setup["no_alpn"] or "take",
                    EARLY_DATA[setup["early"]],
                    "/certs/devices.crl" if setup["stolen_client"] == "revoked" else "-",
                    *hosts,
                ),
                stderr=server_log,
            )
            wait_for(logs["server"], '"lab.listening"', server)
            if between:
                if setup["stolen_ca"]:
                    made = forge(f"{attacker_name}-forger", certs, shown, attacker_log)
                    theirs = leak(directory)
                    for name, text in (("made.crt", made["certificate"]), ("made.key", made["key"])):
                        (theirs / name).write_text(text)
                    keys = ["-", fresh, "/certs/made.crt", "/certs/made.key", "made"]
                elif setup["stolen"]:
                    theirs = leak(directory, f"{shown}.crt", f"{shown}.key")
                    keys = ["-", fresh, f"/certs/{shown}.crt", f"/certs/{shown}.key", "server"]
                else:
                    theirs, keys = leak(directory, "client.psk"), ["/certs/client.psk", fresh, "-", "-", "-"]
                # They take what the server takes, and offer it what the client offers: both are easy to find out.
                asked["attacker"] = time.monotonic()
                attacker = subprocess.Popen(
                    container(attacker_name, f"container:{server_name}", theirs, "lab-between", BETWEEN, *of_the_server,
                              "localhost", PORT, setup["tls"], names[0], *of_the_client, *keys),
                    stderr=attacker_log)  # fmt: skip
                wait_for(logs["attacker"], '"lab.listening"', attacker)
            if setup["path"]:  # with nothing of the run's: what they change is there for anyone
                asked["attacker"] = time.monotonic()
                attacker = subprocess.Popen(
                    [*closed(f"container:{server_name}"), "--name", attacker_name, IMAGE,
                     "python3", "/lab/changer.py", BETWEEN, "localhost", PORT, setup["path"]],
                    stderr=attacker_log)  # fmt: skip
                wait_for(logs["attacker"], '"lab.listening"', attacker)
            # The client can't tell: whoever is on the path decides where its connection ends.
            port = BETWEEN if attacker else PORT
            asked["client"] = time.monotonic()
            subprocess.run(container(client_name, f"container:{server_name}", certs, "lab-client", "localhost", port, setup["tls"],
                                     ca, *names, *of_the_client, *own, {"": "once", "yes": "ticket", "lost": "ticket"}.get(setup["resume"], "id"),
                                     "/certs/client.psk" if setup["psk"] else "-", fresh, "early" if setup["early"] else "-", lists), check=False, stderr=client_log, timeout=2 * TIMEOUT)  # fmt: skip
            if posing:
                # What a client offers is in the clear in its hello, so whoever has the key can offer the same.
                wait_for(logs["server"], '"lab.reconnect"', server)
                if '"lab.reconnect"' in logs["server"].read_text():
                    got = ["device.crt", "device.key"] if setup["stolen_client"] else ["client.psk"]
                    keys = [*own, "once", "-"] if setup["stolen_client"] else ["-", "-", "once", "/certs/client.psk"]
                    pose(attacker_name, server_name, leak(directory, *got), [
                        setup["tls"], "-", names[0], "-", *of_the_client, *keys, fresh, "-", "-"], logs["attacker"])  # fmt: skip
            if setup["early"] in ("replayed", "once", "late"):
                # The lab is the path here, and what it saw is what both programs say that they sent.
                heard = [event for name in ("client", "server") for event in events(name, logs[name])]
                if records := first_flight(heard, 2):
                    replay(
                        attacker_name, server_name, records, LATE if setup["early"] == "late" else 0, logs["attacker"]
                    )
            if attacker is not None:
                attacker.wait(timeout=2 * TIMEOUT)
                if between and '"side":"client"' not in logs["attacker"].read_text():  # the server would wait in vain
                    subprocess.run(["podman", "stop", "--time", "0", server_name], check=False, capture_output=True)
            server.wait(timeout=2 * TIMEOUT)
            if "later" in (setup["leak"], setup["stolen"]):  # when all is over; the lab is the path here too
                heard = [event for name in ("client", "server") for event in events(name, logs[name])]
                if connections := sent(heard):
                    if setup["stolen"]:
                        got = {
                            "certificate": (certs / f"{shown}.crt").read_text(),
                            "key": (certs / f"{shown}.key").read_text(),
                        }
                    else:
                        got = dict(
                            zip(("identity", "key"), (certs / "client.psk").read_text().strip().split(":"), strict=True)
                        )
                    listen(attacker_name, connections[0], got, logs["attacker"])
        late = {p: stopped(f"lab-{ident}-{p}", t) for p, t in asked.items() if silent(p, logs[p])}
    finally:
        # And with the server, all that use its network: the client, and an attacker.
        remove = ["podman", "rm", "--force", "--time", "0", "--ignore", "--depend", server_name]
        subprocess.run(remove, check=False, capture_output=True)
        for process in (attacker, server):
            if process is not None:
                process.wait()
    timeline = [event for name, log in logs.items() if log.exists() for event in events(name, log)]
    for program, t in late.items():
        if t is not None:
            timeline.append({"program": program, "t": t, "event": "lab.timeout", "seconds": TIMEOUT})
    # A certificate that an attacker made isn't the revoked one, and the root's needs no intermediate.
    if setup["broken"] == "revoked" and not setup["lists"] and not setup["stolen_ca"]:
        timeline += overlooked(timeline, 0)
    if setup["broken"] == "revoked-intermediate" and not setup["lists"] and setup["stolen_ca"] != "root":
        timeline += overlooked(timeline, 1)
    if setup["stolen_client"]:
        timeline += got_the_client_s(timeline, setup["client_subject"] or "device-1")
    timeline.sort(key=lambda e: e.get("t", 0))
    with open(directory / "events.jsonl", "w") as f:
        f.writelines(json.dumps(event) + "\n" for event in timeline)
    asking = f"Wanting {host} without saying so" if setup["sni"] == NO_SNI else f"Asking for {host}"
    title = f"{f'TLS {tls}' if tls else 'No version of TLS in common'}::{asking}, offering {offered.replace(',', ', ') or 'no protocol'}"
    if setup["broken"]:
        title += f": {BROKEN[setup['broken']]}"
    if setup["psk"]:
        title += f", with a pre-shared key: {CHOICES['psk'].options[setup['psk']]}"
        title += ", without a fresh key exchange" if setup["fresh"] else ""
        title += {"": "", "later": ", and the key leaks later", "posing": ", and someone else gets the key",
                  "between": ", and someone in between has it too"}[setup["leak"]]  # fmt: skip
    elif setup["checks"]:
        title += f" (the client checks {'no name' if setup['checks'] == 'no-name' else 'nothing'})"
    if setup["lists"] and not setup["psk"]:
        title += f", and the client has {'new' if setup['lists'] == 'new' else 'old'} lists of revoked certificates"
    title += {"": "", "later": ", and the server's key is stolen later",
              "between": ", and someone in between has the server's key"}[setup["stolen"]]  # fmt: skip
    if setup["stolen_ca"]:
        title += f", and someone in between has the {setup['stolen_ca']}'s key"
    title += {"": "", "posing": ", and someone else gets the client's key",
              "revoked": ", and someone else gets the client's key, which is revoked"}[setup["stolen_client"]]  # fmt: skip
    if setup["resume"]:
        title += ", twice"
    if setup["path"]:
        title += ", and someone on the path strikes out the newer version"
        title += " and wipes out the server's mark" if setup["path"] == "unmarked" else ""
    if setup["early"]:
        title += f", with early data: {CHOICES['early'].options[setup['early']]}"
    write_capture(timeline, directory)
    write_report(timeline, title, directory, tls)
    return directory, timeline


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--setup", type=Path, metavar="FILE", help="a setup saved from the web application, or a run's")
    for name, choice in CHOICES.items():
        values = "; ".join(v if v == text else f"{v or repr(v)}: {text}" for v, text in choice.options.items())
        if choice.own:
            values += f"; or {choice.own.about}"
        parser.add_argument(f"--{name.replace('_', '-')}", metavar="...", help=f"{choice.title}. {values}")
    given = {name: value for name, value in vars(parser.parse_args()).items() if value is not None}
    try:
        file = given.pop("setup", None)
        setup = checked((load(file.read_bytes()) if file else {}) | given)
    except (OSError, ValueError) as e:
        parser.error(str(e))
    directory, timeline = run(setup)
    start = min((e["t"] for e in timeline if "t" in e), default=0)
    lines = []
    for e in timeline:
        if e["event"] not in ("mbedtls.debug", "tls.state", "tls.secret", "wire.record"):
            rest = {k: v for k, v in e.items() if k not in ("t", "event", "program")}
            lines.append((e.get("t", start), f"{e['program']:8}  {e['event']}  {rest}"))
    for program in PEERS:
        for m in messages(timeline, program):
            if m["way"] == "sent":
                lock = "encrypted" if m["encrypted"] else "in the clear"
                arrow = f"{m['peer']} <-- server" if program == "server" else f"{program} --> {m['peer']}"
                lines.append((m["t"], f"{arrow}  {m['message']}  ({len(m['bytes'])} bytes, {lock})"))
    for t, line in sorted(lines):
        print(f"{(t - start) * 1000:7.1f} ms  {line}")
    where = os.path.relpath(directory, ROOT)
    print(f"\nThe sequence diagram: {where}/handshake.html\nAll {len(timeline)} events: {where}/events.jsonl")
    print(f"For Wireshark, with its keys: {where}/{CAPTURE}")
    return 0 if worked(timeline) else 1


if __name__ == "__main__":
    sys.exit(main())
