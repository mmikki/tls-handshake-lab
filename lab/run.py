"""Run one handshake between the lab's client and server, and keep what both
said as one timeline (RUN-1 to RUN-4).

    python3 lab/run.py                                    # api.example, hello/2
    python3 lab/run.py --sni shop.example --alpn hello/1
    python3 lab/run.py --sni other.example                # a name nobody serves
    python3 lab/run.py --tls 1.2
    python3 lab/run.py --broken missing-intermediate
    python3 lab/run.py --key rsa2048 --intermediates 2 --names wildcard

Each run gets its own directory under runs/, with its certificates, its keys
the sequence diagram
(handshake.html) and events.jsonl. The keys are made for the run and never used again (SEC-2).
"""

from __future__ import annotations

import argparse
import datetime
import json
import secrets
import subprocess
import sys
import time
from pathlib import Path

from certificates import BROKEN, HOSTS, KEYS, NAMES, Certificates, make_certificates
from messages import messages
from report import write_report

ROOT = Path(__file__).parents[1]
IMAGE = "tls-handshake-lab-unsafe"
PORT = "4433"
TIMEOUT = 20


def container(name: str, network: str, certs: Path, *command: str) -> list[str]:
    return ["podman", "run", "--init", "--timeout", str(TIMEOUT), "--name", name,
            "--network", network, "--cap-drop", "all",
            "--security-opt", "no-new-privileges", "--read-only", "--volume", f"{certs}:/certs:ro,Z",
            IMAGE, *command]  # fmt: skip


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


def run(
    sni: str, client_alpn: str, server_alpn: str, tls: str = "1.3", certificates: Certificates | None = None
) -> tuple[Path, list[dict]]:
    ident = f"{datetime.datetime.now():%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"
    directory = ROOT / "runs" / ident
    certs = directory / "certs"
    certs.mkdir(parents=True)
    certificates = certificates or Certificates()
    make_certificates(certs, certificates)
    server_name, client_name = f"lab-{ident}-server", f"lab-{ident}-client"
    # The server has no network but its own loopback, and the client joins it:
    # there is no route outside to close (SEC-1).
    # Each program's output goes to a file: at Mbed TLS's full debug level it
    # is more than a pipe holds, and a program that waits on a full pipe hangs.
    logs = {name: directory / f"{name}.log" for name in ("server", "client")}
    hosts = [part for h in HOSTS for part in (h, f"/certs/{h}.crt", f"/certs/{h}.key")]
    server = None
    try:
        with open(logs["server"], "w") as server_log, open(logs["client"], "w") as client_log:
            server = subprocess.Popen(
                container(server_name, "none", certs, "lab-server", PORT, tls, server_alpn, *hosts), stderr=server_log
            )
            wait_for(logs["server"], '"lab.listening"', server)
            subprocess.run(container(client_name, f"container:{server_name}", certs, "lab-client", "localhost", PORT, tls,
                                     "/certs/ca.crt", sni, client_alpn), check=False, stderr=client_log, timeout=2 * TIMEOUT)  # fmt: skip
            server.wait(timeout=2 * TIMEOUT)
    finally:
        # The client first: it uses the server's network.
        for name in (client_name, server_name):
            subprocess.run(
                ["podman", "rm", "--force", "--time", "0", "--ignore", name], check=False, capture_output=True
            )
        if server is not None:
            server.wait()
    timeline = [event for name, log in logs.items() for event in events(name, log)]
    timeline.sort(key=lambda e: e.get("t", 0))
    with open(directory / "events.jsonl", "w") as f:
        f.writelines(json.dumps(event) + "\n" for event in timeline)
    title = f"TLS {tls}::Asking for {sni}, offering {client_alpn.replace(',', ', ')}"
    if certificates.broken:
        title += f": {BROKEN[certificates.broken]}"
    write_report(timeline, title, directory, tls)
    return directory, timeline


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sni", default="api.example", help="the name the client asks for")
    parser.add_argument("--alpn", default="hello/2,hello/1", help="the protocols the client offers")
    parser.add_argument("--server-alpn", default="hello/2,hello/1", help="the protocols the server speaks")
    parser.add_argument("--tls", choices=("1.2", "1.3"), default="1.3", help="the version both sides speak")
    parser.add_argument("--broken", choices=BROKEN, help="; ".join(f"{k}: {v}" for k, v in BROKEN.items()))
    parser.add_argument("--key", choices=KEYS, default="p256", help="the server's own key")
    parser.add_argument("--ca-key", choices=KEYS, default="p256", help="the root's and the intermediates' keys")
    parser.add_argument(
        "--intermediates", type=int, choices=(0, 1, 2), default=1, help="between the root and the server"
    )
    parser.add_argument("--names", choices=NAMES, default="own", help="; ".join(f"{k}: {v}" for k, v in NAMES.items()))
    args = parser.parse_args()
    try:
        certificates = Certificates(args.key, args.ca_key, args.intermediates, args.names, args.broken)
    except ValueError as e:
        parser.error(str(e))
    directory, timeline = run(args.sni, args.alpn, args.server_alpn, args.tls, certificates)
    start = min((e["t"] for e in timeline if "t" in e), default=0)
    lines = []
    for e in timeline:
        if e["event"] not in ("mbedtls.debug", "tls.state", "tls.secret"):
            rest = {k: v for k, v in e.items() if k not in ("t", "event", "program")}
            lines.append((e.get("t", start), f"{e['program']:6}  {e['event']}  {rest}"))
    for program, arrow in (("client", "client --> server"), ("server", "client <-- server")):
        for m in messages(timeline, program):
            if m["way"] == "sent":
                lock = "encrypted" if m["encrypted"] else "in the clear"
                lines.append((m["t"], f"{arrow}  {m['message']}  ({len(m['bytes'])} bytes, {lock})"))
    for t, line in sorted(lines):
        print(f"{(t - start) * 1000:7.1f} ms  {line}")
    where = directory.relative_to(ROOT)
    print(f"\nThe sequence diagram: {where}/handshake.html\nAll {len(timeline)} events: {where}/events.jsonl")
    return 0 if sum(e["event"] == "lab.done" for e in timeline) == 2 else 1


if __name__ == "__main__":
    sys.exit(main())
