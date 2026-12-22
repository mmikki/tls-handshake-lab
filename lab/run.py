"""Run one handshake between the lab's client and server, and keep what both
said as one timeline (RUN-1 to RUN-4).

    python3 lab/run.py                                    # api.example, hello/2
    python3 lab/run.py --sni shop.example --alpn hello/1
    python3 lab/run.py --sni other.example                # a name nobody serves
    python3 lab/run.py --tls 1.2
    python3 lab/run.py --broken missing-intermediate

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

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from messages import messages
from report import write_report

ROOT = Path(__file__).parents[1]
IMAGE = "tls-handshake-lab-unsafe"
HOSTS = ("shop.example", "api.example")
PORT = "4433"
TIMEOUT = 20


BROKEN = {
    "expired": "the server's certificate has expired",
    "not-yet-valid": "the server's certificate isn't valid yet",
    "wrong-name": "the server's certificate is for another name",
    "bad-signature": "the server's certificate isn't signed by the key of the issuer it names",
    "missing-intermediate": "the server sends its own certificate only",
    "untrusted-root": "the client trusts another root",
    "wrong-usage": "the server's certificate is for clients only",
}


def certificate(name, key, issuer=None, issuer_key=None, *, ca=False, broken=None):
    now, day = datetime.datetime.now(datetime.UTC), datetime.timedelta(days=1)
    start, end = {"expired": (-2 * day, -day), "not-yet-valid": (day, 2 * day)}.get(broken, (-day / 24, day))
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + start)
        .not_valid_after(now + end)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if not ca:
        served = "wrong.example" if broken == "wrong-name" else name
        usage = ExtendedKeyUsageOID.CLIENT_AUTH if broken == "wrong-usage" else ExtendedKeyUsageOID.SERVER_AUTH
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(served)]), critical=False)
        builder = builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    signer = ec.generate_private_key(ec.SECP256R1()) if broken == "bad-signature" else issuer_key or key
    return builder.sign(signer, hashes.SHA256())


def make_certificates(directory: Path, broken: str | None = None) -> None:
    """A root, an intermediate, and a server certificate for each host; with
    `broken`, one of BROKEN's mistakes (CFG-3)."""
    pem = serialization.Encoding.PEM

    root_key, middle_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    root = certificate("Lab Root", root_key, ca=True)
    middle = certificate("Lab Intermediate", middle_key, root, root_key, ca=True)
    trusted = root
    if broken == "untrusted-root":
        trusted = certificate("Another Root", ec.generate_private_key(ec.SECP256R1()), ca=True)
    (directory / "ca.crt").write_bytes(trusted.public_bytes(pem))
    for host in HOSTS:
        key = ec.generate_private_key(ec.SECP256R1())
        chain = [certificate(host, key, middle, middle_key, broken=broken)]
        if broken != "missing-intermediate":
            chain.append(middle)
        (directory / f"{host}.crt").write_bytes(b"".join(c.public_bytes(pem) for c in chain))
        path = directory / f"{host}.key"
        path.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        path.chmod(0o644)  # the container's own user reads it; it is thrown away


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
    sni: str, client_alpn: str, server_alpn: str, tls: str = "1.3", broken: str | None = None
) -> tuple[Path, list[dict]]:
    ident = f"{datetime.datetime.now():%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"
    directory = ROOT / "runs" / ident
    certs = directory / "certs"
    certs.mkdir(parents=True)
    make_certificates(certs, broken)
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
    if broken:
        title += f": {BROKEN[broken]}"
    write_report(timeline, title, directory, tls)
    return directory, timeline


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sni", default="api.example", help="the name the client asks for")
    parser.add_argument("--alpn", default="hello/2,hello/1", help="the protocols the client offers")
    parser.add_argument("--server-alpn", default="hello/2,hello/1", help="the protocols the server speaks")
    parser.add_argument("--tls", choices=("1.2", "1.3"), default="1.3", help="the version both sides speak")
    parser.add_argument("--broken", choices=BROKEN, help="; ".join(f"{k}: {v}" for k, v in BROKEN.items()))
    args = parser.parse_args()
    directory, timeline = run(args.sni, args.alpn, args.server_alpn, args.tls, args.broken)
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
