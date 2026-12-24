"""A run's certificates and keys, made fresh for it (CFG-2, CFG-3, RUN-6):
the root the client trusts, any intermediates, the server's own, and for the
client, a certificate from a CA of its own."""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

KEYS = {"p256": "ECDSA P-256", "p384": "ECDSA P-384", "rsa2048": "RSA 2048", "rsa3072": "RSA 3072"}
NAMES = {
    "own": "a certificate for each host",
    "both": "one certificate that names every host",
    "wildcard": "one certificate for *.example",
    "subject": "a certificate for each host, with the name in its subject only",
}
# From the root down. The last one signs the server's certificate.
INTERMEDIATES = {0: (), 1: ("Lab Intermediate",), 2: ("Lab Upper Intermediate", "Lab Intermediate")}
BROKEN = {
    "expired": "the server's certificate has expired",
    "not-yet-valid": "the server's certificate isn't valid yet",
    "wrong-name": "the server's certificate is for another name",
    "bad-signature": "the server's certificate isn't signed by the key of the issuer it names",
    "missing-intermediate": "the server sends its own certificate only",
    "untrusted-root": "the client trusts another root",
    "wrong-usage": "the server's certificate is for clients only, and it won't send it",
    "wrong-usage-sent": "the server's certificate is for clients only, and it sends it anyway",
}

CLIENT = {
    "good": "one from Lab Devices Root",
    "expired": "one that has expired",
    "untrusted": "one from Another Devices Root",
    "wrong-usage": "one that is for servers only",
}
# Whom each side trusts: the client for servers, and the server for clients.
TRUSTS = {
    "": "Lab Root",
    "both": "Lab Root and Another Root",
    "intermediate": "Lab Intermediate only, not the root above it",
}
SERVER_TRUSTS = {
    "": "Lab Devices Root",
    "both": "Lab Devices Root and Another Devices Root",
    "another": "Another Devices Root only",
}


EACH = ("own", "subject")  # a certificate for each host, and not one for all


def names_served(names: str, hosts: tuple[str, ...]) -> dict[str, tuple[str, ...]]:
    """The alternative names in the certificate that each host shows. `names`
    is one of NAMES, or the learner's own list."""
    if names in EACH:
        return {host: (host,) if names == "own" else () for host in hosts}
    return dict.fromkeys(hosts, {"both": hosts, "wildcard": ("*.example",)}.get(names) or tuple(names.split(",")))


@dataclass(frozen=True)
class Certificates:
    key: str = "p256"  # the server's own key
    ca_key: str = "p256"  # the root's and the intermediates' keys
    intermediates: int = 1
    names: str = "own"
    broken: str | None = None
    client: str | None = None  # one of CLIENT
    trusts: str = ""
    server_trusts: str = ""
    hosts: tuple[str, ...] = ("shop.example", "api.example")
    subject: str = ""  # of the server's certificates, in place of the host's name
    valid_from: str = ""  # the server's certificates' first day (UTC), as 2026-12-24
    valid_until: str = ""  # and their last


def new_key(kind: str):
    if kind.startswith("rsa"):
        return rsa.generate_private_key(public_exponent=65537, key_size=int(kind.removeprefix("rsa")))
    return ec.generate_private_key({"p256": ec.SECP256R1(), "p384": ec.SECP384R1()}[kind])


def certificate(name, key, issuer, signer, *, usage=None, served=(), broken=None, first="", last=""):
    """A certificate for `key`, signed with `signer`; its own issuer when
    `issuer` is None. One without a usage is a CA. It is valid from an hour ago
    until a day from now, or from the start of `first`, or to the end of `last`."""
    now, day = datetime.datetime.now(datetime.UTC), datetime.timedelta(days=1)
    start, end = {"expired": (-2 * day, -day), "not-yet-valid": (day, 2 * day)}.get(broken, (-day / 24, day))
    opens = (
        datetime.datetime.combine(datetime.date.fromisoformat(first), datetime.time(), datetime.UTC) if first else None
    )
    closes = (
        datetime.datetime.combine(datetime.date.fromisoformat(last), datetime.time(23, 59, 59), datetime.UTC)
        if last
        else None
    )
    # With only one of the two given, the other still leaves a time between them.
    start = opens or min(now, closes or now) + start
    end = closes or max(now, opens or now) + end
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=usage is None, path_length=None), critical=True)
    )
    if usage is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    if served:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in served]), critical=False)
    big = isinstance(signer, ec.EllipticCurvePrivateKey) and signer.key_size == 384
    return builder.sign(signer, hashes.SHA384() if big else hashes.SHA256())


def pem_key(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def write_pair(directory: Path, name: str, certificates: bytes, private: bytes) -> None:
    (directory / f"{name}.crt").write_bytes(certificates)
    path = directory / f"{name}.key"
    path.write_bytes(private)
    path.chmod(0o644)  # the container's own user reads it; it is thrown away


def root(name: str, kind: str) -> tuple:
    """A root certificate, and the key that signs with it."""
    key = new_key(kind)
    return certificate(name, key, None, key), key


def write_trusted(path: Path, certificates: list[x509.Certificate]) -> None:
    path.write_bytes(b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certificates))


def make_client_certificate(directory: Path, wanted: Certificates) -> None:
    """Writes devices.crt, the CAs whose clients the server trusts, and the
    client's own certificate if it has one."""
    lab, another = root("Lab Devices Root", wanted.ca_key), root("Another Devices Root", wanted.ca_key)
    trusted = {"": [lab], "both": [lab, another], "another": [another]}[wanted.server_trusts]
    write_trusted(directory / "devices.crt", [issuer for issuer, _ in trusted])
    if wanted.client is None:
        return
    issuer, signer = another if wanted.client == "untrusted" else lab
    key = new_key("p256")
    usage = ExtendedKeyUsageOID.SERVER_AUTH if wanted.client == "wrong-usage" else ExtendedKeyUsageOID.CLIENT_AUTH
    own = certificate("device-1", key, issuer, signer, usage=usage, broken=wanted.client)
    write_pair(directory, "device", own.public_bytes(serialization.Encoding.PEM), pem_key(key))


def make_certificates(directory: Path, wanted: Certificates) -> None:
    """Writes ca.crt, which the client trusts, and for each host a chain and
    its key, which the server holds."""
    pem = serialization.Encoding.PEM

    issuer, signer = root("Lab Root", wanted.ca_key)
    trusted = [] if wanted.broken == "untrusted-root" else [issuer]
    if wanted.broken == "untrusted-root" or wanted.trusts == "both":
        trusted.append(root("Another Root", wanted.ca_key)[0])
    chain: list[x509.Certificate] = []  # the intermediates, the nearest to the server's own first
    for name in INTERMEDIATES[wanted.intermediates]:
        key = new_key(wanted.ca_key)
        issuer = certificate(name, key, issuer, signer)
        signer, chain = key, [issuer, *chain]
    write_trusted(directory / "ca.crt", chain[:1] if wanted.trusts == "intermediate" else trusted)
    if wanted.broken == "bad-signature":
        signer = new_key(wanted.ca_key)
    if wanted.broken == "missing-intermediate":
        chain = []

    def host(name: str, served: tuple[str, ...]) -> tuple[bytes, bytes]:
        key = new_key(wanted.key)
        served = ("wrong.example",) if wanted.broken == "wrong-name" else served
        for_clients = wanted.broken in ("wrong-usage", "wrong-usage-sent")
        usage = ExtendedKeyUsageOID.CLIENT_AUTH if for_clients else ExtendedKeyUsageOID.SERVER_AUTH
        own = certificate(wanted.subject or name, key, issuer, signer, usage=usage, served=served, broken=wanted.broken,
                          first=wanted.valid_from, last=wanted.valid_until)  # fmt: skip
        return b"".join(c.public_bytes(pem) for c in (own, *chain)), pem_key(key)

    served = names_served(wanted.names, wanted.hosts)
    if wanted.names in EACH:
        made = {name: host(name, served[name]) for name in wanted.hosts}
    else:
        made = dict.fromkeys(wanted.hosts, host("Lab Server", served[wanted.hosts[0]]))
    for name, (certificates, private) in made.items():
        write_pair(directory, name, certificates, private)
    make_client_certificate(directory, wanted)
