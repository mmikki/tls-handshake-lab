"""A run's certificates and keys, made fresh for it (CFG-2, CFG-3, RUN-6):
the root the client trusts, any intermediates, and the server's own."""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HOSTS = ("shop.example", "api.example")

KEYS = {"p256": "ECDSA P-256", "p384": "ECDSA P-384", "rsa2048": "RSA 2048", "rsa3072": "RSA 3072"}
NAMES = {
    "own": "a certificate for each host",
    "both": "one certificate that names both hosts",
    "wildcard": "one certificate for *.example",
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
    "wrong-usage": "the server's certificate is for clients only",
}


@dataclass(frozen=True)
class Certificates:
    key: str = "p256"  # the server's own key
    ca_key: str = "p256"  # the root's and the intermediates' keys
    intermediates: int = 1
    names: str = "own"
    broken: str | None = None

    def __post_init__(self) -> None:
        if self.key not in KEYS or self.ca_key not in KEYS or self.names not in NAMES:
            raise ValueError("unknown kind of key or names")
        if self.intermediates not in INTERMEDIATES or self.broken not in (None, *BROKEN):
            raise ValueError("unknown number of intermediates or mistake")
        if self.broken == "missing-intermediate" and not self.intermediates:
            raise ValueError("There is no intermediate to forget: choose one or two, or another mistake.")


def new_key(kind: str):
    if kind.startswith("rsa"):
        return rsa.generate_private_key(public_exponent=65537, key_size=int(kind.removeprefix("rsa")))
    return ec.generate_private_key({"p256": ec.SECP256R1(), "p384": ec.SECP384R1()}[kind])


def certificate(name, key, issuer, signer, *, served=(), broken=None):
    """A certificate for `key`, signed with `signer`; its own issuer when
    `issuer` is None. One that serves no names is a CA."""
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
        .add_extension(x509.BasicConstraints(ca=not served, path_length=None), critical=True)
    )
    if served:
        usage = ExtendedKeyUsageOID.CLIENT_AUTH if broken == "wrong-usage" else ExtendedKeyUsageOID.SERVER_AUTH
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in served]), critical=False)
        builder = builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    big = isinstance(signer, ec.EllipticCurvePrivateKey) and signer.key_size == 384
    return builder.sign(signer, hashes.SHA384() if big else hashes.SHA256())


def make_certificates(directory: Path, wanted: Certificates) -> None:
    """Writes ca.crt, which the client trusts, and for each host a chain and
    its key, which the server holds."""
    pem = serialization.Encoding.PEM

    signer = new_key(wanted.ca_key)
    issuer = trusted = certificate("Lab Root", signer, None, signer)
    if wanted.broken == "untrusted-root":
        other = new_key(wanted.ca_key)
        trusted = certificate("Another Root", other, None, other)
    (directory / "ca.crt").write_bytes(trusted.public_bytes(pem))
    chain: list[x509.Certificate] = []  # the intermediates, the nearest to the server's own first
    for name in INTERMEDIATES[wanted.intermediates]:
        key = new_key(wanted.ca_key)
        issuer = certificate(name, key, issuer, signer)
        signer, chain = key, [issuer, *chain]
    if wanted.broken == "bad-signature":
        signer = new_key(wanted.ca_key)
    if wanted.broken == "missing-intermediate":
        chain = []

    def host(name: str, served: tuple[str, ...]) -> tuple[bytes, bytes]:
        key = new_key(wanted.key)
        served = ("wrong.example",) if wanted.broken == "wrong-name" else served
        own = certificate(name, key, issuer, signer, served=served, broken=wanted.broken)
        private = key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        return b"".join(c.public_bytes(pem) for c in (own, *chain)), private

    if wanted.names == "own":
        made = {name: host(name, (name,)) for name in HOSTS}
    else:
        one = host("Lab Server", HOSTS if wanted.names == "both" else ("*.example",))
        made = dict.fromkeys(HOSTS, one)
    for name, (certificates, private) in made.items():
        (directory / f"{name}.crt").write_bytes(certificates)
        path = directory / f"{name}.key"
        path.write_bytes(private)
        path.chmod(0o644)  # the container's own user reads it; it is thrown away
