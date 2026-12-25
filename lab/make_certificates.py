"""Makes a run's certificates and keys, fresh for it (RUN-6). It runs in a
container, so that the host needs no library for it: the choices of
lab/certificates.py come as JSON on its standard input, and the files go out
as JSON on its standard output. It writes nothing itself. Needs Python's
`cryptography`, which the lab's image has."""

from __future__ import annotations

import datetime
import json
import sys

from certificates import EACH, INTERMEDIATES, Certificates, names_served
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def new_key(kind: str):
    if kind.startswith("rsa"):
        return rsa.generate_private_key(public_exponent=65537, key_size=int(kind.removeprefix("rsa")))
    return ec.generate_private_key({"p256": ec.SECP256R1(), "p384": ec.SECP384R1()}[kind])


def roles(usage: str, own: x509.ObjectIdentifier) -> list[x509.ObjectIdentifier]:
    """What the extended key usage lists. `own` is the certificate's natural use."""
    both = [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
    return {"": [own], "both": both, "any": [ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE], "none": []}[usage]


def key_usage(usage: str, ca: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=usage != "encipher" and not (ca and usage == "sign"),
        key_encipherment=usage in ("both", "encipher"),
        key_cert_sign=ca and usage == "sign", crl_sign=ca and usage == "sign",
        content_commitment=False, data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False,
    )  # fmt: skip


def digest(signer) -> hashes.HashAlgorithm:
    big = isinstance(signer, ec.EllipticCurvePrivateKey) and signer.key_size == 384
    return hashes.SHA384() if big else hashes.SHA256()


def certificate(name, key, issuer, signer, *, uses=None, says="", served=(), broken=None, first="", last=""):
    """A certificate for `key`, signed with `signer`; its own issuer when
    `issuer` is None. One without `uses`, which can be an empty list, is a CA.
    `says` is its key usage. It is valid from an hour ago until a day from now,
    or from the start of `first`, or to the end of `last`."""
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
        .add_extension(x509.BasicConstraints(ca=uses is None, path_length=None), critical=True)
    )
    if uses:
        builder = builder.add_extension(x509.ExtendedKeyUsage(uses), critical=False)
    if says:
        builder = builder.add_extension(key_usage(says, uses is None), critical=True)
    if served:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in served]), critical=False)
    return builder.sign(signer, digest(signer))


def pem_key(key) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def root(name: str, kind: str, **more) -> tuple:
    """A root certificate, and the key that signs with it."""
    key = new_key(kind)
    return certificate(name, key, None, key, **more), key


def pem(*certificates: x509.Certificate) -> str:
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certificates).decode()


def revocation_list(issuer: x509.Certificate, signer, revoked: list[x509.Certificate], old: bool) -> str:
    """A CA's list of the certificates that it has revoked. An `old` one ran out
    yesterday, and is from before it revoked any."""
    now, day = datetime.datetime.now(datetime.UTC), datetime.timedelta(days=1)
    start, end = (now - 2 * day, now - day) if old else (now - day / 24, now + day)
    builder = x509.CertificateRevocationListBuilder().issuer_name(issuer.subject).last_update(start).next_update(end)
    for one in [] if old else revoked:
        entry = x509.RevokedCertificateBuilder().serial_number(one.serial_number).revocation_date(start)
        builder = builder.add_revoked_certificate(entry.build())
    return builder.sign(signer, digest(signer)).public_bytes(serialization.Encoding.PEM).decode()


def for_clients(wanted: Certificates) -> dict[str, str]:
    """devices.crt, the CAs whose clients the server trusts, the client's own
    certificate if it has one, and devices.crl if its CA has revoked that."""
    lab, another = root("Lab Devices Root", wanted.ca_key), root("Another Devices Root", wanted.ca_key)
    trusted = {"": [lab], "both": [lab, another], "another": [another]}[wanted.server_trusts]
    made = {"devices.crt": pem(*(issuer for issuer, _ in trusted))}
    if wanted.client is None:
        return made
    issuer, signer = another if wanted.client == "untrusted" else lab
    key = new_key(wanted.client_key)
    use = ExtendedKeyUsageOID.SERVER_AUTH if wanted.client == "wrong-usage" else ExtendedKeyUsageOID.CLIENT_AUTH
    own = certificate(wanted.client_subject or "device-1", key, issuer, signer, uses=roles(wanted.client_usage, use),
                      says=wanted.client_key_usage, served=tuple(filter(None, wanted.client_names.split(","))),
                      broken=wanted.client, first=wanted.client_from, last=wanted.client_until)  # fmt: skip
    if wanted.client_revoked:
        made["devices.crl"] = revocation_list(issuer, signer, [own], old=False)
    return made | {"device.crt": pem(own), "device.key": pem_key(key)}


def make(wanted: Certificates) -> dict[str, str]:
    """Each file's name, and what is in it: ca.crt, which the client trusts,
    for each host a chain and its key, which the server holds, what for_clients
    makes, ca.crl, the CAs' lists of revoked certificates, if the client has them, and
    stolen-ca.crt and .key, a CA and those between it and the root, if its key is stolen."""
    issuer, signer = root(wanted.root_subject or "Lab Root", wanted.ca_key, says=wanted.ca_usage,
                          first=wanted.root_from, last=wanted.root_until)  # fmt: skip
    trusted = [] if wanted.broken == "untrusted-root" else [issuer]
    if wanted.broken == "untrusted-root" or wanted.trusts == "both":
        trusted.append(root("Another Root", wanted.ca_key)[0])
    authorities = [(issuer, signer)]
    chain: list[x509.Certificate] = []  # the intermediates, the nearest to the server's own first
    for name in INTERMEDIATES[wanted.intermediates]:
        key = new_key(wanted.ca_key)
        if name == "Lab Intermediate":
            name = wanted.intermediate_subject or name
        issuer = certificate(name, key, issuer, signer, says=wanted.ca_usage,
                             first=wanted.intermediate_from, last=wanted.intermediate_until)  # fmt: skip
        signer, chain = key, [issuer, *chain]
        authorities.append((issuer, signer))
    files = {"ca.crt": pem(*(chain[:1] if wanted.trusts == "intermediate" else trusted))}
    if wanted.stolen_ca:
        whose = authorities[0 if wanted.stolen_ca == "root" else -1]
        above = [] if wanted.stolen_ca == "root" else chain[1:]
        files |= {"stolen-ca.crt": pem(whose[0], *above), "stolen-ca.key": pem_key(whose[1])}
    if wanted.broken == "bad-signature":
        signer = new_key(wanted.ca_key)
    if wanted.broken == "missing-intermediate":
        chain = []

    issued: list[x509.Certificate] = []

    def host(name: str, served: tuple[str, ...]) -> tuple[str, str]:
        key = new_key(wanted.key)
        served = ("wrong.example",) if wanted.broken == "wrong-name" else served
        wrong_use = wanted.broken in ("wrong-usage", "wrong-usage-sent")
        use = ExtendedKeyUsageOID.CLIENT_AUTH if wrong_use else ExtendedKeyUsageOID.SERVER_AUTH
        own = certificate(wanted.subject or name, key, issuer, signer, uses=roles(wanted.usage, use),
                          says=wanted.key_usage, served=served, broken=wanted.broken, first=wanted.valid_from, last=wanted.valid_until)  # fmt: skip
        issued.append(own)
        return pem(own, *chain), pem_key(key)

    served = names_served(wanted.names, wanted.hosts)
    if wanted.names in EACH:
        made = {name: host(name, served[name]) for name in wanted.hosts}
    else:
        made = dict.fromkeys(wanted.hosts, host("Lab Server", served[wanted.hosts[0]]))
    for name, (certificates, private) in made.items():
        files |= {f"{name}.crt": certificates, f"{name}.key": private}
    if wanted.lists:
        # The last CA signed the server's certificates, so it is the one that revokes them.
        # The one before it signed its own.
        revoked = [[] for _ in authorities[1:]] + [issued if wanted.broken == "revoked" else []]
        if wanted.broken == "revoked-intermediate":
            revoked[-2] = [authorities[-1][0]]
        files["ca.crl"] = "".join(
            revocation_list(*authority, those, wanted.lists == "old")
            for authority, those in zip(authorities, revoked, strict=True)
        )
    return files | for_clients(wanted)


if __name__ == "__main__":
    json.dump(make(Certificates(**json.load(sys.stdin))), sys.stdout)
