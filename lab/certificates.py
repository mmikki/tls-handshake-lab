"""What a run's certificates can be (CFG-2, CFG-3): the root the client
trusts, any intermediates, the server's own, and for the client, a certificate
from a CA of its own. lab/make_certificates.py makes them, in a container.

A certificate can say what it is for in two places: its extended key
usage says in which role, and its key usage what the key may do."""

from __future__ import annotations

from dataclasses import dataclass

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
    "revoked": "the server's certificate has been revoked by its issuer",
    "revoked-intermediate": "the certificate of the intermediate that signed the server's has been revoked by its issuer",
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
    "": "the root (Lab Root)",
    "both": "the root (Lab Root) and Another Root",
    "intermediate": "the intermediate (Lab Intermediate) only, not the root above it",
}
# The lists of revoked certificates (CRLs) that the client has, one from each CA.
LISTS = {
    "": "none: it can't tell",
    "new": "one from each CA, made an hour ago",
    "old": "one from each CA, which ran out yesterday",
}
SERVER_TRUSTS = {
    "": "Lab Devices Root",
    "both": "Lab Devices Root and Another Devices Root",
    "another": "Another Devices Root only",
}
# What a certificate says of its use.
ROLES = {
    "": "for {role}",
    "both": "for servers and clients",
    "any": "for any use",
    "none": "it doesn't say",
}
USAGE, CLIENT_USAGE = (
    {value: text.format(role=role) for value, text in ROLES.items()} for role in ("servers", "clients")
)
KEY_USAGE = {
    "": "it doesn't say",
    "sign": "for signatures",
    "both": "for signatures, and for encrypting keys",
    "encipher": "for encrypting keys only, as old servers with RSA did",
}
CA_USAGE = {
    "": "they don't say",
    "sign": "for signing certificates",
    "other": "for other signatures, but not for signing certificates",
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
    usage: str = ""  # one of USAGE
    key_usage: str = ""  # one of KEY_USAGE
    root_subject: str = ""
    root_from: str = ""
    root_until: str = ""
    intermediate_subject: str = ""  # of the one that signs the server's certificate
    intermediate_from: str = ""  # of every intermediate
    intermediate_until: str = ""
    ca_usage: str = ""  # one of CA_USAGE, for the root and the intermediates
    client_key: str = "p256"
    client_subject: str = ""
    client_names: str = ""
    client_from: str = ""
    client_until: str = ""
    client_usage: str = ""  # one of CLIENT_USAGE
    client_key_usage: str = ""  # one of KEY_USAGE
    lists: str = ""  # one of LISTS
    stolen_ca: str = ""  # intermediate or root: the CA whose key someone else has
    client_revoked: bool = False  # whether its CA has a list with the client's certificate on it
