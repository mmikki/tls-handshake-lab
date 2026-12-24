"""What each side chose, and from what (TLS-5): the version, the cipher suite,
the group, the application protocol and the signature.

What was offered is in the other side's message, what this side takes is in
its own `tls.settings`, and what it chose is in its answer. Which of those in
common it takes is Mbed TLS 4.1.2's rule, differently for each choice and
version of TLS. tests/test_choices.py holds the rules against real runs.
"""

from __future__ import annotations

import re

from fields import GROUPS, SIGNATURES, SUITES, VERSIONS, name
from keys import connections
from messages import messages

VERSION, SUITE, GROUP, PROTOCOL, SIGNATURE = "version", "cipher suite", "group", "protocol", "signature"
# How one of those in common is taken.
NEWEST, THEIRS, OURS = "the newest", "the first that the other side offers", "the first of its own"
KEY_SENT, HASH = "the one whose key came along", "the one with the cipher suite's hash"
JUST_BEFORE = 1e-6  # seconds: a choice is told by the message after it


def settings(timeline: list[dict], program: str) -> dict[str, list[str]] | None:
    """What `program` takes, by name, or None if it didn't get to say."""
    e = next((e for e in timeline if (e["program"], e["event"]) == (program, "tls.settings")), None)
    return e and {
        "versions": [name(VERSIONS, v) for v in e["versions"]],
        "cipher_suites": [name(SUITES, s) for s in e["cipher_suites"]],
        "groups": [name(GROUPS, g) for g in e["groups"]],
        "signature_algorithms": [name(SIGNATURES, s) for s in e["signature_algorithms"]],
        "alpn": e["alpn"],
    }


def suites_for(tls13: bool, key: str, psk: bool) -> object:
    """Whether a cipher suite can be used in this version, with this kind of
    key in the certificate ("" if it isn't known), or with a pre-shared key."""

    def fits(suite: str) -> bool:
        if tls13:
            return "_WITH_" not in suite and (not psk or suite.endswith("_SHA256"))
        return "_WITH_" in suite and (not key or f"_{key}_" in suite)

    return fits


def signatures_for(tls13: bool, key: str) -> object:
    """Whether a key, as fields.py names it, can sign so."""

    def fits(signature: str) -> bool:
        kind, _, curve = key.partition(" ")
        if kind == "RSA":
            return signature.startswith("rsa_pss_" if tls13 else "rsa_pkcs1_")
        return signature.startswith(f"ecdsa_{curve}_" if tls13 else "ecdsa_")

    return fits


def listed(text: str) -> list[str]:
    return text.split(", ") if text else []


def choices(timeline: list[dict]) -> list[dict]:
    """A `tls.choice` for each choice made, in order, by the side that made it."""
    found: list[dict] = []
    takes = {program: settings(timeline, program) for program in ("client", "server")}
    by_key = any(e["event"] == "lab.psk" for e in timeline)

    def add(m: dict, what: str, chosen: str | None, offered: list[str], own: list[str], rule: str, fits=None) -> None:
        both = [x for x in (own if rule == OURS else offered) if x in own and x in offered and (not fits or fits(x))]
        found.append({"t": m["t"] - JUST_BEFORE, "program": m["program"], "connection": m["connection"],
                      "event": "tls.choice", "what": what, "chosen": chosen or "", "rule": rule,
                      "details": {"offered": offered, "taken": own, "in_common": both}})  # fmt: skip

    told = {program: messages(timeline, program) for program in takes}
    for number in sorted({m["connection"] for m in told["server"]}) if takes["server"] else []:
        of_the_server(add, [m for m in told["server"] if m["connection"] == number], takes["server"], by_key, timeline)
    for number in sorted({m["connection"] for m in told["client"]}) if takes["client"] else []:
        of_the_client(add, [m for m in told["client"] if m["connection"] == number], takes["client"])
    return sorted(found, key=lambda e: e["t"])


LATE = re.compile(r"Ticket age outside tolerance window \( diff = (-?\d+)\)")


def ages(timeline: list[dict]) -> list[dict]:
    """A `tls.ticket_age` for each ticket that the server doesn't take because
    its age, as the client tells it, is too far from the server's own count.
    `off` is how many milliseconds more the server counts."""
    return [
        {"t": e["t"], "program": "server", "connection": number, "event": "tls.ticket_age", "off": int(late[1])}
        for number, events in enumerate(connections(timeline, "server"), 1)
        for e in events
        if (late := LATE.match(e["text"]))
    ]


def first(told: list[dict], way: str, message: str) -> dict:
    return next((m["fields"] for m in told if (m["way"], m["message"]) == (way, message)), {})


def of_the_server(add, told: list[dict], own: dict, by_key: bool, timeline: list[dict]) -> None:
    asked = first(told, "received", "ClientHello")
    if "cipher_suites" not in asked:
        return
    versions, alpn = listed(asked["versions"]), listed(asked.get("alpn", ""))
    key = "" if by_key else first(told, "sent", "Certificate").get("keys", "").split(", ")[0]
    kind = "PSK" if by_key else key.partition(" ")[0]
    suites = [s for s in asked["cipher_suites"] if s != "TLS_EMPTY_RENEGOTIATION_INFO_SCSV"]
    groups = asked.get("groups", [])
    tls13 = retried = answered = False
    for m in told:
        fields = m["fields"]
        if m["way"] != "sent" or "undecoded" in fields:
            continue
        if m["message"] in ("HelloRetryRequest", "ServerHello"):
            tls13, resumed = fields["version"] == "TLS 1.3", fields.get("resumed")
            if not retried:  # after a retry it only repeats them
                add(m, VERSION, fields["version"], versions, own["versions"], NEWEST)
                if not resumed:  # or the suite is the earlier connection's
                    fits = suites_for(tls13, kind, "psk" in fields)
                    add(m, SUITE, fields["cipher_suite"], suites, own["cipher_suites"], THEIRS if tls13 else OURS, fits)
                if "key_share" in fields:
                    rule = THEIRS if m["message"] == "HelloRetryRequest" else KEY_SENT
                    add(m, GROUP, fields["key_share"], groups, own["groups"], rule)
            retried = answered = True
        if "alpn" in fields:
            add(m, PROTOCOL, fields["alpn"], alpn, own["alpn"], OURS)
        if m["message"] == "ServerKeyExchange":
            add(m, GROUP, fields["key_share"], groups, own["groups"], OURS, lambda g: not g.startswith("ffdhe"))
        if m["message"] in ("ServerKeyExchange", "CertificateVerify") and "signature_algorithm" in fields:
            add(m, SIGNATURE, fields["signature_algorithm"], asked.get("signature_algorithms", []),
                own["signature_algorithms"], THEIRS, signatures_for(tls13, key))  # fmt: skip
    # What there was nothing to choose from.
    alert = next((m for m in told if m["way"] == "sent" and m["fields"].get("alert_level") == "fatal"), None)
    number = told[0]["connection"]
    if alert and alert["message"] == "Alert protocol_version":
        add(alert, VERSION, None, versions, own["versions"], NEWEST)
    elif alert and alert["message"] == "Alert no_application_protocol" and alpn:
        add(alert, PROTOCOL, None, alpn, own["alpn"], OURS)
    elif alert and alert["message"] == "Alert handshake_failure" and not answered:
        # A server without TLS 1.3 takes a hello that offers only that for one of TLS 1.2.
        tls13 = "TLS 1.3" in versions and "TLS 1.3" in own["versions"]
        fits = suites_for(tls13, "PSK" if by_key else "", by_key)
        if not any(s in own["cipher_suites"] and fits(s) for s in suites):
            add(alert, SUITE, None, suites, own["cipher_suites"], THEIRS if tls13 else OURS, fits)
    elif not alert and groups and not set(groups) & set(own["groups"]):  # Mbed TLS sends no alert for this
        tls13 = "TLS 1.3" in versions and "TLS 1.3" in own["versions"]
        failed = [e for e in timeline if (e["program"], e["event"]) == ("server", "lab.failed")]
        if failed:
            add({**failed[0], "connection": number}, GROUP, None, groups, own["groups"], THEIRS if tls13 else OURS)


def of_the_client(add, told: list[dict], own: dict) -> None:
    """Only how it signs, if it has a certificate: the rest is the server's to choose."""
    asked, hello = first(told, "received", "CertificateRequest"), first(told, "received", "ServerHello")
    key = first(told, "sent", "Certificate").get("keys", "").split(", ")[0]
    for m in told:
        if (m["way"], m["message"]) == ("sent", "CertificateVerify") and "signature_algorithms" in asked:
            tls13, chosen = hello.get("version") == "TLS 1.3", m["fields"]["signature_algorithm"]
            fits, rule = signatures_for(tls13, key), THEIRS
            if not tls13:
                digest = "_sha384" if hello["cipher_suite"].endswith("_SHA384") else "_sha256"
                fits, rule = (lambda s, right=fits, end=digest: right(s) and s.endswith(end)), HASH
            add(m, SIGNATURE, chosen, asked["signature_algorithms"], own["signature_algorithms"], rule, fits)
