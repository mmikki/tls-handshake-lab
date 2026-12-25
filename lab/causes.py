"""What caused each alert (TLS-7): the check, the choice or the record that
its sender had just failed at.

An alert is a number, and several mistakes share one. The cause is among what
the sender recorded before it. Where that is more than one thing, Mbed TLS
4.1.2's own order decides which alert it sends, so the alert tells which of
them it was. An alert with none of these causes is left without one.
"""

from __future__ import annotations

from choices import choices
from messages import PEERS, TOO_MUCH, messages

# The checks of a certificate that give each alert, as mbedtls_ssl_verify_certificate picks it.
CHECKS = {
    "bad_certificate": {("name", "another name")},
    "unsupported_certificate": {
        ("use", "another use"),
        ("key use", "another use"),
        ("curve", "not among them"),
        ("strength", "too weak"),
    },
    "certificate_expired": {("dates", "expired")},
    "certificate_revoked": {("revocation", "revoked")},
    "certificate_unknown": {
        ("dates", "not valid yet"),
        ("revocation", "list out of date"),
        ("revocation", "list not trusted"),
    },
}
CHOSEN = {"protocol_version": "version", "no_application_protocol": "protocol", "handshake_failure": "cipher suite"}
# What Mbed TLS's debug output says when a server passes over its own certificate.
NOT_FOR_THIS = "certificate mismatch: (extended) key usage extension"


def unread(told: list[dict]) -> list[tuple[int, int]]:
    """(received, sent), as places in `told`, for each record that couldn't
    be read and the message that it must have been."""
    found = []
    for i, m in enumerate(told):
        if m["message"] != "unreadable record":
            continue
        # One sent in the clear has the same bytes. Of one sent with other
        # keys, only the peer's last alert before it can be meant, if there is
        # one, or with another pre-shared key in TLS 1.2, the first encrypted
        # one: the Finished.
        earlier = [(j, o) for j, o in enumerate(told)
                   if o["way"] == "sent" and o["program"] == m["peer"] and o["connection"] == m["connection"] and o["t"] <= m["t"]]  # fmt: skip
        same = [j for j, o in earlier if o["bytes"] == m["bytes"]]
        alerts = [j for j, o in earlier if o["encrypted"] and o["message"].startswith("Alert ")]
        finished = [j for j, o in earlier if o["encrypted"] and o["message"] == "Finished"]
        if match := same or alerts[-1:] or finished[-1:]:
            found.append((i, match[0]))
    return found


def certificate(alert: str, before: list[dict]) -> str:
    """The failed check of the peer's certificate that gives this alert, or ""."""
    if alert == "unknown_ca":
        tried = [e for e in before if e["event"] == "cert.issuer"]
        found = {e["subject"] for e in tried if e["result"] == "issuer"}
        failed = [e for e in tried if e["subject"] not in found and e["result"] != "other name"]
        # Why one that names itself the issuer isn't one says more than that none is left.
        failed.sort(key=lambda e: e["result"] == "no issuer found")
        return f"{failed[0]['subject'].removeprefix('CN=')}: {failed[0]['result']}" if failed else ""
    for e in before:
        if e["event"] == "cert.check" and (e["check"], e["result"]) in CHECKS.get(alert, ()):
            result = f"curve {e['found']} not taken" if e["check"] == "curve" else e["result"]
            return f"{e['subject'].removeprefix('CN=')}: {result}"
    return ""


def cause(m: dict, before: list[dict], told: list[dict], chosen: list[dict], misread: dict[int, str]) -> str:
    """Of the alert `m`: `before` is what its sender recorded before it on
    this connection, `told` its messages, and `chosen` its choices."""
    alert = m["message"].removeprefix("Alert ")
    other = "server" if m["program"] == "client" else "client"
    if alert == "close_notify":
        done = any(e["event"] == "app.answer" for e in before)
        return ("its answer is sent" if m["program"] == "server" else "it has its answer") if done else ""
    if alert == "bad_record_mac":
        records = [r for r in told if r["message"] == "unreadable record"]
        if not records:
            return ""
        what = misread.get(id(records[-1]))
        return f"it couldn't read the {other}'s {what}" if what else f"it couldn't read a record of the {other}'s"
    if alert == "unrecognized_name":
        return next(
            (f"no certificate for {e['asked']}" for e in before if e["event"] == "tls.sni" and not e["chosen"]), ""
        )
    if alert == "no_application_protocol" and any(e["event"] == "tls.no_alpn" for e in before):
        return f"the {other} named no protocol"
    if alert in ("missing_extension", "unknown_psk_identity"):
        unknown = [e for e in before if e["event"] == "tls.psk" and e["result"] == "unknown"]
        return f"no key for {unknown[0]['identity']}" if unknown else ""
    if alert in ("no_certificate", "certificate_required"):
        shown = [r for r in told if (r["way"], r["message"]) == ("received", "Certificate")]
        return f"the {other} sent no certificate" if shown and not shown[-1]["fields"].get("subjects") else ""
    if any(e["what"] == CHOSEN.get(alert) and not e["chosen"] for e in chosen):
        return f"no {CHOSEN[alert]} in common"
    got = [r for r in told if r["way"] == "received"]
    if alert == "illegal_parameter" and got and "downgrade" in got[-1]["fields"]:
        return "the server's mark, which says that it was asked for less than TLS 1.3"
    if alert == "decrypt_error" and got and got[-1]["message"] == "ServerKeyExchange":
        return "the server's signature doesn't fit what the client saw"
    said = [e["text"] for e in before if e["event"] == "mbedtls.debug"]
    if alert == "unexpected_message" and any(text.startswith(TOO_MUCH) for text in said):
        return "early data, which it should have skipped"
    if alert == "decrypt_error" and any(text.startswith("Invalid binder") for text in said):
        return f"the {other}'s proof doesn't fit the key"
    if alert == "decrypt_error" and any(text.startswith("No matched ciphersuite") for text in said):
        return "no cipher in common goes with the key"
    if alert == "handshake_failure" and any(NOT_FOR_THIS in text for text in said):
        return "the server's own certificate isn't for this"
    return certificate(alert, before)


def causes(timeline: list[dict]) -> dict[tuple[str, float], str]:
    """The cause of each alert sent whose cause is known, by its sender and its time."""
    told = {program: messages(timeline, program) for program in PEERS}
    both = [m for own in told.values() for m in own]
    misread = {id(both[i]): both[j]["message"] for i, j in unread(both)}
    chosen = choices(timeline)
    found = {}
    for program, own in told.items():
        again = [e["t"] for e in timeline if (e["program"], e["event"]) == (program, "lab.reconnect")]
        for m in own:
            if m["way"] != "sent" or not m["message"].startswith("Alert "):
                continue
            starts = max((t for t in again if t <= m["t"]), default=float("-inf"))
            before = [e for e in timeline if e["program"] == program and starts <= e.get("t", float("-inf")) <= m["t"]]
            now = [r for r in own if r["connection"] == m["connection"] and r["t"] <= m["t"]]
            made = [c for c in chosen if (c["program"], c["connection"]) == (program, m["connection"])]
            if why := cause(m, before, now, made, misread):
                found[program, m["t"]] = why
    return found
