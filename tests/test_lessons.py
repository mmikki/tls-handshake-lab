"""Each lesson shows what its text says (QUA-3), so that a new Mbed TLS or a
change of the lab can't make a lesson untrue without a test failing."""

import json
import re

import pytest
from choices import ages
from compare import dangers, facts, why_not, worked
from conftest import find, run
from forecast import conflicts
from messages import messages
from report import COLOURS, CONNECTED, REFUSED, UNSAFE, for_the_lab, sequence
from scenario import PRESETS, checked

VERSION = "TLS version"
OUTCOME, ALERTS = "The outcome", "The alerts that ended it"
TRIPS, CHECKED = "Round trips before the client's request", "Certificates the client checked"
ORDERS = "Orders the server did"
LEAKED = "What the leaked key was good for"
READABLE, SPOKEN = "What anyone on the path can read", "Application protocol"
WORKED = {OUTCOME: "the client got its answer", ALERTS: "none", TRIPS: "1", CHECKED: "3", SPOKEN: "hello/2"}
UNREAD = "; bad_record_mac, from the server"  # the server can't read a TLS 1.3 client's alert


def results(timeline):
    return [e["result"] for e in find(timeline, "cert.issuer", "client")]


def answers(timeline):
    return [e["text"] for e in find(timeline, "app.answer", "client")]


def certificate_size(timeline):
    return next(len(m["bytes"]) for m in messages(timeline, "server") if m["message"] == "Certificate")


# For each lesson: what the comparison's table says of it, and what else its
# text promises.
LESSONS = {
    "A handshake that works": (WORKED, lambda t: "issuer" in results(t)),
    "Another host, another certificate": (
        WORKED,
        lambda t: find(t, "cert.checked", "client")[-1]["subject"] == "CN=shop.example",
    ),
    "A host nobody serves": (
        {ALERTS: "unrecognized_name, from the server", CHECKED: "0"},
        lambda t: "Certificate" not in {m["message"] for m in messages(t, "server")},
    ),
    "The server's order decides": (WORKED | {SPOKEN: "hello/1"}, lambda t: answers(t) == ["hello world from api.example"]),
    "The host left unsaid": (
        {ALERTS: "bad_certificate, from the client" + UNREAD},
        lambda t: not find(t, "tls.sni", "server")
        and find(t, "cert.checked", "client")[-1]["subject"] == "CN=shop.example",
    ),
    "No protocol in common": ({ALERTS: "no_application_protocol, from the server"}, None),
    "A protocol left unsaid": (
        {ALERTS: "no_application_protocol, from the server", CHECKED: "0"},
        lambda t: "alpn" not in next(m["fields"] for m in messages(t, "client")) and not answers(t),
    ),
    "A wrong guess": (
        WORKED | {TRIPS: "2"},
        lambda t: "HelloRetryRequest" in {m["message"] for m in messages(t, "server")},
    ),
    "No cipher in common": ({ALERTS: "handshake_failure, from the server"}, None),
    "A forged certificate": (
        {ALERTS: "unknown_ca, from the client" + UNREAD},
        lambda t: "bad signature" in results(t),
    ),
    "A forgotten intermediate": (
        {ALERTS: "unknown_ca, from the client" + UNREAD, CHECKED: "1"},
        lambda t: "no issuer found" in results(t),
    ),
    "A CA out of date": (
        {ALERTS: "certificate_expired, from the client" + UNREAD, CHECKED: "3"},
        lambda t: [e["subject"] for e in find(t, "cert.checked", "client") if e["flags"]] == ["CN=Lab Intermediate"],
    ),
    "A certificate for something else": (
        {ALERTS: "unsupported_certificate, from the client" + UNREAD, CHECKED: "3"},
        lambda t: not any(e["flags"] for e in find(t, "cert.checked", "client")) and find(t, "cert.unfit", "client"),
    ),
    "Revoked, and nobody looked": (
        WORKED,
        lambda t: find(t, "cert.unchecked", "client")[0]["skipped"] == "revocation",
    ),
    "Revoked, and on the list": (
        {ALERTS: "certificate_revoked, from the client" + UNREAD, CHECKED: "3"},
        lambda t: [e["found"][:32] for e in find(t, "cert.check", "client") if e["result"] == "revoked"]
        == ["the list of CN=Lab Intermediate,"],
    ),
    "A list that has run out": (
        {ALERTS: "certificate_unknown, from the client" + UNREAD, CHECKED: "3"},
        lambda t: {e["result"] for e in find(t, "cert.check", "client")} == {"good", "list out of date"},
    ),
    "A name nobody checked": (WORKED, lambda t: find(t, "cert.unchecked", "client")[0]["skipped"] == "name"),
    "A client that checks nothing": (
        WORKED | {CHECKED: "0"},
        lambda t: find(t, "cert.unchecked", "client")[0]["skipped"] == "everything",
    ),
    "One certificate for every host": (
        WORKED,
        lambda t: find(t, "tls.sni", "server")[0]["asked"] == "shop.example"
        and next(m for m in messages(t, "client") if m["message"] == "Certificate")["fields"]["names"] == "*.example",
    ),
    "One part too many": (
        {ALERTS: "bad_certificate, from the client" + UNREAD},
        lambda t: find(t, "tls.sni", "server")[0]["chosen"] == "www.shop.example"
        and [e["found"] for e in find(t, "cert.check", "client") if e["check"] == "name"] == ["*.example"],
    ),
    "The name in its old place": (
        WORKED,
        lambda t: [(e["found"], e["result"]) for e in find(t, "cert.check", "client") if e["check"] == "name"]
        == [("CN=api.example", "good")],
    ),
    "A longer chain, in RSA": (WORKED | {CHECKED: "4"}, lambda t: certificate_size(t) > 3 * certificate_size(run()[1])),
    "The real certificate, in the wrong hands": (
        WORKED | {ORDERS: "1, which the client never gave", LEAKED: "reading and changing the request and the answer"},
        lambda t: {e["result"] for e in find(t, "cert.check", "client")} == {"good"} and find(t, "lab.stolen", "attacker"),
    ),
    "Stolen, revoked, and on the list": (
        {ALERTS: "certificate_revoked, from the client" + UNREAD, CHECKED: "3", ORDERS: "none", LEAKED: "nothing"},
        lambda t: find(t, "lab.stolen", "attacker") and not find(t, "app.request", "attacker") and not messages(t, "server"),
    ),
    "Stolen too late to read": (
        WORKED | {LEAKED: "nothing"},
        lambda t: find(t, "lab.stolen", "attacker") and find(t, "wire.sealed", "attacker"),
    ),
    "A certificate made to order": (
        WORKED | {ORDERS: "1, which the client never gave", LEAKED: "reading and changing the request and the answer"},
        lambda t: {e["result"] for e in find(t, "cert.check", "client")} == {"good"} and find(t, "lab.forged", "attacker"),
    ),
    "The CA itself, revoked": (
        {ALERTS: "certificate_revoked, from the client" + UNREAD, CHECKED: "3", ORDERS: "none", LEAKED: "nothing"},
        lambda t: find(t, "lab.forged", "attacker") and not messages(t, "server")
        and [e["subject"] for e in find(t, "cert.check", "client") if e["result"] == "revoked"] == ["CN=Lab Intermediate"],
    ),
    "The root's own key": (
        WORKED | {CHECKED: "2", ORDERS: "1, which the client never gave", LEAKED: "reading and changing the request and the answer"},
        lambda t: [e["result"] for e in find(t, "cert.check", "client") if e["check"] == "revocation"] == ["good"]
        and find(t, "lab.forged", "attacker")[0]["issuer"] == "CN=Lab Root",
    ),
    "The client proves itself too": (
        WORKED,
        lambda t: '"client":"CN=device-1"' in answers(t)[0]
        and "CertificateVerify" in {m["message"] for m in messages(t, "client") if m["way"] == "sent"},
    ),
    "A client without a certificate": (
        {ALERTS: "no_certificate, from the server; bad_record_mac, from the client"},
        lambda t: find(t, "tls.connected", "client") and not find(t, "tls.connected", "server"),
    ),
    "The device's key, in other hands": (
        WORKED | {LEAKED: "posing as the client"},
        lambda t: find(t, "app.answer", "attacker")[0]["text"] == answers(t)[0] and '"client":"CN=device-1"' in answers(t)[0],
    ),
    "The device's key, revoked in time": (
        WORKED | {LEAKED: "nothing"},
        lambda t: [e["result"] for e in find(t, "cert.check", "server") if e["check"] == "revocation"] == ["revoked"]
        and find(t, "lab.stolen", "attacker") and not find(t, "app.answer", "attacker"),
    ),
    "Connect again, for less": (WORKED | {CHECKED: "0"}, lambda t: len(answers(t)) == 2),
    "A ticket nobody can open": (WORKED, lambda t: len(answers(t)) == 2 and find(t, "lab.ticket_key", "server")),
    "A request sent at once": (
        WORKED | {CHECKED: "0", TRIPS: "0", ORDERS: "1"},
        lambda t: find(t, "tls.early_data", "client")[0]["result"] == "taken",
    ),
    "Too early for this server": (
        WORKED | {CHECKED: "0", TRIPS: "0", ORDERS: "1"},
        lambda t: [e.get("early") for e in find(t, "app.request", "client")] == [None, "yes", None],
    ),
    "One order, done twice": (
        WORKED | {CHECKED: "0", TRIPS: "0", ORDERS: "2, and 1 of them was a copy that an attacker sent"},
        lambda t: [e["text"] for e in find(t, "app.request", "server")] == ["hello?", "order!", "order!"],
    ),
    "Each ticket only once": (
        WORKED | {CHECKED: "0", TRIPS: "0", ORDERS: "1"},
        lambda t: [e["result"] for e in find(t, "tls.ticket", "server")] == ["first use", "used before"],
    ),
    "A copy that comes too late": (
        WORKED | {CHECKED: "0", TRIPS: "0", ORDERS: "1"},
        lambda t: find(t, "wire.waits", "attacker") and ages(t)[0]["off"] > 6000,
    ),
    "The server remembers": (
        WORKED | {CHECKED: "0"},
        lambda t: len(answers(t)) == 2 and find(t, "tls.session", "server")[-1]["result"] == "known",
    ),
    "Who was that client again?": (
        WORKED | {CHECKED: "0"},
        lambda t: ["CN=device-1" in answer for answer in answers(t)] == [True, False],
    ),
    "A key instead of certificates": (
        WORKED | {CHECKED: "0"},
        lambda t: "CertificateVerify" not in {m["message"] for m in messages(t, "client")}
        and find(t, "lab.psk", "client")[0]["key"] == find(t, "lab.psk", "server")[0]["key"],
    ),
    "The right name, the wrong key": (
        {ALERTS: "decrypt_error, from the server"},
        lambda t: find(t, "tls.psk", "server")[0]["result"] == "known"
        and find(t, "lab.psk", "client")[0]["key"] != find(t, "lab.psk", "server")[0]["key"],
    ),
    "The key leaks, and nothing is lost": (
        WORKED | {CHECKED: "0", LEAKED: "nothing"},
        lambda t: find(t, "wire.sealed", "attacker") and "key_share" in messages(t, "client")[0]["fields"],
    ),
    "The key leaks, and all is read": (
        WORKED | {CHECKED: "0", LEAKED: "reading the request and the answer"},
        lambda t: "key_share" not in messages(t, "client")[0]["fields"],
    ),
    "The key leaks, and anyone can be device-1": (
        WORKED | {CHECKED: "0", LEAKED: "posing as the client"},
        lambda t: find(t, "app.answer", "attacker")[0]["text"] == answers(t)[0] and '"client":"device-1"' in answers(t)[0]
        and "key_share" in messages(t, "attacker")[0]["fields"],
    ),
    "The key leaks, and someone is in between": (
        WORKED | {CHECKED: "0", ORDERS: "1, which the client never gave", LEAKED: "reading and changing the request and the answer"},
        lambda t: [e["text"] for e in find(t, "app.request", "client")] == ["hello?"] and "order" not in answers(t)[0],
    ),
    "An older server": (
        WORKED | {TRIPS: "2", VERSION: "TLS 1.2"},
        lambda t: messages(t, "client")[0]["fields"]["versions"] == "TLS 1.3, TLS 1.2",
    ),
    "TLS 1.3, struck out": (
        {ALERTS: "illegal_parameter, from the client", CHECKED: "0", VERSION: "TLS 1.2"},
        lambda t: "downgrade" in next(m["fields"] for m in messages(t, "client") if m["message"] == "ServerHello"),
    ),
    "The mark wiped out too": (
        {ALERTS: "decrypt_error, from the client", CHECKED: "3", VERSION: "TLS 1.2"},
        lambda t: "downgrade" not in next(m["fields"] for m in messages(t, "client") if m["message"] == "ServerHello"),
    ),
    "No mark to wipe out": (
        {ALERTS: "bad_record_mac, from the server", VERSION: "TLS 1.2"},
        lambda t: [e["what"] for e in find(t, "wire.changed", "attacker")] == ["offer"]
        and len({e["secret"] for e in t if e["event"] == "tls.secret"}) == 2,
    ),
    "No version in common": (
        {ALERTS: "protocol_version, from the server", CHECKED: "0"},
        lambda t: not find(t, "tls.sni", "server"),
    ),
    "The older handshake": (
        WORKED | {TRIPS: "2"},
        lambda t: "Certificate" in facts(t)[READABLE].split(", ") and find(t, "tls.connected", "client")[0]["version"] == "TLSv1.2",
    ),
}  # fmt: skip


# The lessons where the client gets its answer and yet something is wrong, and a word of what the diagram says of it.
NOT_SAFE = {
    "A name nobody checked": "whose certificate it was",
    "A client that checks nothing": "didn't check the certificate",
    "Revoked, and nobody looked": "was revoked",
    "The real certificate, in the wrong hands": "in between",
    "A certificate made to order": "in between",
    "The root's own key": "in between",
    "The device's key, in other hands": "took them for the client",
    "One order, done twice": "did the order again",
    "The key leaks, and all is read": "can read it",
    "The key leaks, and anyone can be device-1": "took them for the client",
    "The key leaks, and someone is in between": "in between",
}


def test_every_lesson_is_checked():
    titles = [title for title, _, _ in PRESETS]
    assert sorted(LESSONS) == sorted(titles) and set(NOT_SAFE) <= set(titles)


@pytest.mark.parametrize("title, choices", [(p[0], p[2]) for p in PRESETS], ids=[p[0] for p in PRESETS])
def test_the_diagram_of_a_lesson_says_how_it_ended(title, choices):
    """A connection that someone else reads isn't called a success, nor a refusal that TLS is for a failure."""
    directory, timeline = run(**choices)
    test = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["test"]
    if not worked(timeline):
        assert test["outcome"] == REFUSED and test["message"] == why_not(timeline)
        assert test["message"].startswith(("The client ", "The server ")) and test["message"].endswith(".")
    elif title in NOT_SAFE:
        assert test["outcome"] == UNSAFE and NOT_SAFE[title] in test["message"]
    else:
        assert test["outcome"] == CONNECTED and not test["message"] and not dangers(timeline)
    page = (directory / "handshake.html").read_text()
    drawn = json.loads(re.search(r'id="seq-data">(.*?)</script>', page, re.DOTALL)[1])
    assert drawn["words"]["outcome"] == test["outcome"]
    colour = {CONNECTED: "ok", UNSAFE: "bad", REFUSED: "stim"}[test["outcome"]]  # green, red and orange
    assert drawn["test"]["outcome"] == COLOURS[test["outcome"]]
    style = rf"\.pill\.{drawn['test']['outcome']}\b[^{{}}]*{{[^}}]*color: var\(--{colour}\)"
    assert re.search(style, page)


@pytest.mark.parametrize("title, about, choices", PRESETS, ids=[p[0] for p in PRESETS])
def test_a_lesson_shows_what_it_says(title, about, choices):
    _, timeline = run(**choices)
    expected, also = LESSONS[title]
    came = facts(timeline)
    assert {name: came[name] for name in expected} == expected
    if OUTCOME not in expected:
        assert came[OUTCOME].startswith("it failed: ")
    assert also is None or also(timeline), about
    setup = checked(choices)
    if not setup["broken"]:  # the page warns of the lessons that fail, and of no other (CFG-8)
        assert bool(conflicts(setup)) == came[OUTCOME].startswith("it failed: ")
