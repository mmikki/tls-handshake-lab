"""The lab's runs, and what Mbed TLS shows of them, in TLS 1.3 and 1.2."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))

from messages import messages
from run import run

BOTH = "hello/2,hello/1"
FLIGHTS = {  # what each side sends up to its Finished
    "1.3": (
        ["ClientHello", "ChangeCipherSpec", "Finished"],
        ["ServerHello", "ChangeCipherSpec", "EncryptedExtensions", "Certificate", "CertificateVerify", "Finished"],
    ),
    "1.2": (
        ["ClientHello", "ClientKeyExchange", "ChangeCipherSpec", "Finished"],
        ["ServerHello", "Certificate", "ServerKeyExchange", "ServerHelloDone", "ChangeCipherSpec", "Finished"],
    ),
}
IN_THE_CLEAR = {
    "1.3": {"ClientHello", "ServerHello", "ChangeCipherSpec"},
    "1.2": {*FLIGHTS["1.2"][0], *FLIGHTS["1.2"][1]} - {"Finished"},
}
each_version = pytest.mark.parametrize("tls", ["1.3", "1.2"])


def seen(timeline, program, way):
    return [(m["message"], m["encrypted"], m["bytes"]) for m in messages(timeline, program) if m["way"] == way]


def sent_and_received(timeline, sender, receiver):
    """What one side sent, checked byte for byte against what the other got."""
    sent, got = seen(timeline, sender, "sent"), seen(timeline, receiver, "received")
    assert got == sent[: len(got)]  # a side that has its answer needn't read the last alert
    assert all(name == "Alert close_notify" for name, _, _ in sent[len(got) :])
    return [name for name, _, _ in sent]


def find(timeline, event, program):
    return [e for e in timeline if e["event"] == event and e["program"] == program]


@each_version
@pytest.mark.parametrize(
    "sni, alpn, chosen, answer",
    [
        ("api.example", BOTH, "hello/2", '{"hello":"world","host":"api.example"}'),
        ("shop.example", "hello/1", "hello/1", "hello world from shop.example"),
    ],
)
def test_sni_picks_the_certificate_and_alpn_the_protocol(tls, sni, alpn, chosen, answer):
    _, timeline = run(sni, alpn, BOTH, tls)
    assert not [e for e in timeline if e["event"] in ("lab.failed", "lab.text")]
    from_client = sent_and_received(timeline, "client", "server")
    from_server = sent_and_received(timeline, "server", "client")
    client_flight, server_flight = FLIGHTS[tls]
    assert from_client[: len(client_flight) + 1] == [*client_flight, "ApplicationData"]
    assert from_server[: len(server_flight)] == server_flight
    for program in ("client", "server"):
        assert {name for name, encrypted, _ in seen(timeline, program, "sent") if not encrypted} <= IN_THE_CLEAR[tls]
        connected = find(timeline, "tls.connected", program)[0]
        assert (connected["version"], connected["alpn"]) == (f"TLSv{tls}", chosen)
        assert find(timeline, "app.answer", program)[0]["text"] == answer
    assert find(timeline, "tls.sni", "server")[0]["chosen"] == sni
    checks = [(e["subject"], e["flags"]) for e in find(timeline, "cert.checked", "client")]
    assert checks == [("CN=Lab Root", 0), ("CN=Lab Intermediate", 0), (f"CN={sni}", 0)]
    secrets = [{e["name"]: e["secret"] for e in find(timeline, "tls.secret", p)} for p in ("client", "server")]
    assert secrets[0] == secrets[1]
    assert len(secrets[0]) == {"1.3": 4, "1.2": 1}[tls]


@each_version
@pytest.mark.parametrize(
    "sni, alpn, alert",
    [
        ("other.example", BOTH, "Alert unrecognized_name"),
        ("api.example", "hello/9", "Alert no_application_protocol"),
    ],
)
def test_nothing_in_common_ends_in_the_right_alert(tls, sni, alpn, alert):
    _, timeline = run(sni, alpn, BOTH, tls)
    assert sent_and_received(timeline, "client", "server") == ["ClientHello"]
    assert sent_and_received(timeline, "server", "client") == [alert]
    assert find(timeline, "lab.failed", "client") and find(timeline, "lab.failed", "server")
    assert not find(timeline, "tls.connected", "client")


LEAF, MIDDLE, ROOT, ANOTHER = "CN=api.example", "CN=Lab Intermediate", "CN=Lab Root", "CN=Another Root"
GOOD_CHAIN = [
    (LEAF, ROOT, "trusted", "other name"),
    (LEAF, MIDDLE, "sent", "issuer"),
    (MIDDLE, ROOT, "trusted", "issuer"),
]


@each_version
@pytest.mark.parametrize(
    "broken, refused, flag, alert, issuers",
    [
        ("expired", LEAF, 0x01, "certificate_expired", GOOD_CHAIN),
        ("not-yet-valid", LEAF, 0x200, "certificate_unknown", GOOD_CHAIN),
        ("wrong-name", LEAF, 0x04, "bad_certificate", GOOD_CHAIN),
        # The next three have the same flag and alert: only the issuers tried
        # tell them apart (patches/0001).
        ("bad-signature", LEAF, 0x08, "unknown_ca",
         [GOOD_CHAIN[0], (LEAF, MIDDLE, "sent", "bad signature"), GOOD_CHAIN[2]]),
        ("missing-intermediate", LEAF, 0x08, "unknown_ca", [GOOD_CHAIN[0], (LEAF, "", "", "no issuer found")]),
        ("untrusted-root", MIDDLE, 0x08, "unknown_ca",
         [(LEAF, ANOTHER, "trusted", "other name"), GOOD_CHAIN[1],
          (MIDDLE, ANOTHER, "trusted", "other name"), (MIDDLE, "", "", "no issuer found")]),
    ],
)  # fmt: skip
def test_a_broken_certificate_is_refused_for_its_own_reason(tls, broken, refused, flag, alert, issuers):
    _, timeline = run("api.example", BOTH, BOTH, tls, broken)
    tried = [(e["subject"], e["candidate"], e["from"], e["result"]) for e in find(timeline, "cert.issuer", "client")]
    assert tried == issuers
    problems = {e["subject"]: e["flags"] for e in find(timeline, "cert.checked", "client") if e["flags"]}
    assert problems == {refused: flag}
    assert [(name, enc) for name, enc, _ in seen(timeline, "client", "sent")][1:] == [(f"Alert {alert}", False)]
    assert not find(timeline, "tls.connected", "client")
    # TLS 1.3's server already expects encrypted records, so it can't read an
    # alert in the clear, and never learns the reason.
    last = seen(timeline, "server", "received")[-1][0]
    assert last == ("unreadable record" if tls == "1.3" else f"Alert {alert}")


@each_version
def test_a_certificate_for_clients_is_never_sent(tls):
    _, timeline = run("api.example", BOTH, BOTH, tls, "wrong-usage")
    assert sent_and_received(timeline, "client", "server") == ["ClientHello"]
    assert "Alert handshake_failure" in sent_and_received(timeline, "server", "client")
    assert not find(timeline, "cert.checked", "client")
