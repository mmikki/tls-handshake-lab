"""The lab's first runs, and what Mbed TLS's debug output shows of them."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))

from messages import messages
from run import run

BOTH = "hello/2,hello/1"
FLIGHT = ["ServerHello", "ChangeCipherSpec", "EncryptedExtensions", "Certificate", "CertificateVerify", "Finished"]


def sent_and_received(timeline, sender, receiver):
    """What one side sent, checked byte for byte against what the other got."""
    sent = [(m["message"], m["encrypted"], m["bytes"]) for m in messages(timeline, sender) if m["way"] == "sent"]
    got = [(m["message"], m["encrypted"], m["bytes"]) for m in messages(timeline, receiver) if m["way"] == "received"]
    assert got == sent[: len(got)]  # a side that has its answer needn't read the last alert
    assert all(name == "Alert close_notify" for name, _, _ in sent[len(got) :])
    return [name for name, _, _ in sent]


def find(timeline, event, program):
    return [e for e in timeline if e["event"] == event and e["program"] == program]


@pytest.mark.parametrize(
    "sni, alpn, chosen, answer",
    [
        ("api.example", BOTH, "hello/2", '{"hello":"world","host":"api.example"}'),
        ("shop.example", "hello/1", "hello/1", "hello world from shop.example"),
    ],
)
def test_sni_picks_the_certificate_and_alpn_the_protocol(sni, alpn, chosen, answer):
    _, timeline = run(sni, alpn, BOTH)
    assert not [e for e in timeline if e["event"] in ("lab.failed", "lab.text")]
    from_client = sent_and_received(timeline, "client", "server")
    from_server = sent_and_received(timeline, "server", "client")
    assert from_client[:4] == ["ClientHello", "ChangeCipherSpec", "Finished", "ApplicationData"]
    assert from_server[: len(FLIGHT)] == FLIGHT
    assert find(timeline, "tls.sni", "server")[0]["chosen"] == sni
    for program in ("client", "server"):
        assert find(timeline, "tls.connected", program)[0]["alpn"] == chosen
        assert find(timeline, "app.answer", program)[0]["text"] == answer
    checks = [(e["subject"], e["flags"]) for e in find(timeline, "cert.checked", "client")]
    assert checks == [("CN=Lab Root", 0), ("CN=Lab Intermediate", 0), (f"CN={sni}", 0)]
    secrets = [{e["name"]: e["secret"] for e in find(timeline, "tls.secret", p)} for p in ("client", "server")]
    assert secrets[0] == secrets[1] and len(secrets[0]) == 4


@pytest.mark.parametrize(
    "sni, alpn, alert",
    [
        ("other.example", BOTH, "Alert unrecognized_name"),
        ("api.example", "hello/9", "Alert no_application_protocol"),
    ],
)
def test_nothing_in_common_ends_in_the_right_alert(sni, alpn, alert):
    _, timeline = run(sni, alpn, BOTH)
    assert sent_and_received(timeline, "client", "server") == ["ClientHello"]
    assert sent_and_received(timeline, "server", "client") == [alert]
    assert find(timeline, "lab.failed", "client") and find(timeline, "lab.failed", "server")
    assert not find(timeline, "tls.connected", "client")
