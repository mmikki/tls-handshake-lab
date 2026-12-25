"""What caused each alert (TLS-7)."""

import pytest
from causes import causes
from compare import facts
from conftest import each_version, run
from messages import messages
from report import for_the_lab, sequence

DEMAND = {"client_auth": "required"}
NO_ROOT = "Lab Intermediate: no issuer found"
IN_BOTH = [
    ({"broken": "expired"}, "client", "certificate_expired", "api.example: expired"),
    ({"broken": "not-yet-valid"}, "client", "certificate_unknown", "api.example: not valid yet"),
    ({"broken": "wrong-name"}, "client", "bad_certificate", "api.example: another name"),
    ({"broken": "bad-signature"}, "client", "unknown_ca", "api.example: bad signature"),
    ({"broken": "missing-intermediate"}, "client", "unknown_ca", "api.example: no issuer found"),
    ({"broken": "untrusted-root"}, "client", "unknown_ca", NO_ROOT),
    ({"broken": "wrong-usage-sent"}, "client", "unsupported_certificate", "api.example: another use"),
    ({"broken": "revoked", "lists": "new"}, "client", "certificate_revoked", "api.example: revoked"),
    ({"lists": "old"}, "client", "certificate_unknown", "Lab Intermediate: list out of date"),
    ({"broken": "wrong-usage"}, "server", "handshake_failure", "the server's own certificate isn't for this"),
    (DEMAND | {"client_cert": "expired"}, "server", "certificate_expired", "device-1: expired"),
    (DEMAND | {"client_cert": "untrusted"}, "server", "unknown_ca", "device-1: no issuer found"),
    (DEMAND | {"client_cert": "wrong-usage"}, "server", "unsupported_certificate", "device-1: another use"),
    ({"key_usage": "encipher"}, "server", "handshake_failure", "the server's own certificate isn't for this"),
    ({"ca_usage": "other"}, "client", "unknown_ca", "api.example: not allowed to sign"),
    (
        {"intermediate_from": "2019-01-01", "intermediate_until": "2020-01-01"},
        "client",
        "certificate_expired",
        "Lab Intermediate: expired",
    ),
    ({"root_from": "2099-01-01"}, "client", "certificate_unknown", "Lab Root: not valid yet"),
    (
        DEMAND | {"client_cert": "good", "client_key_usage": "encipher"},
        "server",
        "unsupported_certificate",
        "device-1: another use",
    ),
    ({"sni": "other.example"}, "server", "unrecognized_name", "no certificate for other.example"),
    ({"alpn": "hello/1", "server_alpn": "hello/2"}, "server", "no_application_protocol", "no protocol in common"),
    ({"alpn": "none", "no_alpn": "refuse"}, "server", "no_application_protocol", "the client named no protocol"),
    ({"alpn": "hello/9", "no_alpn": "refuse"}, "server", "no_application_protocol", "no protocol in common"),
    ({"ciphers": "aes128", "server_ciphers": "chacha20"}, "server", "handshake_failure", "no cipher suite in common"),
]
IN_ONE = [
    ({"tls": "1.3"} | DEMAND, "server", "no_certificate", "the client sent no certificate"),
    ({"tls": "1.3", "psk": "unknown"}, "server", "missing_extension", "no key for device-1"),
    ({"tls": "1.2", "psk": "unknown"}, "server", "unknown_psk_identity", "no key for device-1"),
    ({"tls": "1.3", "psk": "other-key"}, "server", "decrypt_error", "the client's proof doesn't fit the key"),
    ({"tls": "1.3", "psk": "same", "ciphers": "aes256"}, "server", "decrypt_error", "no cipher in common goes with the key"),
    ({"tls": "1.2", "psk": "other-key"}, "server", "bad_record_mac", "it couldn't read the client's Finished"),
    ({"tls": "1.2", "server_tls": "1.3"}, "server", "protocol_version", "no version in common"),
    ({"tls": "1.2", "groups": "secp384r1"}, "client", "unsupported_certificate", "api.example: curve secp256r1 not taken"),
]  # fmt: skip


def told(timeline):
    """(sender, alert, cause) for each alert sent, in order."""
    why = causes(timeline)
    sent = [m for p in ("client", "server") for m in messages(timeline, p)
            if m["way"] == "sent" and m["message"].startswith("Alert ")]  # fmt: skip
    return [(m["program"], m["message"].removeprefix("Alert "), why.get((m["program"], m["t"])))
            for m in sorted(sent, key=lambda m: m["t"])]  # fmt: skip


@pytest.mark.parametrize(
    "choices, sender, alert, cause",
    [({"tls": tls} | choices, *rest) for tls in ("1.3", "1.2") for choices, *rest in IN_BOTH] + IN_ONE,
    ids=str,
)
def test_each_alert_has_its_cause(choices, sender, alert, cause):
    found = told(run(**choices)[1])
    assert found[0] == (sender, alert, cause)
    # In TLS 1.3 the other side can't read some of them, and answers with one of its own.
    for number, (other, answer, why) in enumerate(found[1:]):
        assert number == 0 and other != sender
        assert (answer, why) == ("bad_record_mac", f"it couldn't read the {sender}'s Alert {alert}")


OTHER_ROOT = DEMAND | {"server_trusts": "another"}
OTHER_CURVE = {"tls": "1.2", "groups": "secp384r1"}


@pytest.mark.parametrize("choices, sender, alert, cause, also", [
    (OTHER_ROOT | {"client_cert": "expired"}, "server", "certificate_expired", "device-1: expired", "no issuer found"),
    (OTHER_ROOT | {"client_cert": "wrong-usage"}, "server", "unsupported_certificate", "device-1: another use",
     "no issuer found"),
    (OTHER_CURVE | {"broken": "expired"}, "client", "unsupported_certificate", "api.example: curve secp256r1 not taken",
     "expired"),
    (OTHER_CURVE | {"broken": "wrong-name"}, "client", "bad_certificate", "api.example: another name", "not among them"),
    (OTHER_CURVE | {"broken": "untrusted-root"}, "client", "unsupported_certificate",
     "api.example: curve secp256r1 not taken", "no issuer found"),
], ids=str)  # fmt: skip
def test_of_two_mistakes_the_cause_is_the_one_that_the_alert_is_about(choices, sender, alert, cause, also):
    _, timeline = run(**choices)
    failed = [e["result"] for e in timeline if e["event"] in ("cert.check", "cert.issuer") and e["program"] == sender]
    assert also in failed
    assert told(timeline)[0] == (sender, alert, cause)


@each_version
@pytest.mark.parametrize("choices", [{}, {"resume": "yes"}, {"resume": "lost"}, {"checks": "nothing", "broken": "expired"}], ids=str)  # fmt: skip
def test_the_end_of_a_connection_has_a_cause_too(tls, choices):
    found = told(run(tls=tls, **choices)[1])
    assert len(found) >= 2
    assert set(found) == {
        ("client", "close_notify", "it has its answer"),
        ("server", "close_notify", "its answer is sent"),
    }


def test_an_alert_with_no_known_cause_is_left_without_one():
    _, timeline = run(broken="expired")
    unexplained = [e for e in timeline if e["event"] != "cert.check"]
    assert told(unexplained)[0] == ("client", "certificate_expired", None)


def test_the_diagram_tells_the_cause_where_it_is_known():
    """The sender's alert has it. The other side learns only the alert's name."""
    directory, _ = run(tls="1.2", broken="expired")
    drawn = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["steps"]
    sent, received = [s for s in drawn if s["label"].endswith("Alert certificate_expired")]
    assert sent["kind"] == "arrow" and sent["detail"].startswith("cause=api.example: expired")
    assert "What caused it here: api.example: expired." in " ".join(sent["about"]["text"])
    assert received["source"] == "server" and "cause" not in received["record"]["attributes"]
    assert "only the client knows" in " ".join(received["about"]["text"])


def test_an_alert_that_couldn_t_be_read_isn_t_said_to_have_told_its_name():
    directory, _ = run(broken="expired")
    drawn = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["steps"]
    (received,) = [s for s in drawn if s["label"] == "received Alert certificate_expired"]
    assert "all that the alert says" not in " ".join((received.get("about") or {"text": []})["text"])


def test_a_comparison_tells_the_cause():
    told_of = facts(run(tls="1.2", broken="expired")[1])
    assert told_of["The alerts that ended it"] == "certificate_expired, from the client"
    assert told_of["What caused them"] == "api.example: expired"
    assert facts(run(tls="1.2")[1])["What caused them"] == "none"


def test_a_cause_is_of_its_own_connection():
    """Without its answer on the second, that on the first is no reason to close it."""
    _, timeline = run(resume="yes")
    answers = [e for e in timeline if (e["program"], e["event"]) == ("server", "app.answer")]
    rest = [e for e in timeline if e is not answers[1]]
    assert len(answers) == 2
    assert [why for program, _, why in told(rest) if program == "server"] == ["its answer is sent", None]
