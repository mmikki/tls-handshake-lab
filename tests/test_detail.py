"""What a diagram shows from the start, and on request (VIS-5), and the
library's states, which are among the latter (TLS-3)."""

from itertools import pairwise

import pytest
from conftest import each_version, find, run
from explain import MAYBE, STATES, SURE, WORK, state
from messages import messages
from report import CHECKS, CHOICES, INTERNAL, KEYS, WORDS, for_the_lab, sequence

LAST = "TLS1_3_NEW_SESSION_TICKET"
GOOD = {"client_auth": "required", "client_cert": "good"}
SETUPS = [
    {}, GOOD, {"client_auth": "optional"}, {"resume": "yes"}, {"resume": "lost"}, {"resume": "id"},
    {"psk": "same"}, {"psk": "same", "fresh": "none", "leak": "later"}, {"server_groups": "secp256r1"}, {"resume": "yes", "early": "yes"}, GOOD | {"server_groups": "secp256r1"},
]  # fmt: skip


def steps(directory):
    return for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["steps"]


def kind(step):
    return step["record"]["attributes"].get("event")


@each_version
@pytest.mark.parametrize("resume", ["", "yes"])
def test_a_diagram_starts_with_the_messages_and_how_it_ended(tls, resume):
    shown = [s for s in steps(run(tls=tls, resume=resume)[0]) if not s["group"] and s["kind"] != "marker"]
    again = {"lab.reconnect"} if resume else set()
    assert {kind(s) for s in shown if s["kind"] == "note"} == {"tls.connected", "app.request", "app.answer"} | again
    assert len([s for s in shown if s["kind"] == "arrow"]) > len(shown) / 2


@each_version
def test_each_box_adds_its_own_steps(tls):
    found = {}
    for step in steps(run(tls=tls, **GOOD)[0]):
        found.setdefault(step["group"], set()).add(kind(step))
    assert found[CHOICES] == {"tls.sni", "tls.choice"}
    assert found[CHECKS] == {"cert.issuer", "cert.check", "cert.checked"}
    assert found[KEYS] == {"tls.keys", "tls.derived"}
    assert found[INTERNAL] == {
        "tls.settings",
        "tls.state",
        "tls.record",
        "tls.received",
        "lab.started",
        "lab.listening",
        "lab.done",
    }
    assert set(found) == {"", CHOICES, CHECKS, KEYS, INTERNAL}
    page = (run(tls=tls)[0] / "handshake.html").read_text()
    assert all(WORDS[group] in page for group in (CHOICES, CHECKS, KEYS, INTERNAL))


@pytest.mark.parametrize("choices, label", [
    ({"broken": "expired"}, "api.example: valid now?"), ({"broken": "bad-signature"}, "who issued api.example?"),
    ({"broken": "wrong-usage-sent"}, "api.example: meant for servers?"), ({"sni": "other.example"}, "SNI: other.example"),
    ({"alpn": "hello/1", "server_alpn": "hello/2"}, "no protocol to choose"),
    ({"alpn": "none", "no_alpn": "refuse"}, "no protocol named"),
    ({"ciphers": "aes128", "server_ciphers": "chacha20"}, "no cipher suite to choose"),
    ({"psk": "unknown"}, "a key for device-1?"), ({"checks": "nothing"}, "certificate not checked"),
], ids=str)  # fmt: skip
@each_version
def test_what_went_wrong_is_shown_whatever_is_ticked(tls, choices, label):
    drawn = [s for s in steps(run(tls=tls, **choices)[0]) if s["kind"] == "note" and s["group"] != INTERNAL]
    red = [s for s in drawn if s["style"] == "rejected"]
    assert label in [s["label"] for s in red]
    assert {s["group"] for s in red} == {""}


@each_version
@pytest.mark.parametrize("choices", SETUPS, ids=str)
def test_the_states_are_told_by_name_and_do_what_the_text_says(tls, choices):
    """Between entering a state and leaving it, a side sends or receives the
    message that the text names, or none where the text allows that."""
    _, timeline = run(tls=tls, **choices)
    for program in ("client", "server"):
        own = find(timeline, "tls.state", program)
        assert own[0]["left"] == "HELLO_REQUEST" and any(e["entered"] in ("HANDSHAKE_OVER", LAST) for e in own)
        told = messages(timeline, program)
        for entered, left in pairwise(own):
            if left["left"] == "HELLO_REQUEST":
                continue  # the next connection
            name = entered["entered"]
            assert left["left"] == name  # none is skipped
            seen = [m for m in told if entered["t"] < m["t"] <= left["t"]]
            text = state(entered, tls == "1.3")["text"].partition("\n")[0]
            assert text.startswith(f"The {program}'s Mbed TLS is done with {entered['left']}, and goes on to {name}: ")
            if name not in STATES:
                assert name in WORK and not seen
                continue
            message = STATES[name][1]
            names = {m["message"] for m in seen}
            assert message in text
            if message in names:
                (way,) = {m["way"] for m in seen if m["message"] == message}
                assert ("it sends its" if way == "sent" else "it waits for the") in text
            elif not (name == "SERVER_HELLO" and "HelloRetryRequest" in names):
                # Mbed TLS reads a message to see that it isn't the one that this
                # state is for, or has read it already in the state before.
                assert name in MAYBE | {"SERVER_HELLO_DONE"}
                assert "if this handshake has one" in text or (tls == "1.3" and name in SURE) or program == "client"


def test_a_state_without_words_still_has_its_name():
    e = {"program": "client", "left": "SERVER_HELLO", "entered": "END_OF_EARLY_DATA"}
    assert "END_OF_EARLY_DATA" in state(e, True)["text"]


@each_version
def test_the_states_are_explained_in_the_diagram(tls):
    drawn = [s for s in steps(run(tls=tls)[0]) if kind(s) == "tls.state"]
    assert drawn[0]["label"] == "goes on to CLIENT_HELLO" and drawn[0]["detail"] == "done with HELLO_REQUEST"
    assert all(s["about"]["links"] for s in drawn)
