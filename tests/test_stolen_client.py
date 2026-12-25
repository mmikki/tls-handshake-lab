"""Someone with the key of the client's certificate (LES-13), who connects as the client: before and after the server
knows that it was revoked."""

import subprocess

import pytest
import run as runner
from causes import causes
from compare import facts, failures, worked
from conftest import each_version, find, run
from cryptography import x509
from explain import POSES, POSES_BY_CERTIFICATE
from keys import keys
from messages import messages
from report import for_the_lab, sequence
from scenario import checked

MUTUAL = {"client_auth": "required", "client_cert": "good"}
POSING, REVOKED = MUTUAL | {"stolen_client": "posing"}, MUTUAL | {"stolen_client": "revoked"}
GOOD_FOR, SIZE = "What the leaked key was good for", "Bytes of handshake messages"


def drawn(directory):
    return for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))


def said(timeline, program, connection):
    return [(m["way"], m["message"]) for m in messages(timeline, program) if m["connection"] == connection]


@each_version
@pytest.mark.parametrize("key", ["p256", "rsa2048"])
def test_the_server_takes_the_attacker_for_the_client(tls, key):
    _, timeline = run(tls=tls, client_key=key, **POSING)
    assert worked(timeline) and not failures(timeline)
    answers = [find(timeline, "app.answer", p)[0]["text"] for p in ("client", "attacker")]
    assert answers[0] == answers[1] and '"client":"CN=device-1"' in answers[0]
    # The two connections have the same messages: nothing gives the attacker away.
    assert said(timeline, "client", 1) == said(timeline, "attacker", 2)
    assert said(timeline, "server", 1) == said(timeline, "server", 2)
    assert facts(timeline)[GOOD_FOR] == "posing as the client"
    assert {e["result"] for e in find(timeline, "cert.check", "server")} == {"good"}


@each_version
def test_the_attacker_s_keys_are_the_server_s_and_new(tls):
    _, timeline = run(tls=tls, **POSING)
    found = {}
    for program in ("client", "server", "attacker"):
        for k in keys(timeline, program):
            found.setdefault((program, k["connection"]), {})[k["name"]] = k.get("details") or k["secret"]
    assert found["attacker", 2] == found["server", 2] and found["client", 1] == found["server", 1]
    assert found["client", 1]["master secret"] != found["attacker", 2]["master secret"]


@each_version
def test_a_server_with_the_new_list_refuses_them(tls):
    directory, timeline = run(tls=tls, **REVOKED)
    # The client was served before, and the server ends well: it has refused someone else.
    assert worked(timeline) and not failures(timeline) and find(timeline, "app.answer", "client")
    assert not find(timeline, "app.answer", "attacker") and facts(timeline)[GOOD_FOR] == "nothing"
    assert len(find(timeline, "app.answer", "server")) == 1
    (check,) = [e for e in find(timeline, "cert.check", "server") if e["check"] == "revocation"]
    assert (check["subject"], check["result"]) == ("CN=device-1", "revoked")
    refusal = next(m for m in messages(timeline, "server") if m["fields"].get("alert_level") == "fatal")
    assert (refusal["message"], refusal["connection"]) == ("Alert certificate_revoked", 2)
    assert causes(timeline)["server", refusal["t"]] == "device-1: revoked"
    # What the list says, as another library reads it.
    crl = x509.load_pem_x509_crl((directory / "certs" / "devices.crl").read_bytes())
    own = x509.load_pem_x509_certificate((directory / "certs" / "device.crt").read_bytes())
    issuer = x509.load_pem_x509_certificate((directory / "certs" / "devices.crt").read_bytes())
    assert crl.is_signature_valid(issuer.public_key()) and [e.serial_number for e in crl] == [own.serial_number]
    assert find(timeline, "lab.lists", "server")[0]["issuer"] == crl.issuer.rfc4514_string()


@each_version
@pytest.mark.parametrize("choices", [POSING, REVOKED], ids=["posing", "revoked"])
def test_what_is_told_of_the_run_is_the_client_s_own_connection(tls, choices):
    ours, plain = facts(run(tls=tls, **choices)[1]), facts(run(tls=tls, **MUTUAL)[1])
    assert {name for name in ours if ours[name] != plain[name]} - {SIZE} == {GOOD_FOR}


@each_version
def test_the_theft_the_list_and_the_refusal_come_in_that_order(tls):
    _, timeline = run(tls=tls, **REVOKED)
    at = [min(e["t"] for e in find(timeline, event, program)) for event, program in (
        ("lab.done", "client"), ("lab.stolen", "attacker"), ("lab.lists", "server"), ("lab.failed", "server"))]  # fmt: skip
    assert at[1:] == sorted(at[1:])
    assert find(timeline, "lab.stolen", "attacker")[0]["t"] > find(timeline, "app.answer", "server")[0]["t"]


@each_version
@pytest.mark.parametrize("choices", [POSING, REVOKED], ids=["posing", "revoked"])
def test_the_diagram_says_who_the_attacker_is(tls, choices):
    model = drawn(run(tls=tls, **choices)[0])
    assert [(p["id"], p["role"]) for p in model["participants"]][2] == ("attacker", "with the client's key")
    texts = [(s, " ".join(s["about"]["text"])) for s in model["steps"] if s.get("about")]
    assert not [text for _, text in texts if POSES in text or "pre-shared" in text or "None" in text]
    for s, text in texts:
        by_server = s["record"]["attributes"].get("event") == "tls.received"
        if s["source"] == "attacker" and s["label"] not in ("gets the client's key", "certificate not checked"):
            assert text.startswith(POSES_BY_CERTIFICATE) or by_server
            assert "read the client's" not in text  # whose record it couldn't read: the server's
    done = [text for s, text in texts if (s["source"], s["label"]) == ("server", "handshake done")]
    assert ["this is someone else" in text for text in done] == [False, True][: len(done)]
    assert len(done) == (2 if choices is POSING else 1)
    if choices is REVOKED:
        (text,) = [text for s, text in texts if s["label"] == "gets a new list"]
        assert "the real device would be refused from now on too" in text


@pytest.mark.parametrize("choices", [POSING, REVOKED], ids=["posing", "revoked"])
def test_the_attacker_is_given_the_certificate_with_its_key_and_no_other_file(monkeypatch, choices):
    calls, real = [], subprocess.run

    def note(command, *args, **kwargs):
        calls.append(command)
        return real(command, *args, **kwargs)

    monkeypatch.setattr(runner.subprocess, "run", note)
    directory, _ = run(**choices)
    ((command),) = [c for c in calls if any(str(part).endswith("-attacker") for part in c) and "lab-client" in c]
    assert [command[i + 1] for i, part in enumerate(command) if part == "--volume"] == [f"{directory / 'leaked'}:/certs:ro,Z"]  # fmt: skip
    assert {p.name for p in (directory / "leaked").iterdir()} == {"device.crt", "device.key"}
    assert command[: len(runner.closed("x"))] == runner.closed(f"container:{command[command.index('--name') + 1].removesuffix('attacker')}server")  # fmt: skip


def test_if_the_server_refuses_the_client_the_attacker_does_not_try():
    _, timeline = run(client_auth="required", client_cert="expired", stolen_client="posing")
    assert not worked(timeline) and not [e for e in timeline if e["program"] == "attacker"]


@pytest.mark.parametrize("choices", [
    {}, {"client_cert": "good"}, {"client_auth": "required"}, {"client_auth": "optional", "client_cert": "good"},
    MUTUAL | {"resume": "yes"}, MUTUAL | {"stolen": "later"}, MUTUAL | {"tls": "1.3,1.2", "path": "older"},
], ids=str)  # fmt: skip
def test_the_choice_needs_a_certificate_that_the_server_demands_and_no_one_else(choices):
    with pytest.raises(ValueError, match="the client"):
        checked(choices | {"stolen_client": "posing"})
