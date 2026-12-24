"""Someone with the client's pre-shared key, who connects as the client (LES-9)."""

import subprocess

import pytest
import run as runner
from compare import facts, failures, worked
from conftest import each_version, find, run
from explain import POSES
from keys import keys
from messages import messages
from records import records
from report import for_the_lab, sequence
from test_wireshark import packets

POSING = {"psk": "same", "leak": "posing"}
each_mode = pytest.mark.parametrize("fresh", ["", "none"])
GOOD_FOR = "What the leaked key was good for"


def steps(directory):
    return for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))


def said(timeline, program, connection):
    return [(m["way"], m["message"]) for m in messages(timeline, program) if m["connection"] == connection]


@each_version
@each_mode
def test_the_server_takes_the_attacker_for_the_client(tls, fresh):
    _, timeline = run(tls=tls, fresh=fresh, **POSING)
    assert worked(timeline) and not failures(timeline)
    answers = [find(timeline, "app.answer", p)[0]["text"] for p in ("client", "attacker")]
    assert answers[0] == answers[1] and '"client":"device-1"' in answers[0]
    assert [(e["identity"], e["result"]) for e in find(timeline, "tls.psk", "server")] == [("device-1", "known")] * 2
    # The two connections have the same messages: nothing gives the attacker away.
    assert said(timeline, "client", 1) == said(timeline, "attacker", 2)
    assert said(timeline, "server", 1) == said(timeline, "server", 2)
    assert facts(timeline)[GOOD_FOR] == "posing as the client"


@each_version
def test_the_attacker_s_keys_are_the_server_s_and_new(tls):
    _, timeline = run(tls=tls, **POSING)
    found = {}
    for program in ("client", "server", "attacker"):
        for k in keys(timeline, program):
            found.setdefault((program, k["connection"]), {})[k["name"]] = k.get("details") or k["secret"]
    assert found["attacker", 2] == found["server", 2] and found["client", 1] == found["server", 1]
    assert found["client", 1]["master secret"] != found["attacker", 2]["master secret"]
    sent = [r["details"]["bytes"] for r in records(timeline, "attacker") if r["way"] == "sent"]
    read = [
        r["details"]["bytes"] for r in records(timeline, "server") if (r["connection"], r["way"]) == (2, "received")
    ]
    assert sent[:-1] == read  # the server is done by the time the last one comes, the client's close_notify
    assert all(r["holds"] for r in records(timeline, "attacker"))


def test_what_is_told_of_the_run_is_the_client_s_own_connection():
    ours, plain = facts(run(**POSING)[1]), facts(run(psk="same")[1])
    assert {name for name in ours if ours[name] != plain[name]} == {GOOD_FOR}


@each_version
def test_the_diagram_draws_the_attacker_s_own_arrows(tls):
    model = steps(run(tls=tls, **POSING)[0])
    assert [(p["id"], p["role"]) for p in model["participants"]][2] == ("attacker", "with the client's key")
    arrows = [(s["source"], s["target"], s["label"]) for s in model["steps"] if s["kind"] == "arrow"]
    theirs = arrows[arrows.index(("attacker", "server", "ClientHello")) :]
    assert all({a, b} == {"attacker", "server"} for a, b, _ in theirs)
    assert not any("attacker" in (a, b) for a, b, _ in arrows[: -len(theirs)])
    shown = {(s["source"], s["label"]): s for s in model["steps"]}
    assert shown["attacker", "got the key for device-1"]["group"] == ""
    assert shown["attacker", "gets the answer"]["style"] == "rejected"
    for s in model["steps"]:
        # What the server sent is told as the server's, on whichever side it is read.
        by_server = s["record"]["attributes"].get("event") == "tls.received"
        if s["source"] == "attacker" and s.get("about") and s["label"] != "got the key for device-1" and not by_server:
            text = " ".join(s["about"]["text"])
            assert text.startswith(POSES) and "The attacker" not in text
    done = [s for s in model["steps"] if (s["source"], s["label"]) == ("server", "handshake done")]
    assert ["this is someone else" in " ".join(s["about"]["text"]) for s in done] == [False, True]


def test_the_attacker_is_given_the_key_and_no_other_file(monkeypatch):
    calls, real = [], subprocess.run

    def note(command, *args, **kwargs):
        calls.append(command)
        return real(command, *args, **kwargs)

    monkeypatch.setattr(runner.subprocess, "run", note)
    directory, _ = run(**POSING)
    ((command),) = [c for c in calls if any(str(part).endswith("-attacker") for part in c) and "lab-client" in c]
    assert command[command.index("--volume") + 1] == f"{directory / 'leaked'}:/certs:ro,Z"
    assert [p.name for p in (directory / "leaked").iterdir()] == ["client.psk"]
    server = next(part for part in command if str(part).startswith("container:"))
    assert server.endswith("-server")


def test_if_the_client_can_t_connect_the_attacker_does_not_try():
    _, timeline = run(tls="1.2", ciphers="aes128", **POSING)
    assert not worked(timeline) and not [e for e in timeline if e["program"] == "attacker"]
    assert facts(timeline)[GOOD_FOR] == "no key leaked"


def test_the_capture_has_the_attacker_s_connection_and_its_keys():
    directory, timeline = run(**POSING)
    streams = {}
    for _, source, target, *_, body in packets(directory):
        streams[source, target] = streams.get((source, target), b"") + body
    assert set(streams) == {(50001, 4433), (4433, 50001), (50002, 4433), (4433, 50002)}
    sent = [r["details"]["bytes"] for r in records(timeline, "attacker") if r["way"] == "sent"]
    assert streams[50002, 4433].hex() == "".join(sent)
    known = (directory / "keys.log").read_text()
    assert all(e["secret"] in known for e in find(timeline, "tls.secret", "attacker"))
