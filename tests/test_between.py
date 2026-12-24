"""Someone in between with the client's pre-shared key, whom each side takes for the other (LES-9)."""

import json
import re
import subprocess
from pathlib import Path

import pytest
import run as runner
from compare import facts, failures, worked
from conftest import each_version, find, run
from explain import POSES, SERVES
from keys import keys
from messages import messages
from records import records
from report import for_the_lab, sequence
from test_wireshark import packets

BETWEEN = {"psk": "same", "leak": "between"}
each_mode = pytest.mark.parametrize("fresh", ["", "none"])
ORDER, GOOD_FOR = "Orders the server did", "What the leaked key was good for"


def of(found, connection):
    return [x for x in found if x["connection"] == connection]


@each_version
@each_mode
@pytest.mark.parametrize("alpn", ["hello/2", "hello/1"])
def test_the_client_asks_for_a_greeting_and_the_server_does_an_order(tls, fresh, alpn):
    _, timeline = run(tls=tls, fresh=fresh, alpn=alpn, **BETWEEN)
    assert worked(timeline) and not failures(timeline)
    asked, done = ([e["text"] for e in find(timeline, "app.request", p)] for p in ("client", "server"))
    assert (asked, done) == (["hello?"], ["order!"])
    assert len(find(timeline, "app.order", "server")) == 1
    plain = find(run(tls=tls, fresh=fresh, alpn=alpn, psk="same")[1], "app.answer", "client")[0]["text"]
    got, sent = (find(timeline, "app.answer", p)[0]["text"] for p in ("client", "server"))
    assert got == plain and "device-1" in got and "order" not in got
    assert "order" in sent and "device-1" in sent


@each_version
def test_the_client_sees_what_it_would_without_the_attacker(tls):
    ours, plain = facts(run(tls=tls, **BETWEEN)[1]), facts(run(tls=tls, psk="same")[1])
    assert {name for name in ours if ours[name] != plain[name]} == {ORDER, GOOD_FOR}
    assert ours[ORDER] == "1, which the client never gave"
    assert ours[GOOD_FOR] == "reading and changing the request and the answer"


@each_version
def test_there_are_two_connections_each_with_its_own_keys(tls):
    _, timeline = run(tls=tls, **BETWEEN)
    found = {}
    for program in ("client", "server", "attacker"):
        for k in keys(timeline, program):
            found.setdefault((program, k["connection"]), {})[k["name"]] = k.get("details") or k["secret"]
    assert set(found) == {("client", 1), ("attacker", 1), ("attacker", 2), ("server", 2)}
    assert found["client", 1] == found["attacker", 1] and found["server", 2] == found["attacker", 2]
    assert found["client", 1]["master secret"] != found["server", 2]["master secret"]


@each_version
def test_what_one_side_sends_the_other_reads(tls):
    _, timeline = run(tls=tls, **BETWEEN)
    for connection, other in ((1, "client"), (2, "server")):
        theirs, own = of(messages(timeline, "attacker"), connection), messages(timeline, other)
        assert {m["peer"] for m in theirs} == {other} and {m["peer"] for m in own} == {"attacker"}
        assert {m["connection"] for m in own} == {connection}
        for a, b in ((theirs, own), (own, theirs)):
            sent = [(m["message"], m["bytes"]) for m in a if m["way"] == "sent"]
            read = [(m["message"], m["bytes"]) for m in b if m["way"] == "received"]
            assert read and sent[: len(read)] == read and len(sent) - len(read) <= 1  # the last close_notify, if so
        sent = {r["details"]["bytes"] for r in of(records(timeline, "attacker"), connection) if r["way"] == "sent"}
        read = {r["details"]["bytes"] for r in records(timeline, other) if r["way"] == "received"}
        assert read and read <= sent
    assert all(r["holds"] for r in records(timeline, "attacker"))


@each_version
def test_the_diagram_has_the_attacker_between_the_two(tls):
    directory, _ = run(tls=tls, **BETWEEN)
    model = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))
    assert [p["id"] for p in model["participants"]] == ["client", "attacker", "server"]
    assert model["participants"][1]["role"] == "in between, with the client's key"
    arrows = [{s["source"], s["target"]} for s in model["steps"] if s["kind"] == "arrow"]
    assert arrows and all("attacker" in pair for pair in arrows)
    red = [(s["source"], s["label"], s["detail"]) for s in model["steps"] if s["kind"] == "note" and s["style"] == "rejected"]  # fmt: skip
    assert [(who, label) for who, label, _ in red] == [
        ("attacker", label)
        for label in ("reads the request", "sends another request", "reads the answer", "sends another answer")
    ]
    assert [text for *_, text in red][:2] == ["hello?", "order!"]


@each_version
def test_each_step_is_explained_as_who_the_attacker_is_there(tls):
    directory, _ = run(tls=tls, **BETWEEN)
    model = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))
    told = {"client": [], "attacker": [], "server": []}
    for s in model["steps"]:
        if s.get("about"):
            text = " ".join(s["about"]["text"])
            told[s["source"]].append((s["label"], s.get("target"), text))
            assert "None" not in text
    for label, target, text in told["attacker"]:
        if target:  # an arrow: the attacker is the server to the client, and the client to the server
            assert text.startswith(SERVES if target == "client" else POSES), label
    for who in ("client", "server"):
        assert not [label for label, target, text in told[who] if target and text.startswith((SERVES, POSES))]
        assert [text for label, _, text in told[who] if label == "handshake done"]
    done = {who: next(text for label, _, text in told[who] if label == "handshake done") for who in told}
    assert "it isn't the server" in done["client"] and "this is someone else" in done["server"]
    assert "never gave one" in next(text for label, _, text in told["server"] if label == "does the order")


def test_the_attacker_is_given_the_key_and_no_other_file(monkeypatch):
    calls, real = [], subprocess.Popen

    def note(command, *args, **kwargs):
        calls.append(command)
        return real(command, *args, **kwargs)

    monkeypatch.setattr(runner.subprocess, "Popen", note)
    directory, _ = run(**BETWEEN)
    ((command),) = [c for c in calls if "lab-between" in c]
    volumes = [command[i + 1] for i, part in enumerate(command) if part == "--volume"]
    assert volumes == [f"{directory / 'leaked'}:/certs:ro,Z"]
    assert [p.name for p in (directory / "leaked").iterdir()] == ["client.psk"]
    assert command[: len(runner.closed("x"))] == runner.closed(f"container:{command[command.index('--name') + 1].removesuffix('attacker')}server")  # fmt: skip


@pytest.mark.parametrize("choices", [{"tls": "1.2", "server_tls": "1.3"}, {"tls": "1.3", "ciphers": "aes128", "server_ciphers": "chacha20"}], ids=["version", "cipher"])  # fmt: skip
def test_if_the_client_can_t_connect_the_server_hears_of_nobody(choices):
    """The attacker takes no more than the server does, so it fails as it would without them, and at once."""
    _, timeline = run(**choices, **BETWEEN)
    assert not worked(timeline)
    assert not messages(timeline, "server") and not find(timeline, "lab.timeout", "server")
    alerts = [name for name in facts(timeline)["The alerts that ended it"].split(", ")]
    assert alerts == facts(run(**choices, psk="same")[1])["The alerts that ended it"].split(", ")
    assert facts(timeline)[GOOD_FOR] == "nothing"


def test_if_the_server_refuses_the_attacker_the_client_gets_no_answer():
    _, timeline = run(sni="other.example", **BETWEEN)
    assert find(timeline, "tls.connected", "client") and not find(timeline, "app.answer", "client")
    assert not worked(timeline) and any(why.startswith("client: ") for why in failures(timeline))
    assert facts(timeline)[GOOD_FOR] == "reading the request"


def test_the_capture_has_both_connections_and_their_keys():
    directory, timeline = run(**BETWEEN)
    streams = {}
    for _, source, target, *_, body in packets(directory):
        streams[source, target] = streams.get((source, target), b"") + body
    assert set(streams) == {(50001, 4433), (4433, 50001), (50002, 4433), (4433, 50002)}
    for connection, way in ((1, (4433, 50001)), (2, (50002, 4433))):
        sent = [r["details"]["bytes"] for r in of(records(timeline, "attacker"), connection) if r["way"] == "sent"]
        assert streams[way].hex() == "".join(sent)
    known = (directory / "keys.log").read_text()
    assert len(re.findall("^SERVER_TRAFFIC_SECRET_0 ", known, re.MULTILINE)) == 2


def test_the_attacker_s_events_say_which_side_they_are():
    directory, timeline = run(**BETWEEN)
    sides = {
        e["event"]: e.get("side") for e in timeline if e["program"] == "attacker" and e["event"].startswith("lab.")
    }
    assert sides == dict.fromkeys(("lab.started", "lab.psk", "lab.listening", "lab.done"))
    assert not [e for e in timeline if e["program"] != "attacker" and "side" in e]
    assert all(json.loads(line) for line in Path(directory / "events.jsonl").read_text().splitlines())
