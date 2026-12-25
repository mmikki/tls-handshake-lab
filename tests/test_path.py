"""Someone on the path, without keys, who tries to make the two speak an older TLS (LES-10)."""

import subprocess

import changer
import pytest
import run as runner
from compare import facts, worked
from conftest import find, run
from messages import messages
from records import records
from report import for_the_lab, sequence
from scenario import checked
from test_wireshark import packets

BOTH = {"tls": "1.3,1.2"}
OLDER, UNMARKED = BOTH | {"path": "older"}, BOTH | {"path": "unmarked"}
NO_MARK = OLDER | {"server_tls": "1.2"}
CAUSE = "What caused them"
each = pytest.mark.parametrize("choices", [OLDER, UNMARKED, NO_MARK], ids=["older", "unmarked", "no mark"])


def hello(timeline, program, message, way):
    return next(m for m in messages(timeline, program) if (m["message"], m["way"]) == (message, way))


def steps(directory):
    return for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))


@pytest.mark.parametrize(
    "choices, why",
    [
        (OLDER, "the server's mark, which says that it was asked for less than TLS 1.3"),
        (UNMARKED, "the server's signature doesn't fit what the client saw"),
        (NO_MARK, "it couldn't read the client's Finished"),
        (OLDER | {"key": "rsa3072"}, "the server's mark, which says that it was asked for less than TLS 1.3"),
        (UNMARKED | {"key": "rsa3072"}, "the server's signature doesn't fit what the client saw"),
        (UNMARKED | {"checks": "nothing"}, "the server's signature doesn't fit what the client saw"),
    ],
    ids=str,
)
def test_the_two_notice_and_the_page_says_how(choices, why):
    _, timeline = run(**choices)
    assert not worked(timeline) and facts(timeline)[CAUSE] == why
    assert not [e for e in timeline if e["event"] in ("app.request", "app.answer", "lab.timeout")]
    assert find(timeline, "lab.done", "attacker")
    assert not [e for e in timeline if e["event"] == "lab.failed" and "UNKNOWN" in e["error"]]


def test_without_the_attacker_the_same_two_speak_tls_1_3():
    _, timeline = run(**BOTH)
    assert worked(timeline) and facts(timeline)["TLS version"] == "TLS 1.3"


@each
def test_only_the_offer_is_changed_and_the_mark_if_so(choices):
    _, timeline = run(**choices)
    wrote, got = (hello(timeline, p, "ClientHello", w) for p, w in (("client", "sent"), ("server", "received")))
    assert wrote["fields"]["versions"] == "TLS 1.3, TLS 1.2" and got["fields"]["versions"] == "TLS 1.2"
    assert {k: v for k, v in wrote["fields"].items() if k != "versions"} == {
        k: v for k, v in got["fields"].items() if k != "versions"
    }
    wrote, got = (hello(timeline, p, "ServerHello", w) for p, w in (("server", "sent"), ("client", "received")))
    assert ("downgrade" in wrote["fields"]) == (choices is not NO_MARK)
    assert (wrote["bytes"] != got["bytes"]) == (choices is UNMARKED)
    assert "downgrade" not in got["fields"] or choices is OLDER
    differ = [i for i, (a, b) in enumerate(zip(wrote["bytes"], got["bytes"], strict=True)) if a != b]
    assert not differ or (differ[0], differ[-1]) == (4 + 2 + 24, 4 + 2 + 31)  # the last 8 bytes of the random value


@each
def test_what_passes_unchanged_goes_from_one_side_to_the_other(choices):
    _, timeline = run(**choices)
    altered = {"offer": "ClientHello", "mark": "ServerHello"}
    theirs = [altered[e["what"]] for e in find(timeline, "wire.changed", "attacker")]
    assert theirs == ["ClientHello", "ServerHello"][: 2 if choices is UNMARKED else 1]
    for program in ("client", "server"):
        for m in messages(timeline, program):
            assert (m["peer"] == "attacker") == (m["message"] in theirs)
    assert [(m["message"], m["way"]) for m in messages(timeline, "attacker")] == [
        (name, way) for name in theirs for way in ("received", "sent")
    ]
    assert [r["holds"] for r in records(timeline, "attacker")] == [name for name in theirs for _ in range(2)]


@each
def test_the_diagram_shows_the_change_where_it_happens(choices):
    directory, _ = run(**choices)
    model = steps(directory)
    assert [(p["id"], p["role"]) for p in model["participants"]] == [
        ("client", "TLS client"), ("attacker", "on the path, without keys"), ("server", "TLS server")]  # fmt: skip
    told = [
        (s["source"], s["target"], s["label"])
        for s in model["steps"]
        if not s["group"] and ("Hello" in s["label"] or "out" in s["label"])
    ]
    expected = [
        ("client", "attacker", "ClientHello"),
        ("attacker", None, "strikes out TLS 1.3"),
        ("attacker", "server", "ClientHello"),
    ]
    if choices is UNMARKED:
        expected += [("server", "attacker", "ServerHello"), ("attacker", None, "wipes out the mark"), ("attacker", "client", "ServerHello")]  # fmt: skip
    else:
        expected.append(("server", "client", "ServerHello"))
    assert [t for t in told if t[2] != "ServerHelloDone"] == expected


@each
def test_every_step_is_explained_as_it_was(choices):
    directory, _ = run(**choices)
    texts = [
        (s["label"], " ".join(s["about"]["text"]))
        for s in steps(directory)["steps"]
        if s.get("about") and s["group"] != "packets"
    ]
    whole = " ".join(text for _, text in texts)
    for wrong in (
        "None",
        ": .",
        "ticket",
        "session's ID",
        "the key that the client named",
        "this client doesn't offer it",
    ):
        assert wrong not in whole, wrong
    alert = next(text for label, text in texts if label.startswith("Alert "))
    says = {"older": "must have struck it out", "unmarked": "The server signs its key share"}
    assert (says[choices["path"]] if choices is not NO_MARK else "each side has keys of its own") in alert


@each
def test_the_capture_has_what_each_side_saw(choices):
    directory, timeline = run(**choices)
    streams = {}
    for _, source, target, _, _, _, data in packets(directory):
        port, way = (source, "client") if target == 4433 else (target, "server")
        streams.setdefault(port, {"client": b"", "server": b""})[way] += data
    clients, servers = streams.values()
    offer = find(timeline, "wire.changed", "attacker")[0]
    assert clients["client"].startswith(bytes.fromhex(offer["was"]))
    assert servers["client"].startswith(bytes.fromhex(offer["now"]))
    assert (clients["server"] != servers["server"]) == (choices is UNMARKED)
    assert (b"DOWNGRD\x01" in clients["server"]) == (choices is OLDER)


def test_the_attacker_is_given_nothing(monkeypatch):
    calls, real = [], subprocess.Popen

    def note(command, *args, **kwargs):
        calls.append((command, kwargs))
        return real(command, *args, **kwargs)

    monkeypatch.setattr(runner.subprocess, "Popen", note)
    run(**UNMARKED)
    ((command, more),) = [c for c in calls if "/lab/changer.py" in c[0]]
    server = command[command.index("--name") + 1].removesuffix("attacker") + "server"
    closed = runner.closed(f"container:{server}")
    assert command[: len(closed)] == closed and "--volume" not in command and "input" not in more
    assert command[-5:] == ["/lab/changer.py", runner.BETWEEN, "localhost", runner.PORT, "unmarked"]


def test_a_random_value_without_the_mark_is_left_alone():
    record = bytes(range(200))
    assert changer.unmarked(record) == record
    marked = record[: changer.RANDOM.stop - 8] + changer.MARK + record[changer.RANDOM.stop :]
    now = changer.unmarked(marked)
    assert len(now) == len(marked) and changer.MARK not in now


@pytest.mark.parametrize(
    "choices, why",
    [
        ({"path": "older"}, "has to offer both"),
        ({"tls": "1.2", "path": "older"}, "has to offer both"),
        (OLDER | {"server_tls": "1.3"}, "the server to take 1.2"),
        (OLDER | {"psk": "same"}, "leave out the pre-shared key"),
        (OLDER | {"psk": "same", "leak": "between"}, "leave out the pre-shared key"),
        (OLDER | {"resume": "yes"}, "don't connect again"),
    ],
)
def test_what_it_cant_go_with_is_refused(choices, why):
    with pytest.raises(ValueError, match=why):
        checked(choices)
