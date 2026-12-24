"""Early data (0-RTT), and someone who sends a copy of it (LES-8)."""

import subprocess

import pytest
import run as runner
from choices import ages
from compare import facts, failures, worked
from conftest import each_version, find, run
from forecast import conflicts
from keys import keys
from messages import messages
from records import EARLY_KEYS, records
from report import for_the_lab, sequence
from scenario import checked
from test_keys import HASHES, expand, transcript
from test_wireshark import packets

EARLY = {"resume": "yes", "early": "yes"}
COPIED = {"resume": "yes", "early": "replayed"}
ONCE = {"resume": "yes", "early": "once"}
LATE = {"resume": "yes", "early": "late"}
AGAIN = {"server_groups": "secp256r1"}  # it leads to a HelloRetryRequest


def told(timeline, program, connection, way="sent"):
    return [m for m in messages(timeline, program) if (m["connection"], m["way"]) == (connection, way)]


def data(timeline, program, connection, way="sent"):
    """How each piece of data was sent or read: as early data, or ""."""
    found = told(timeline, program, connection, way)
    return [m["fields"].get("early", "") for m in found if m["message"] == "ApplicationData"]


def orders(timeline):
    return [e["orders"] for e in find(timeline, "app.order", "server")]


def steps(directory):
    return for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))


def test_the_server_acts_on_the_request_before_the_handshake_is_over():
    _, timeline = run(**EARLY)
    assert worked(timeline) and orders(timeline) == ["1"]
    assert data(timeline, "client", 2) == ["yes"] and data(timeline, "server", 2, "received") == ["taken"]
    names = [m["message"] for m in told(timeline, "client", 2)]
    assert names[:5] == ["ClientHello", "ChangeCipherSpec", "ApplicationData", "EndOfEarlyData", "Finished"]
    connected = find(timeline, "tls.connected", "server")[1]["t"]
    assert find(timeline, "app.order", "server")[0]["t"] < connected
    assert find(timeline, "app.request", "client")[1]["t"] < told(timeline, "client", 2, "received")[0]["t"]
    assert [e["result"] for e in find(timeline, "tls.early_data", "client")] == ["taken"]


def test_each_message_says_that_there_is_early_data():
    _, timeline = run(**EARLY)
    fields = {(m["connection"], m["message"]): m["fields"] for p in ("client", "server") for m in messages(timeline, p)}
    assert fields[1, "NewSessionTicket"]["early_data"] == "1024 bytes at most"
    assert "early_data" not in fields[1, "ClientHello"] and "early_data" not in fields[1, "EncryptedExtensions"]
    assert fields[2, "ClientHello"]["early_data"] == fields[2, "EncryptedExtensions"]["early_data"] == "yes"


@pytest.mark.parametrize("cipher", list(HASHES))
def test_the_early_key_is_made_from_the_ticket_and_the_hello_alone(cipher):
    _, timeline = run(ciphers=cipher, **EARLY)
    name = HASHES[cipher]
    for program in ("client", "server"):
        found = {k["name"]: k for k in keys(timeline, program) if k["connection"] == 2}
        early, size = bytes.fromhex(found["early secret"]["secret"]), {"sha256": 32, "sha384": 48}[name]
        secret = expand(early, "c e traffic", transcript(timeline, 2, name, "ClientHello", "sent"), size, name)
        assert found[EARLY_KEYS]["details"] == {
            "client_secret": secret.hex(),
            "client_key": expand(secret, "key", b"", 16 if cipher == "aes128" else 32, name).hex(),
            "client_iv": expand(secret, "iv", b"", 12, name).hex(),
        }


@pytest.mark.parametrize(
    "choices",
    [{"resume": "yes", "early": "refused"}, EARLY | AGAIN],
    ids=str,
)
def test_a_request_that_was_refused_early_is_sent_again_and_done_once(choices):
    _, timeline = run(**choices)
    assert worked(timeline) and orders(timeline) == ["1"]
    assert data(timeline, "client", 2) == ["yes", ""] and data(timeline, "server", 2, "received") == ["skipped", ""]
    assert [e["result"] for e in find(timeline, "tls.early_data", "client")] == ["refused"]
    # The record is told as skipped, and those after it are counted without it.
    read = [r for r in records(timeline, "server") if r["connection"] == 2 and r["way"] == "received"]
    assert [r["keys"] for r in read if r.get("skipped")] == [""]
    assert [r["details"]["number"] for r in read if r["keys"] == "handshake keys"][:1] == [0]


@pytest.mark.parametrize("more", [{}, AGAIN], ids=str)
def test_mbed_tls_turns_away_a_client_whose_ticket_it_cannot_open(more):
    """It should skip the early data (RFC 8446, 4.2.10). If a new release does,
    this and the page's warning go."""
    setup = {"resume": "lost", "early": "yes"} | more
    directory, timeline = run(**setup)
    assert not worked(timeline) and list(conflicts(checked(setup))) == ["early"]
    assert data(timeline, "server", 2, "received") == ["too much"]
    assert [r["length"] for r in records(timeline, "server") if r.get("skipped")] == [32]
    alert = next(s for s in steps(directory)["steps"] if s["label"] == "Alert unexpected_message")
    assert alert["record"]["attributes"]["cause"] == "early data, which it should have skipped"
    assert "turned away" in " ".join(alert["about"]["text"])


def test_a_copy_of_early_data_is_done_again():
    _, timeline = run(**COPIED)
    assert worked(timeline) and orders(timeline) == ["1", "2"]
    # The attacker sent what the client had, and nothing else.
    records_sent = [bytes.fromhex(r["details"]["bytes"]) for r in records(timeline, "client")
                    if r["connection"] == 2 and r["way"] == "sent"][:3]  # fmt: skip
    copies = [bytes.fromhex(e["bytes"]) for e in find(timeline, "wire.record", "attacker") if e["way"] == "sent"]
    assert copies == records_sent and [r[0] for r in copies] == [22, 20, 23]
    assert data(timeline, "server", 3, "received") == ["taken"] and data(timeline, "server", 3) == []
    # The server found out too late, and that isn't the run's failure.
    assert find(timeline, "app.order", "server")[1]["t"] < find(timeline, "lab.failed", "server")[0]["t"]
    assert failures(timeline) == [] and len(find(timeline, "tls.connected", "server")) == 2
    assert facts(timeline)["The outcome"] == "the client got its answer"


def test_the_attacker_has_a_lane_and_the_copy_is_red():
    model = steps(run(**COPIED)[0])
    assert [p["id"] for p in model["participants"]] == ["client", "server", "attacker"]
    assert model["participants"][2]["role"] == "on the path, without keys"
    done = {s["label"]: s for s in model["steps"] if s["record"]["attributes"].get("event") == "app.order"}
    assert {label: s["style"] for label, s in done.items()} == {
        "does the order": "dut",
        "does the order again": "rejected",
    }
    drawn = [(s["source"], s["target"], s["label"]) for s in model["steps"] if s["kind"] == "arrow"]
    assert drawn.count(("attacker", "server", "ApplicationData")) == 1
    # The last messages to and from the server are the attacker's, and none is taken for the client's.
    assert all("attacker" in (a, b) for a, b, _ in drawn[drawn.index(("attacker", "server", "ClientHello")) :])
    assert [p["id"] for p in steps(run(**EARLY)[0])["participants"]] == ["client", "server"]


def test_the_attacker_can_read_only_what_is_in_the_clear():
    _, timeline = run(**COPIED)
    found = records(timeline, "attacker")
    assert {r["type"] for r in found if not r["holds"]} == {"ApplicationData"} and not any(r["keys"] for r in found)
    assert [r["holds"] for r in found if r["holds"]] == [
        "ClientHello", "ChangeCipherSpec", "ServerHello", "ChangeCipherSpec"
    ]  # fmt: skip


def test_the_attacker_is_given_nothing_but_the_records(monkeypatch, tmp_path):
    asked = []
    monkeypatch.setattr(runner.subprocess, "run", lambda command, **more: asked.append((command, more)))
    runner.replay("attacker", "the-server", [b"\x16\x03", b"\x17"], 0, tmp_path / "log")
    ((command, more),) = asked
    closed = runner.closed("container:the-server")
    assert command[: len(closed)] == closed
    assert command[len(closed) :] == [
        "--interactive", "--name", "attacker", runner.IMAGE, "python3", "/lab/attacker.py", "localhost", runner.PORT, "0"
    ]  # fmt: skip
    assert more["input"] == "1603\n17\n"


@each_version
def test_no_container_of_the_attack_is_left(own_run, tls):
    directory, _ = run(tls=tls, **COPIED)
    listed = subprocess.run(
        ["podman", "ps", "--all", "--format", "{{.Names}}"], capture_output=True, text=True, check=True
    )
    assert directory.name not in listed.stdout


@pytest.mark.parametrize("more", [{}, {"psk": "same"}, {"client_auth": "required", "client_cert": "good"}], ids=str)
def test_a_server_that_takes_a_ticket_once_does_the_order_once(more):
    _, timeline = run(**ONCE, **more)
    assert worked(timeline) and orders(timeline) == ["1"]
    assert [e["result"] for e in find(timeline, "tls.ticket", "server")] == ["first use", "used before"]
    assert data(timeline, "client", 2) == ["yes"]  # the client's own came through


def test_a_copy_that_comes_too_late_is_refused_by_its_age():
    directory, timeline = run(**LATE)
    assert worked(timeline) and failures(timeline) == [] and orders(timeline) == ["1"]
    assert data(timeline, "client", 2) == ["yes"]  # the client's own came through
    waits, copied = find(timeline, "wire.waits", "attacker")[0], find(timeline, "wire.copied", "attacker")[0]
    assert waits["seconds"] == runner.LATE and copied["t"] - waits["t"] >= runner.LATE
    # What Mbed TLS reckons is what has passed since the client sent its hello, and what its ticket took to arrive.
    (late,) = ages(timeline)
    hello = next(m["t"] for m in told(timeline, "client", 2) if m["message"] == "ClientHello")
    assert late["connection"] == 3 and abs(late["off"] / 1000 - (late["t"] - hello)) < 1
    # It takes nothing of the ticket, and starts anew.
    assert "Certificate" in {m["message"] for m in told(timeline, "server", 3, "sent")}
    assert "Certificate" not in {m["message"] for m in told(timeline, "server", 2, "sent")}
    shown = {s["label"]: s for s in steps(directory)["steps"] if s["kind"] == "note"}
    step = shown["is the ticket's age right?"]
    assert step["group"] == "" and step["detail"] == f"no: it is {late['off'] / 1000:.1f} seconds more"
    assert "a copy" in " ".join(step["about"]["text"]) and shown["has a copy, and waits"]["about"]


def test_it_is_the_waiting_that_gives_the_copy_away(monkeypatch):
    """The same, but the attacker waits for less than Mbed TLS lets pass."""
    monkeypatch.setattr(runner, "LATE", 3)
    _, timeline = run(**LATE)
    assert find(timeline, "wire.waits", "attacker")[0]["seconds"] == 3
    assert orders(timeline) == ["1", "2"] and ages(timeline) == []


@pytest.mark.parametrize("setup, read", [(COPIED, True), (ONCE, False), (LATE, False)], ids=["copied", "once", "late"])
def test_the_failed_handshake_says_whether_the_early_data_was_read(setup, read):
    directory, timeline = run(**setup)
    failed = next(s for s in steps(directory)["steps"] if (s["source"], s["label"]) == ("server", "handshake failed"))
    text = " ".join(failed["about"]["text"])
    assert ("the server read it before it could know" in text) == read == (len(orders(timeline)) == 2)
    assert ("did nothing for them" in text) != read


def test_one_connection_can_show_its_ticket_twice():
    """After a HelloRetryRequest the hello comes again, with the same ticket."""
    _, timeline = run(**ONCE, **AGAIN)
    assert worked(timeline) and orders(timeline) == ["1"]
    assert "Certificate" not in {m["message"] for m in told(timeline, "server", 2)}


@pytest.mark.parametrize("choices", [{"tls": "1.2"}, {"tls": "1.3,1.2", "server_tls": "1.2"}, AGAIN], ids=str)
@pytest.mark.parametrize("early", ["replayed", "once"])
def test_without_early_data_a_copy_does_nothing(choices, early):
    _, timeline = run(**{"resume": "yes", "early": early} | choices)
    assert worked(timeline) and orders(timeline) == ["1"]
    assert find(timeline, "wire.copied", "attacker") and find(timeline, "lab.failed", "server")


@pytest.mark.parametrize("tls", ["1.3", "1.3,1.2"])
@pytest.mark.parametrize("more", [{}, {"psk": "same"}], ids=str)
def test_a_copy_works_whatever_the_first_connection_was(tls, more):
    assert orders(run(tls=tls, **COPIED, **more)[1]) == ["1", "2"]


def test_the_capture_has_the_attackers_connection_too():
    directory, timeline = run(**COPIED)
    streams = {}
    for _, source, target, *_, body in packets(directory):
        streams[source, target] = streams.get((source, target), b"") + body
    assert list(streams)[::2] == [(50001 + n, 4433) for n in range(3)]
    assert streams[50002, 4433].startswith(streams[50003, 4433]) and streams[50003, 4433]
    # Both connections have the client's random value, and the keys must be those of the client's.
    lines = [line.split(" ") for line in (directory / "keys.log").read_text().splitlines()]
    assert len({(name, random) for name, random, _ in lines}) == len(lines)
    own = {(e["name"], e["secret"]) for e in find(timeline, "tls.secret", "client")}
    assert {(name, secret) for name, _, secret in lines} == own and "CLIENT_EARLY_TRAFFIC_SECRET" in dict(own)


@pytest.mark.parametrize("wrong", [
    {"early": "yes"}, {"early": "yes", "resume": "id"}, {"early": "replayed", "resume": "lost"}, {"early": "refused", "resume": "lost"},
], ids=str)  # fmt: skip
def test_early_data_needs_a_ticket(wrong):
    with pytest.raises(ValueError, match="needs a ticket"):
        checked(wrong)
