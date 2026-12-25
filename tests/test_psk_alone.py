"""A pre-shared key without a fresh key exchange, and what it costs when the
key leaks (CFG-9, LES-9)."""

import hashlib
import hmac
import json
import subprocess

import pytest
import run as runner
from compare import facts, worked
from conftest import each_version, find, run
from forecast import conflicts
from keys import keys
from messages import messages
from report import for_the_lab, sequence
from scenario import checked
from test_keys import expand, prf, transcript

ALONE = {"psk": "same", "fresh": "none"}
LEAKS = {"psk": "same", "leak": "later"}
OPENED = "What the leaked key was good for"


def told(timeline, connection=1):
    return [m for m in messages(timeline, "client") if m["connection"] == connection]


def fields(timeline, message, connection=1):
    return next(m["fields"] for m in told(timeline, connection) if m["message"] == message)


def secrets(timeline, program="client", connection=1):
    return {k["name"]: k for k in keys(timeline, program) if k["connection"] == connection}


def steps(directory):
    return for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))


def texts(directory):
    """What the diagram says of each step."""
    return {
        (s["source"], s["label"]): " ".join(s["about"]["text"]) for s in steps(directory)["steps"] if s.get("about")
    }


@each_version
@pytest.mark.parametrize("cipher", ["", "aes128", "chacha20"])
def test_nobody_sends_a_key_of_their_own(tls, cipher):
    directory, timeline = run(tls=tls, ciphers=cipher, **ALONE)
    assert worked(timeline)
    assert not [m for m in told(timeline) if {"key_share", "public_key", "undecoded"} & set(m["fields"])]
    assert "groups" not in fields(timeline, "ClientHello")
    names = {m["message"] for m in told(timeline)}
    assert not names & {"ServerKeyExchange", "HelloRetryRequest", "Certificate"}
    if tls == "1.3":
        assert fields(timeline, "ClientHello")["psk_modes"] == ["psk_ke"]
        assert fields(timeline, "ServerHello")["psk"] == "device-1"
    else:
        assert fields(timeline, "ServerHello")["cipher_suite"].startswith("TLS_PSK_WITH_")
        assert fields(timeline, "ClientKeyExchange") == {"psk": "device-1"}
    said = " ".join(texts(directory).values())
    assert "is a guess" not in said and "fresh key gives" not in said and "None" not in said


def test_with_fresh_keys_the_client_asks_for_that_mode():
    _, timeline = run(psk="same")
    assert fields(timeline, "ClientHello")["psk_modes"] == ["psk_dhe_ke"]


@pytest.mark.parametrize("cipher", ["aes128", "chacha20"])
def test_tls_1_3_s_keys_come_from_the_key_and_the_messages_alone(cipher):
    """All of RFC 8446, 7.1, from the pre-shared key on: nothing is taken from what Mbed TLS says."""
    _, timeline = run(ciphers=cipher, **ALONE)
    key = bytes.fromhex(find(timeline, "lab.psk", "client")[0]["key"])
    empty = hashlib.sha256().digest()
    early = hmac.digest(bytes(32), key, "sha256")
    handshake = hmac.digest(expand(early, "derived", empty, 32, "sha256"), bytes(32), "sha256")
    master = hmac.digest(expand(handshake, "derived", empty, 32, "sha256"), bytes(32), "sha256")
    hellos = transcript(timeline, 1, "sha256", "ServerHello", "received")
    done = transcript(timeline, 1, "sha256", "Finished", "received")
    for program in ("client", "server"):
        found = secrets(timeline, program)
        assert [found[n]["secret"] for n in ("early secret", "handshake secret", "master secret")] == [
            early.hex(), handshake.hex(), master.hex()
        ]  # fmt: skip
        for side in "client", "server":
            for name, secret, label, seen in (
                ("handshake keys", handshake, "hs", hellos),
                ("application keys", master, "ap", done),
            ):
                made = expand(secret, f"{side[0]} {label} traffic", seen, 32, "sha256").hex()
                assert found[name]["details"][f"{side}_secret"] == made


@pytest.mark.parametrize("cipher, name", [("aes128", "sha256"), ("aes256", "sha384"), ("chacha20", "sha256")])
def test_tls_1_2_s_master_secret_comes_from_the_key_and_the_messages_alone(cipher, name):
    """RFC 4279, 2: as many zeros as the key has bytes, and the key, each with its length."""
    _, timeline = run(tls="1.2", ciphers=cipher, **ALONE)
    key = bytes.fromhex(find(timeline, "lab.psk", "client")[0]["key"])
    size = len(key).to_bytes(2, "big")
    seen = transcript(timeline, 1, name, "ClientKeyExchange", "sent")
    made = prf(size + bytes(len(key)) + size + key, "extended master secret", seen, 48, name).hex()
    assert [secrets(timeline, p)["master secret"]["secret"] for p in ("client", "server")] == [made, made]


@each_version
@pytest.mark.parametrize("resume", ["yes", "lost"])
def test_a_ticket_needs_no_fresh_keys_either(tls, resume):
    directory, timeline = run(tls=tls, resume=resume, **ALONE)
    assert worked(timeline)
    answer = fields(timeline, "ServerHello", 2)
    assert answer["resumed"] is (resume == "yes") and "key_share" not in answer
    if tls == "1.3" and resume == "yes":
        assert "So can someone who gets the pre-shared key" in " ".join(
            " ".join(s["about"]["text"]) for s in steps(directory)["steps"] if s["label"] == "ServerHello"
        )


def test_early_data_works_without_fresh_keys():
    _, timeline = run(resume="yes", early="yes", **ALONE)
    assert worked(timeline) and [e["result"] for e in find(timeline, "tls.early_data", "client")] == ["taken"]


@each_version
@pytest.mark.parametrize("fresh", ["", "none"])
def test_the_diagram_says_what_the_secrets_are_made_from(tls, fresh):
    directory, _ = run(tls=tls, psk="same", fresh=fresh)
    said = texts(directory)
    for program in ("client", "server"):
        text = said[program, "handshake secret" if tls == "1.3" else "master secret"]
        assert ("what the two key shares give" in text or "what the key exchange gives" in text) == (not fresh)
        assert ("whoever has the pre-shared key" in text) == bool(fresh)


@pytest.mark.parametrize("tls, psk, alert", [("1.3", "other-key", "decrypt_error"), ("1.3", "unknown", "missing_extension"),
                                             ("1.2", "other-key", "bad_record_mac"), ("1.2", "unknown", "unknown_psk_identity")])  # fmt: skip
def test_a_key_that_the_server_does_not_share_is_refused(tls, psk, alert):
    _, timeline = run(tls=tls, psk=psk, fresh="none")
    assert facts(timeline)["The alerts that ended it"] == f"{alert}, from the server"


@pytest.mark.parametrize(
    "tls, choices",
    [("1.3", {}), ("1.3", {"ciphers": "aes128"}), ("1.3", {"ciphers": "chacha20"}), ("1.2", {}),
     ("1.2", {"ciphers": "aes128"}), ("1.2", {"ciphers": "aes256"}), ("1.2", {"ciphers": "chacha20"}), ("1.3,1.2", {})],
)  # fmt: skip
def test_without_fresh_keys_a_leaked_key_opens_the_recording(tls, choices):
    directory, timeline = run(tls=tls, fresh="none", **LEAKS, **choices)
    said = [(e["sender"], e["text"]) for e in find(timeline, "wire.opened", "attacker")]
    assert said == [("client", "hello?"), ("server", find(timeline, "app.answer", "client")[0]["text"])]
    assert not find(timeline, "wire.sealed", "attacker") and worked(timeline)
    assert facts(timeline)[OPENED] == "reading the request and the answer"
    shown = {s["label"]: s for s in steps(directory)["steps"] if s["source"] == "attacker"}
    assert shown["reads the request"]["detail"] == "hello?" and shown["reads the request"]["style"] == "rejected"


@each_version
@pytest.mark.parametrize("choices", [{}, {"server_groups": "secp256r1"}], ids=str)
def test_with_fresh_keys_a_leaked_key_opens_nothing(tls, choices):
    directory, timeline = run(tls=tls, **LEAKS, **choices)
    (sealed,) = find(timeline, "wire.sealed", "attacker")
    # Of what was encrypted, not even the first opens.
    encrypted = [m for m in told(timeline) if m["encrypted"]]
    first = min(encrypted, key=lambda m: m["t"])
    assert sealed["sender"] == ("client" if first["way"] == "sent" else "server")
    assert int(sealed["records"]) >= len(encrypted)
    assert not find(timeline, "wire.opened", "attacker") and worked(timeline)
    assert facts(timeline)[OPENED] == "nothing"
    assert "forward secrecy" in texts(directory)["attacker", "can't open the rest"]


def test_it_is_the_key_that_opens_the_recording(monkeypatch):
    """With another key, the same recording stays closed."""
    listen = runner.listen
    monkeypatch.setattr(
        runner, "listen", lambda name, records, got, log: listen(name, records, got | {"key": "00" * 32}, log)
    )
    for tls in ("1.3", "1.2"):
        _, timeline = run(tls=tls, fresh="none", **LEAKS)
        assert find(timeline, "wire.sealed", "attacker") and not find(timeline, "wire.opened", "attacker")


def test_the_attacker_gets_the_key_when_all_is_over():
    _, timeline = run(**LEAKS)
    assert find(timeline, "lab.leaked", "attacker")[0]["key"] == find(timeline, "lab.psk", "client")[0]["key"]
    ended = max(find(timeline, "lab.done", p)[0]["t"] for p in ("client", "server"))
    assert find(timeline, "lab.started", "attacker")[0]["t"] > ended


def test_the_one_who_listens_has_no_network_and_none_of_the_run_s_files(monkeypatch):
    calls, real = [], subprocess.run

    def note(command, *args, **kwargs):
        calls.append((command, kwargs.get("input")))
        return real(command, *args, **kwargs)

    monkeypatch.setattr(runner.subprocess, "run", note)
    run(**LEAKS)
    ((command, given),) = [c for c in calls if "/lab/eavesdropper.py" in c[0]]
    assert command[command.index("--network") + 1] == "none" and "--volume" not in command
    assert set(json.loads(given)) == {"identity", "key", "records"}


def test_a_handshake_that_failed_leaves_nothing_to_read():
    _, timeline = run(tls="1.2", ciphers="aes128", **LEAKS)
    assert not worked(timeline) and facts(timeline)[OPENED] == "nothing"
    assert find(timeline, "lab.done", "attacker")


@pytest.mark.parametrize(
    "choices, why",
    [({"fresh": "none"}, "Without a pre-shared key"), ({"leak": "later"}, "The key can leak only"),
     ({"leak": "later", "psk": "unknown"}, "The key can leak only"), (LEAKS | {"resume": "yes"}, "The key can leak only")],
    ids=str,
)  # fmt: skip
def test_choices_that_do_not_go_together_are_refused(choices, why):
    with pytest.raises(ValueError, match=why):
        run(**choices)


def test_groups_do_not_matter_without_a_key_exchange():
    apart = {"groups": "secp256r1", "server_groups": "secp384r1"}
    assert "groups" in conflicts(checked({"psk": "same"} | apart)) and not conflicts(checked(ALONE | apart))
