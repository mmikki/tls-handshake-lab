"""Someone with the key of the server's certificate (LES-12): in between the two, or with a recording."""

import json
import subprocess

import pytest
import run as runner
from compare import facts, failures, worked
from conftest import each_version, find, run
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from keys import keys
from messages import messages
from report import for_the_lab, sequence
from scenario import checked

BETWEEN, LATER = {"stolen": "between"}, {"stolen": "later"}
ORDER, GOOD_FOR = "Orders the server did", "What the leaked key was good for"
ALERTS = "The alerts that ended it"


def drawn(directory):
    return for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))


def said(directory, source, label):
    return [" ".join(s["about"]["text"]) for s in drawn(directory)["steps"]
            if (s["source"], s["label"]) == (source, label)]  # fmt: skip


@each_version
@pytest.mark.parametrize("key", ["p256", "rsa2048"])
def test_the_client_checks_everything_and_the_server_does_an_order_it_never_gave(tls, key):
    _, timeline = run(tls=tls, key=key, **BETWEEN)
    assert worked(timeline) and not failures(timeline)
    assert [[e["text"] for e in find(timeline, "app.request", p)] for p in ("client", "server")] == [["hello?"], ["order!"]]  # fmt: skip
    plain = run(tls=tls, key=key)[1]
    checks = [[(e["check"], e["depth"], e["result"]) for e in find(t, "cert.check", "client")] for t in (timeline, plain)]  # fmt: skip
    assert checks[0] == checks[1] and {result for *_, result in checks[0]} == {"good"}
    # What the client sees is what it would have seen without the attacker.
    size = "Bytes of handshake messages"  # an ECDSA signature's differs by a byte or two
    ours, usual = facts(timeline), facts(plain)
    assert {name for name in ours if ours[name] != usual[name]} - {size} == {ORDER, GOOD_FOR}
    assert ours[GOOD_FOR] == "reading and changing the request and the answer"
    assert find(timeline, "app.answer", "client")[0]["text"] == find(plain, "app.answer", "client")[0]["text"]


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


@pytest.mark.parametrize("choices, host", [({}, "api.example"), ({"sni": "shop.example"}, "shop.example"),
                                           ({"sni": "none", "checks": "no-name"}, "shop.example")], ids=str)  # fmt: skip
def test_the_attacker_is_given_one_certificate_with_its_key_and_no_other_file(monkeypatch, choices, host):
    calls, real = [], subprocess.Popen

    def note(command, *args, **kwargs):
        calls.append(command)
        return real(command, *args, **kwargs)

    monkeypatch.setattr(runner.subprocess, "Popen", note)
    directory, timeline = run(**choices, **BETWEEN)
    ((command),) = [c for c in calls if "lab-between" in c]
    volumes = [command[i + 1] for i, part in enumerate(command) if part == "--volume"]
    assert volumes == [f"{directory / 'leaked'}:/certs:ro,Z"]
    assert {p.name for p in (directory / "leaked").iterdir()} == {f"{host}.crt", f"{host}.key"}
    assert find(timeline, "lab.stolen", "attacker")[0]["subject"] == f"CN={host}" and worked(timeline)


@each_version
def test_a_client_with_the_ca_s_list_refuses_them(tls):
    directory, timeline = run(tls=tls, broken="revoked", lists="new", **BETWEEN)
    assert not worked(timeline)
    assert facts(timeline)[ALERTS].startswith("certificate_revoked, from the client")
    assert facts(timeline)[GOOD_FOR] == "nothing" and facts(timeline)[ORDER] == "none"
    # They never got as far as the server, which isn't kept waiting for them either.
    assert not messages(timeline, "server") and not find(timeline, "lab.timeout", "server")
    assert not find(timeline, "app.request", "attacker") and drawn(directory)


def test_a_revoked_certificate_helps_nobody_without_the_list():
    _, timeline = run(broken="revoked", **BETWEEN)
    assert worked(timeline) and facts(timeline)[GOOD_FOR] == "reading and changing the request and the answer"
    assert [e["skipped"] for e in find(timeline, "cert.unchecked", "client")] == ["revocation"]


@each_version
def test_a_server_that_demands_a_certificate_refuses_them(tls):
    """They have the server's key, not the client's. What the client asked for, they have read by then."""
    _, timeline = run(tls=tls, client_auth="required", client_cert="good", **BETWEEN)
    assert not worked(timeline) and not find(timeline, "app.order", "server")
    assert find(timeline, "tls.connected", "client") and not find(timeline, "app.answer", "client")
    assert facts(timeline)[GOOD_FOR] == "reading the request"


@each_version
def test_the_diagram_says_who_the_attacker_is_and_what_the_client_can_t_know(tls):
    directory, _ = run(tls=tls, **BETWEEN)
    model = drawn(directory)
    assert [p["id"] for p in model["participants"]] == ["client", "attacker", "server"]
    assert model["participants"][1]["role"] == "in between, with the server's key"
    texts = [(s["source"], " ".join(s["about"]["text"])) for s in model["steps"] if s.get("about")]
    assert not [text for _, text in texts if "device-1" in text or "pre-shared" in text or "None" in text]
    assert "leaked key" not in " ".join(text for _, text in texts)
    (client,), (server,) = (said(directory, who, "handshake done") for who in ("client", "server"))
    assert "it is the attacker" in client and "didn't learn who the client is" in server
    assert "the client never gave one" in said(directory, "server", "does the order")[0]
    red = [(s["source"], s["label"]) for s in model["steps"] if s["kind"] == "note" and s["style"] == "rejected"]
    assert red == [("attacker", label) for label in ("reads the request", "sends another request", "reads the answer", "sends another answer")]  # fmt: skip
    assert "is no secret" in said(directory, "attacker", "gets the server's key")[0]


@pytest.mark.parametrize("choices", [BETWEEN, {"psk": "same", "leak": "between"}], ids=["certificate", "pre-shared key"])  # fmt: skip
def test_without_sni_the_hello_s_text_names_the_server_s_default(choices):
    directory, _ = run(sni="none", checks="" if "psk" in choices else "no-name", **choices)
    assert "Here, that is shop.example" in said(directory, "client", "ClientHello")[0]


@pytest.mark.parametrize("tls, choices", [
    ("1.3", {}), ("1.3", {"ciphers": "aes128"}), ("1.3", {"server_groups": "secp256r1"}), ("1.3", {"ciphers": "aes256", "key": "rsa2048"}),
    *(("1.2", {"ciphers": cipher, "key": key}) for cipher in ("aes128", "aes256", "chacha20") for key in ("p256", "rsa2048")),
], ids=str)  # fmt: skip
def test_the_key_opens_nothing_of_a_recording(tls, choices):
    directory, timeline = run(tls=tls, **choices, **LATER)
    (sealed,) = find(timeline, "wire.sealed", "attacker")
    encrypted = sorted((m for m in messages(timeline, "client") if m["encrypted"]), key=lambda m: m["t"])
    assert sealed["sender"] == ("client" if encrypted[0]["way"] == "sent" else "server")
    assert int(sealed["records"]) >= len(encrypted)
    assert not find(timeline, "wire.opened", "attacker") and facts(timeline)[GOOD_FOR] == "nothing"
    assert worked(timeline) and find(timeline, "lab.done", "attacker")
    (text,) = said(directory, "attacker", "can't open the rest")
    assert "only signed with the stolen key" in text and "forward secrecy" in text


def test_the_one_who_listens_has_the_right_key_and_no_network(monkeypatch):
    calls, real = [], subprocess.run

    def note(command, *args, **kwargs):
        calls.append((command, kwargs.get("input")))
        return real(command, *args, **kwargs)

    monkeypatch.setattr(runner.subprocess, "run", note)
    _, timeline = run(**LATER)
    ((command, given),) = [c for c in calls if "/lab/eavesdropper.py" in c[0]]
    assert command[: len(runner.closed("none"))] == runner.closed("none") and "--volume" not in command
    given = json.loads(given)
    assert set(given) == {"certificate", "key", "records"}
    shown = x509.load_pem_x509_certificate(given["certificate"].encode())
    assert load_pem_private_key(given["key"].encode(), None).public_key() == shown.public_key()
    ended = max(find(timeline, "lab.done", p)[0]["t"] for p in ("client", "server"))
    assert find(timeline, "lab.stolen", "attacker")[0]["t"] > ended


@pytest.mark.parametrize("other", [{"psk": "same"}, {"resume": "yes"}, {"tls": "1.3,1.2", "path": "older"}], ids=str)
@pytest.mark.parametrize("stolen", ["later", "between"])
def test_it_is_shown_with_one_connection_and_one_attacker(stolen, other):
    with pytest.raises(ValueError, match="stolen key"):
        checked({"stolen": stolen, **other})
