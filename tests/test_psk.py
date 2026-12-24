"""A key that both sides have beforehand, instead of certificates (CFG-9, LES-7)."""

import hmac

import pytest
from compare import facts
from conftest import each_version, find, run
from fields import decode
from keys import keys
from messages import messages
from report import CHOICES, KEYS, for_the_lab, sequence

SIGNED = {"Certificate", "CertificateVerify", "CertificateRequest"}


def told(timeline, program="client", connection=1):
    return [m for m in messages(timeline, program) if m["connection"] == connection]


def fields(timeline, message, program="client", connection=1):
    return next(m["fields"] for m in told(timeline, program, connection) if m["message"] == message)


def held(timeline):
    return {e["program"]: (e["identity"], e["key"]) for e in timeline if e["event"] == "lab.psk"}


@each_version
def test_a_key_takes_the_place_of_the_certificates(tls):
    _, timeline = run(tls=tls, psk="same")
    client, server = held(timeline)["client"], held(timeline)["server"]
    assert client == server and client[0] == "device-1" and len(client[1]) == 64
    assert not SIGNED & {m["message"] for m in told(timeline)}
    assert not [m for m in told(timeline) if "undecoded" in m["fields"]]
    assert not [e for e in timeline if e["event"].startswith("cert.")]
    assert [(e["identity"], e["result"]) for e in find(timeline, "tls.psk", "server")] == [("device-1", "known")]
    # The server knows the client by the name of its key.
    assert '"client":"device-1"' in find(timeline, "app.answer", "client")[0]["text"]
    # Where the name is: in the clear, in both versions.
    said = "ClientHello" if tls == "1.3" else "ClientKeyExchange"
    message = next(m for m in told(timeline) if m["message"] == said)
    assert message["fields"]["psk"] == "device-1" and not message["encrypted"]
    if tls == "1.3":
        assert fields(timeline, "ServerHello")["psk"] == "device-1"
    # Fresh keys besides, which nobody signs.
    exchange = fields(timeline, "ServerHello" if tls == "1.3" else "ServerKeyExchange")
    assert exchange["key_share"] == "x25519" and "signature" not in exchange
    # The key itself is never sent.
    assert not any(bytes.fromhex(client[1]) in m["bytes"] for m in told(timeline))


@pytest.mark.parametrize(
    "tls, psk, alert, found",
    [
        ("1.3", "other-key", "decrypt_error", "known"),
        ("1.3", "unknown", "missing_extension", "unknown"),
        ("1.2", "other-key", "bad_record_mac", "known"),
        ("1.2", "unknown", "unknown_psk_identity", "unknown"),
    ],
)
def test_a_key_that_the_server_does_not_share_is_refused(tls, psk, alert, found):
    _, timeline = run(tls=tls, psk=psk)
    client, server = held(timeline)["client"], held(timeline)["server"]
    assert client[1] != server[1] and (client[0] == server[0]) == (psk == "other-key")
    assert [e["result"] for e in find(timeline, "tls.psk", "server")] == [found]
    assert facts(timeline)["The alerts that ended it"] == f"{alert}, from the server"
    assert not find(timeline, "tls.connected", "client") and not find(timeline, "app.request", "server")


def test_tls_1_3_s_first_secret_is_made_from_the_key():
    """RFC 8446, 7.1; tests/test_keys.py has the rest of the schedule."""
    _, timeline = run(psk="same")
    key = bytes.fromhex(held(timeline)["client"][1])
    for program in ("client", "server"):
        (early,) = [k for k in keys(timeline, program) if k["name"] == "early secret"]
        assert early["secret"] == hmac.digest(bytes(32), key, "sha256").hex()


@each_version
@pytest.mark.parametrize("resume", ["yes", "lost"])
def test_a_ticket_and_a_key(tls, resume):
    """In TLS 1.3 the client offers both, and the server takes the ticket if it can."""
    directory, timeline = run(tls=tls, psk="same", resume=resume)
    hello, answer = (fields(timeline, m, connection=2) for m in ("ClientHello", "ServerHello"))
    assert "ticket" in hello and answer["resumed"] is (resume == "yes")
    if tls == "1.3":
        assert hello["identities"] == ["the ticket", "device-1"]
        assert ("psk" in answer) == (resume == "lost")
    assert len(find(timeline, "tls.psk", "server")) == (1 if resume == "yes" else 2)
    known = ["device-1" in e["text"] for e in find(timeline, "app.answer", "client")]
    assert known == [True, resume == "lost"]
    steps = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["steps"]
    done = [" ".join(s["about"]["text"]) for s in steps if (s["source"], s["label"]) == ("server", "handshake done")]
    assert ["no longer knows which client" in text for text in done] == [not k for k in known]


def test_what_the_server_cannot_open_is_the_client_s_finished():
    """TLS 1.2, where nothing before it shows that the keys differ."""
    directory, _ = run(tls="1.2", psk="other-key")
    steps = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["steps"]
    arrows = [s for s in steps if s["kind"] == "arrow"]
    assert [s["label"] for s in arrows][-2:] == ["Finished", "Alert bad_record_mac"]
    assert "can't even open this one" in " ".join(arrows[-2]["about"]["text"])


def test_a_retry_keeps_the_key():
    _, timeline = run(psk="same", server_groups="secp256r1")
    assert fields(timeline, "HelloRetryRequest") and fields(timeline, "ServerHello")["psk"] == "device-1"


@each_version
def test_a_message_cut_short_is_refused(tls):
    _, timeline = run(tls=tls, psk="same")
    for name in ("ClientHello", "ServerHello") if tls == "1.3" else ("ServerKeyExchange", "ClientKeyExchange"):
        whole = next(m["bytes"] for m in told(timeline) if m["message"] == name)[4:]
        for wrong in [whole[:n] for n in range(len(whole))] + [whole + b"\0"]:
            try:
                got = decode(name, whole[:0] + b"\x01" + len(wrong).to_bytes(3, "big") + wrong, tls == "1.3")
            except ValueError:
                continue
            if name == "ClientKeyExchange" and got == {"psk": "device-1"}:
                continue  # what it is without a fresh key exchange (tests/test_psk_alone.py)
            assert "Hello" in name and "extensions" not in got  # a hello may end before them


@each_version
@pytest.mark.parametrize("psk, good", [("same", True), ("other-key", True), ("unknown", False)])
def test_the_diagram_shows_the_keys_and_the_look_up(tls, psk, good):
    directory, timeline = run(tls=tls, psk=psk)
    steps = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["steps"]
    shown = {(s["source"], s["label"]): s for s in steps if s["kind"] == "note" and s["group"] in ("", CHOICES, KEYS)}
    for program, (identity, key) in held(timeline).items():
        assert shown[program, f"has a key for {identity}"]["detail"] == key[:16] + "\u2026"
    assert (shown["server", "a key for device-1?"]["style"] == "dut") == good
    assert shown["server", "SNI: api.example"]["detail"] == "it answers as this host"  # and sends no certificate


@pytest.mark.parametrize("choices", [{"broken": "expired"}, {"client_auth": "optional"}], ids=str)
def test_a_key_and_a_certificate_s_mistake_do_not_go_together(choices):
    with pytest.raises(ValueError, match="With a pre-shared key there is no certificate"):
        run(psk="same", **choices)
