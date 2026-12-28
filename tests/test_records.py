"""The TLS records (TLS-9). What the lab says of their keys and numbers is
tried here by decrypting each one, by the RFCs' rules and without Mbed TLS."""

import pytest
from conftest import each_version, find, run
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from keys import keys
from messages import CONTENT, messages
from records import APPLICATION_KEYS, EARLY_KEYS, HANDSHAKE_KEYS, ONLY_KEYS, holds, records
from report import INTERNAL, for_the_lab, sequence

NUMBERS = {name: number for number, name in CONTENT.items()}
MUTUAL = {"client_auth": "required", "client_cert": "good"}
SETUPS = [
    {},
    MUTUAL,
    {"resume": "yes"},
    {"resume": "lost"},
    {"resume": "yes", "early": "yes"},
    {"server_groups": "secp256r1"},
    {"psk": "same", "ciphers": "chacha20"},
    {"psk": "same", "fresh": "none", "ciphers": "aes128"},
]


def decrypt(record, own, cipher, tls):
    """(type, content) of an encrypted record."""
    details = record["details"]
    data, number = bytes.fromhex(details["bytes"]), details["number"].to_bytes(8, "big")
    side = details["key"].removesuffix("_key")
    key, iv = (bytes.fromhex(own[f"{side}_{part}"]) for part in ("key", "iv"))
    aead = (ChaCha20Poly1305 if cipher == "chacha20" else AESGCM)(key)
    header, sealed = data[:5], data[5:]
    if len(iv) == 4:  # TLS 1.2's AES-GCM sends the rest of the nonce (RFC 5288, 3)
        nonce, sealed = iv + sealed[:8], sealed[8:]
    else:
        nonce = bytes(a ^ b for a, b in zip(iv, bytes(4) + number, strict=True))
    if tls == "1.2":  # the type is outside, and the length counted without the tag (RFC 5246, 6.2.3.3)
        return data[0], aead.decrypt(nonce, sealed, number + header[:3] + (len(sealed) - 16).to_bytes(2, "big"))
    inner = aead.decrypt(nonce, sealed, header).rstrip(b"\0")  # and here inside, after the content (RFC 8446, 5.2)
    return inner[-1], inner[:-1]


@pytest.mark.parametrize("tls, cipher", [(tls, c) for tls in ("1.3", "1.2") for c in ("aes128", "aes256", "chacha20")])
@pytest.mark.parametrize("choices", SETUPS, ids=str)
def test_each_record_opens_with_the_key_and_number_told(tls, cipher, choices):
    cipher = choices.get("ciphers", cipher)
    _, timeline = run(**{"tls": tls, "ciphers": cipher} | choices)
    assert len([e for e in timeline if e["event"] == "lab.done"]) == 2
    for program in ("client", "server"):
        sets = {(k["connection"], k["name"]): k["details"] for k in keys(timeline, program) if k["event"] == "tls.keys"}
        found = records(timeline, program)
        encrypted = [r for r in found if r["keys"]]
        used = {HANDSHAKE_KEYS, APPLICATION_KEYS} | ({EARLY_KEYS} if "early" in choices else set())
        assert {r["keys"] for r in encrypted} == (used if tls == "1.3" else {ONLY_KEYS})
        for r in encrypted:
            content, plain = decrypt(r, sets[r["connection"], r["keys"]], cipher, tls)
            assert (NUMBERS[r["details"]["content"]], r["details"]["content_length"]) == (content, len(plain))
            assert r["holds"] == holds(content, plain)
        wrong = {**encrypted[0], "details": {**encrypted[0]["details"], "number": 7}}
        with pytest.raises(InvalidTag):
            decrypt(wrong, sets[wrong["connection"], wrong["keys"]], cipher, tls)


@each_version
@pytest.mark.parametrize(
    "choices", [*SETUPS, {"key": "rsa3072", "intermediates": "2"}, {"sni": "other.example"}], ids=str
)
def test_both_sides_tell_the_same_and_the_messages_are_in_them(tls, choices):
    _, timeline = run(tls=tls, **choices)
    found = {program: records(timeline, program) for program in ("client", "server")}
    connections = {r["connection"] for r in found["client"]}
    assert connections == ({1, 2} if "resume" in choices else {1})
    for one, other in (("client", "server"), ("server", "client")):
        for number in connections:
            told, read = (
                [{k: v for k, v in r.items() if k not in ("t", "program", "way")}
                 for r in found[program] if (r["way"], r["connection"]) == (way, number)]
                for program, way in ((one, "sent"), (other, "received"))
            )  # fmt: skip
            assert read and told[: len(read)] == read
            assert all("Alert" in r["holds"] for r in told[len(read) :])  # a side needn't read the last one
        for r in found[one]:
            data = bytes.fromhex(r["details"]["bytes"])
            assert r["length"] == int.from_bytes(data[3:5], "big") == len(data) - 5 and NUMBERS[r["type"]] == data[0]
    for program, own in found.items():
        assert [r["t"] for r in own] == sorted(r["t"] for r in own)
        in_records = [(name, r["way"], bool(r["keys"])) for r in own for name in r["holds"].split(", ")]
        assert in_records == [(m["message"].replace("HelloRetryRequest", "ServerHello"), m["way"], m["encrypted"])
                              for m in messages(timeline, program)]  # fmt: skip


@each_version
def test_what_is_in_the_clear_and_what_the_path_sees(tls):
    _, timeline = run(tls=tls, **MUTUAL)
    found = records(timeline, "client")
    shown = {r["holds"] for r in found if not r["keys"]}
    hidden = [r for r in found if r["keys"]]
    if tls == "1.3":
        assert shown == {"ClientHello", "ServerHello", "ChangeCipherSpec"}
        assert {r["type"] for r in hidden} == {"ApplicationData"}
        assert all(r["length"] % 16 == 0 for r in hidden)  # as the text says of Mbed TLS
    else:
        assert "Certificate" in shown and "Finished" not in shown
        assert all(r["type"] == r["details"]["content"] for r in hidden)
        assert {r["type"] for r in hidden} == {"Handshake", "ApplicationData", "Alert"}


def test_a_record_that_cannot_be_opened_says_so():
    """In TLS 1.3, Mbed TLS's client sends this alert in the clear."""
    directory, timeline = run(broken="expired")
    sent = [r for r in records(timeline, "client") if r["way"] == "sent"][-1]
    assert (sent["holds"], sent["keys"]) == ("Alert certificate_expired", "")
    read = [r for r in records(timeline, "server") if r["way"] == "received"][-1]
    assert read["details"]["bytes"] == sent["details"]["bytes"]
    assert (read["holds"], read["keys"]) == ("", HANDSHAKE_KEYS) and "content" not in read["details"]
    (step,) = [s for s in drawn(directory) if "can't be" in s["detail"]]
    assert step["detail"] == "2 bytes, can't be opened with the handshake keys"
    text = " ".join(step["about"]["text"])
    assert "tries to open it with the client's key" in text and "record, encrypted with" not in text
    assert find(timeline, "lab.failed", "server")


def drawn(directory):
    steps = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["steps"]
    return [s for s in steps if s["record"]["attributes"].get("event") == "tls.record"]


@each_version
def test_the_diagram_shows_the_records_on_request(tls):
    directory, timeline = run(tls=tls)
    steps = drawn(directory)
    assert len(steps) == sum(len(records(timeline, program)) for program in ("client", "server"))
    assert {s["group"] for s in steps} == {INTERNAL}
    assert all(s["about"]["text"] and s["about"]["links"] for s in steps)
    labels = [(s["source"], s["label"], s["detail"]) for s in steps]
    assert labels[0][:2] == ("client", "sends a record: Handshake") and labels[0][2].endswith(" bytes, in the clear")
    assert all((s["style"] == "stimulus") == s["detail"].endswith("in the clear") for s in steps)
    text = {s["detail"].partition(", ")[2]: " ".join(s["about"]["text"]) for s in steps}
    assert "anyone on the path can read it." in text["in the clear"]
    last = text[APPLICATION_KEYS if tls == "1.3" else ONLY_KEYS]
    assert ("The record's type says ApplicationData" if tls == "1.3" else "isn't encrypted") in last


def test_a_program_that_said_nothing_has_no_records():
    assert records([{"program": "server", "event": "lab.text", "text": "no such image"}], "server") == []
