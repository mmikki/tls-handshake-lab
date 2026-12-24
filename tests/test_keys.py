"""The key schedule that the diagram shows (TLS-8), derived again here by the
RFCs' formulas, without Mbed TLS: so the names, labels and inputs are true."""

import hashlib
import hmac

import pytest
from conftest import each_version, find, run
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from keys import dumps, keys
from messages import messages
from report import for_the_lab, sequence

HASHES = {"aes128": "sha256", "aes256": "sha384", "chacha20": "sha256"}


def expand(secret, label, context, size, name):
    """HKDF-Expand-Label (RFC 8446, 7.1)."""
    label = b"tls13 " + label.encode()
    info = size.to_bytes(2, "big") + bytes([len(label)]) + label + bytes([len(context)]) + context
    out, block = b"", b""
    while len(out) < size:
        block = hmac.digest(secret, block + info + bytes([len(out) // hashlib.new(name).digest_size + 1]), name)
        out += block
    return out[:size]


def prf(secret, label, seed, size, name):
    """TLS 1.2's PRF (RFC 5246, 5)."""
    seed = label.encode() + seed
    out, a = b"", seed
    while len(out) < size:
        a = hmac.digest(secret, a, name)
        out += hmac.digest(secret, a + seed, name)
    return out[:size]


def handshake(timeline, connection):
    """The handshake's messages, in order, as the client saw them."""
    return [
        (m["message"], m["way"], m["bytes"])
        for m in messages(timeline, "client")
        if m["connection"] == connection
        and m["message"].split()[0] not in ("ChangeCipherSpec", "ApplicationData", "Alert")
    ]


def transcript(timeline, connection, name, last, way):
    """A hash of the handshake up to a message (RFC 8446, 4.4.1)."""
    seen = b""
    for message, went, data in handshake(timeline, connection):
        if message == "HelloRetryRequest":  # it puts a hash in place of the first hello
            size = hashlib.new(name).digest_size
            seen = bytes([254, 0, 0, size]) + hashlib.new(name, seen).digest()
        seen += data
        if (message, went) == (last, way):
            return hashlib.new(name, seen).digest()
    raise AssertionError(f"no {last}")


def told(timeline, program, connection=1):
    """What keys() says: each secret by its name, and each set of keys' parts."""
    return {
        k["name"]: {part: bytes.fromhex(v) for part, v in k["details"].items()}
        if k["event"] == "tls.keys"
        else bytes.fromhex(k["secret"])
        for k in keys(timeline, program)
        if k["connection"] == connection
    }


@pytest.mark.parametrize(
    "choices",
    [{"ciphers": c, "resume": r} for c in HASHES for r in ("", "yes")]
    + [{"ciphers": "aes128", "resume": "lost"}, {"ciphers": "aes128", "resume": "yes", "server_groups": "secp256r1"},
       {"ciphers": "aes256", "client_auth": "required", "client_cert": "good"}],
    ids=str,
)  # fmt: skip
def test_tls_1_3_s_secrets_are_made_as_the_rfc_says(choices):
    _, timeline = run(**choices)
    name = HASHES[choices["ciphers"]]
    size, empty = hashlib.new(name).digest_size, hashlib.new(name).digest()
    key_size = {"aes128": 16, "aes256": 32, "chacha20": 32}[choices["ciphers"]]
    ticket = bytes(size)
    for connection in (1, 2) if choices.get("resume") else (1,):
        client = told(timeline, "client", connection)
        assert client == told(timeline, "server", connection)
        used = ticket if connection == 2 and choices["resume"] == "yes" else bytes(size)
        assert client["early secret"] == hmac.digest(bytes(size), used, name)
        # The key exchange's own secret isn't recorded, so the handshake secret is taken as it is.
        salt = expand(client["handshake secret"], "derived", empty, size, name)
        assert client["master secret"] == hmac.digest(salt, bytes(size), name)
        for kind, origin, label, last in (
            ("handshake keys", "handshake secret", "hs", "ServerHello"),
            ("application keys", "master secret", "ap", "Finished"),
        ):
            seen = transcript(timeline, connection, name, last, "received")
            for side in ("client", "server"):
                secret = expand(client[origin], f"{side[0]} {label} traffic", seen, size, name)
                assert client[kind][f"{side}_secret"] == secret
                assert client[kind][f"{side}_key"] == expand(secret, "key", b"", key_size, name)
                assert client[kind][f"{side}_iv"] == expand(secret, "iv", b"", 12, name)
        seen = transcript(timeline, connection, name, "Finished", "sent")
        assert client["resumption master secret"] == expand(client["master secret"], "res master", seen, size, name)
        if choices.get("resume"):
            given = next(d for m, _, d in handshake(timeline, connection) if m == "NewSessionTicket")
            nonce = given[13 : 13 + given[12]]  # after the header, the lifetime and the age
            ticket = expand(client["resumption master secret"], "resumption", nonce, size, name)
            assert client["ticket's secret"] == ticket


@pytest.mark.parametrize("resume", ["", "yes", "id"])
@pytest.mark.parametrize("cipher", list(HASHES))
def test_tls_1_2_s_secrets_are_made_as_the_rfc_says(cipher, resume):
    _, timeline = run(tls="1.2", ciphers=cipher, resume=resume)
    name = HASHES[cipher]
    key, iv = {"aes128": (16, 4), "aes256": (32, 4), "chacha20": (32, 12)}[cipher]
    first = told(timeline, "client")
    seen = transcript(timeline, 1, name, "ClientKeyExchange", "sent")
    assert first["master secret"] == prf(first["premaster secret"], "extended master secret", seen, 48, name)
    for connection in (1, 2) if resume else (1,):
        client = told(timeline, "client", connection)
        assert client == told(timeline, "server", connection)
        assert client["master secret"] == first["master secret"]
        hellos = {m: d for m, _, d in handshake(timeline, connection)}
        randoms = hellos["ServerHello"][6:38] + hellos["ClientHello"][6:38]
        block = prf(client["master secret"], "key expansion", randoms, 2 * key + 2 * iv, name)
        cut = [block[:key], block[key : 2 * key], block[2 * key : 2 * key + iv], block[2 * key + iv :]]
        assert list(client["the connection's keys"].values()) == cut
        assert list(client["the connection's keys"]) == ["client_key", "server_key", "client_iv", "server_iv"]


@pytest.mark.parametrize("cipher", ["aes128", "chacha20"])
def test_the_keys_open_the_records(cipher):
    """The client's first encrypted record in TLS 1.2, as the server got it."""
    _, timeline = run(tls="1.2", ciphers=cipher)
    parts = told(timeline, "server")["the connection's keys"]
    lines = [e for e in timeline if e["program"] == "server" and e["event"] == "mbedtls.debug"]
    records = [d for _, dump, d in dumps(lines) if dump == "input record from network"]
    after = next(i for i, d in enumerate(records) if d[0] == 20) + 1  # ChangeCipherSpec
    header, body, finished = records[after][:5], records[after][5:], handshake(timeline, 1)
    sent = next(d for m, way, d in finished if (m, way) == ("Finished", "sent"))
    if cipher == "aes128":  # the rest of the nonce comes with the record
        opener, nonce, body = AESGCM(parts["client_key"]), parts["client_iv"] + body[:8], body[8:]
    else:  # the record's number, 0, changes nothing in it
        opener, nonce = ChaCha20Poly1305(parts["client_key"]), parts["client_iv"]
    known = bytes(8) + header[:3] + len(sent).to_bytes(2, "big")
    assert opener.decrypt(nonce, body, known) == sent


@each_version
def test_wireshark_s_secrets_are_the_same(tls):
    _, timeline = run(tls=tls)
    client = told(timeline, "client")
    shown = {
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET": lambda: client["handshake keys"]["client_secret"],
        "SERVER_HANDSHAKE_TRAFFIC_SECRET": lambda: client["handshake keys"]["server_secret"],
        "CLIENT_TRAFFIC_SECRET_0": lambda: client["application keys"]["client_secret"],
        "SERVER_TRAFFIC_SECRET_0": lambda: client["application keys"]["server_secret"],
        "CLIENT_RANDOM": lambda: client["master secret"],
    }
    for e in find(timeline, "tls.secret", "client"):
        assert bytes.fromhex(e["secret"]) == shown[e["name"]]()


@each_version
@pytest.mark.parametrize("resume", ["", "yes", "lost", "id"])
def test_the_diagram_shows_the_keys_and_on_request_the_secrets(tls, resume):
    directory, timeline = run(tls=tls, resume=resume)
    steps = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["steps"]
    derived = [s for s in steps if s["record"]["attributes"].get("event") in ("tls.keys", "tls.derived")]
    assert len(derived) == sum(len(keys(timeline, p)) for p in ("client", "server"))
    for step in derived:
        keyed = step["record"]["attributes"]["event"] == "tls.keys"
        assert step["group"] == ("" if keyed else "events")
        assert step["label"] == step["record"]["attributes"]["name"]
        assert step["about"]["text"] and step["about"]["links"]
        titles = [link["title"] for link in step["about"]["links"]]
        assert any(t.startswith("RFC 8446") for t in titles) == (tls == "1.3")
    names = [s["label"] for s in derived if s["group"] == "" and s["source"] == "client"]
    once = ["handshake keys", "application keys"] if tls == "1.3" else ["the connection's keys"]
    assert names == once * (2 if resume else 1)
    ticket_used = [s for s in derived if "from the ticket's secret" in " ".join(s["about"]["text"])]
    assert len(ticket_used) == (2 if (tls, resume) == ("1.3", "yes") else 0)


@pytest.mark.parametrize(
    "tls, choices, known",
    [("1.3", {"sni": "other.example"}, set()), ("1.3", {"broken": "expired"}, {"handshake keys"}),
     ("1.2", {"broken": "expired"}, set())],
)  # fmt: skip
def test_a_handshake_that_fails_gets_no_further(tls, choices, known):
    _, timeline = run(tls=tls, **choices)
    assert {k["name"] for k in keys(timeline, "client") if k["event"] == "tls.keys"} == known
