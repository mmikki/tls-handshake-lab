"""The messages' fields (TLS-4), against what Mbed TLS says itself, and with
damaged bytes."""

import re

import pytest
from certificates import Certificates
from conftest import BOTH, each_version, find, run
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from fields import GROUPS, SUITES, decode, x509_fields
from messages import Reader, messages
from run import make_certificates


@pytest.fixture(scope="module", params=["1.3", "1.2"])
def handshake(request):
    _, timeline = run("api.example", BOTH, BOTH, request.param)
    return request.param, timeline, messages(timeline, "client")


def fields(found, name):
    return next(m["fields"] for m in found if m["message"] == name)


def test_every_message_is_decoded(handshake):
    _, _, found = handshake
    empty = {m["message"] for m in found if not m["fields"]}
    assert empty <= {"ChangeCipherSpec", "ApplicationData", "ServerHelloDone"}
    assert not [m for m in found if "undecoded" in m["fields"]]


def test_the_hellos_say_what_the_two_sides_asked_for_and_chose(handshake):
    tls, timeline, found = handshake
    asked, chose = fields(found, "ClientHello"), fields(found, "ServerHello")
    assert (asked["sni"], asked["alpn"], asked["versions"]) == ("api.example", "hello/2, hello/1", f"TLS {tls}")
    assert (chose["version"], chose["retry"]) == (f"TLS {tls}", False)
    # TLS 1.3 encrypts the chosen protocol, in EncryptedExtensions.
    assert fields(found, "EncryptedExtensions" if tls == "1.3" else "ServerHello")["alpn"] == "hello/2"
    assert chose["cipher_suite"] in asked["cipher_suites"]
    connected = find(timeline, "tls.connected", "client")[0]["cipher_suite"]
    assert chose["cipher_suite"] == connected.replace("TLS1-3-", "TLS-").replace("-", "_")
    secret = find(timeline, "tls.secret", "client")[0]
    assert asked["random"] == secret["client_random"]
    share = fields(found, "ServerHello" if tls == "1.3" else "ServerKeyExchange")["key_share"]
    assert share == "x25519" and share in asked["groups"]


def test_the_names_are_mbed_tls_s_own(handshake):
    _, timeline, found = handshake
    asked = fields(found, "ClientHello")
    text = "\n".join(e["text"] for e in find(timeline, "mbedtls.debug", "client"))
    suites = re.findall(r"client hello, add ciphersuite: (\w{4}), (\S+)", text)
    assert suites
    for number, name in suites:
        assert SUITES[int(number, 16)] == name.replace("TLS1-3-", "TLS-").replace("-", "_")
    assert asked["cipher_suites"][: len(suites)] == [SUITES[int(number, 16)] for number, _ in suites]
    groups = re.findall(r"NamedGroup: (\S+) \( (\w+) \)", text)
    assert groups
    for name, number in groups:
        assert GROUPS[int(number, 16)].replace("brainpoolP", "bp").replace("r1", "") == name.replace("r1", "")
    signatures = re.findall(r"sent signature scheme \[\w+\] (\S+)", text)
    assert asked["signature_algorithms"] == signatures


def test_each_extension_s_content_is_told(handshake):
    """TLS-4: the names alone would do only for those that are empty."""
    tls, timeline, found = handshake
    asked, chose = fields(found, "ClientHello"), fields(found, "ServerHello")
    told = {"server_name": "sni", "supported_groups": "groups", "signature_algorithms": "signature_algorithms",
            "application_layer_protocol_negotiation": "alpn", "supported_versions": "versions", "key_share": "public_key",
            "psk_key_exchange_modes": "psk_modes", "ec_point_formats": "point_formats"}  # fmt: skip
    empty = {"encrypt_then_mac", "extended_master_secret", "session_ticket"}
    assert set(asked["extensions"]) - empty <= set(told)
    assert all(asked[told[name]] for name in set(asked["extensions"]) - empty)
    if tls == "1.3":
        text = "".join(e["text"] for e in find(timeline, "mbedtls.debug", "server"))
        assert len(chose["public_key"]) == len(asked["public_key"]) == 64 and chose["public_key"] != asked["public_key"]
        assert asked["psk_modes"] and "key_share" in text
    else:
        assert (asked["point_formats"], chose["renegotiation"]) == (["uncompressed"], "no handshake before")


def test_the_certificate_message_holds_the_chain(handshake):
    _, _, found = handshake
    sent = fields(found, "Certificate")
    assert sent["certificates"] == 2
    assert sent["subjects"] == "CN=api.example, CN=Lab Intermediate"
    assert sent["issuers"] == "CN=Lab Intermediate, CN=Lab Root"


@pytest.mark.parametrize("given", [
    {}, {"key": "p384", "names": "wildcard", "key_usage": "both"}, {"key": "rsa2048", "names": "both", "usage": "any"},
    {"key": "rsa3072", "names": "subject", "usage": "none"}, {"ca_key": "p384", "intermediates": "2", "ca_usage": "sign"},
    {"ca_key": "rsa2048", "intermediates": "0", "subject": "My *.Own_Server-1", "root_subject": "My Root"},
], ids=str)  # fmt: skip
def test_a_certificate_is_read_as_another_library_reads_it(tmp_path, given):
    """The lab's own reader (lab/fields.py) against Python's `cryptography`."""
    given = {"client": "good", "client_names": "a.example,*.b.example"} | given
    make_certificates(tmp_path, Certificates(**given | {"intermediates": int(given.get("intermediates", 1))}))
    seen = 0
    for path in tmp_path.glob("*.crt"):
        for made in x509.load_pem_x509_certificates(path.read_bytes()):
            key = made.public_key()
            try:
                names = made.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            except x509.ExtensionNotFound:
                names = None
            assert x509_fields(made.public_bytes(Encoding.DER)) == {
                "subject": made.subject.rfc4514_string(),
                "issuer": made.issuer.rfc4514_string(),
                "key": f"ECDSA {key.curve.name}" if hasattr(key, "curve") else f"RSA {key.key_size}",
                "names": ", ".join(names.get_values_for_type(x509.DNSName)) if names else "",
            }
            seen += 1
    assert seen >= 5


def test_a_message_cut_short_or_too_long_is_refused(handshake):
    tls, _, found = handshake
    tried = 0
    for m in found:
        if m["message"] in ("ChangeCipherSpec", "ApplicationData") or m["message"].startswith("Alert"):
            continue
        body = m["bytes"][4:]
        # The message's own length is kept right, so the parts inside are tried.
        for wrong in [body[:n] for n in range(len(body))] + [body + b"\0"]:
            data = m["bytes"][:1] + len(wrong).to_bytes(3, "big") + wrong
            try:
                got = decode(m["message"], data, tls == "1.3")
            except ValueError:
                tried += 1
            else:
                # Finished has no parts; a hello may end before its extensions.
                assert m["message"] in ("Finished", "ServerHelloDone") or "extensions" not in got
    assert tried > 500


def test_a_message_that_cannot_be_decoded_is_still_shown():
    reader = Reader("client")
    lines = ["dumping 'output record sent to network' (9 bytes)", "0000:  16 03 03 00 04 02 00 00 00  ........."]
    found = [m for text in lines for m in reader.feed({"event": "mbedtls.debug", "t": 1.0, "text": text})]
    assert [m["message"] for m in found] == ["ServerHello"]
    assert found[0]["fields"] == {"undecoded": "2 bytes expected, 0 left"}


def test_a_dump_cut_short_is_an_error():
    reader = Reader("client")
    reader.feed({"event": "mbedtls.debug", "t": 1.0, "text": "dumping 'output record sent to network' (9 bytes)"})
    with pytest.raises(ValueError, match="0 of its 9 bytes"):
        reader.finish()


@each_version
def test_a_refusal_s_alert_has_its_level(tls):
    _, timeline = run("other.example", BOTH, BOTH, tls)
    alert = messages(timeline, "client")[-1]
    assert alert["message"] == "Alert unrecognized_name"
    assert alert["fields"] == {"alert_level": "fatal", "alert_number": 112}
