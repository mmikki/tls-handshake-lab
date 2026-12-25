"""What a TLS message says: its fields, decoded from its bytes (TLS-4), for
TLS 1.3 (RFC 8446) and TLS 1.2 (RFC 5246).

Names are the ones the TLS registries use. A number without a name here is
shown in hexadecimal. Bytes that don't fit their own lengths raise
ValueError; nothing is guessed.
"""

from __future__ import annotations

VERSIONS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
SUITES = {  # those Mbed TLS 4.1.2 offers
    0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
    0x00A8: "TLS_PSK_WITH_AES_128_GCM_SHA256",
    0x00A9: "TLS_PSK_WITH_AES_256_GCM_SHA384",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC048: "TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256",
    0xC049: "TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384",
    0xC04C: "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256",
    0xC04D: "TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384",
    0xC05C: "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",
    0xC05D: "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",
    0xC060: "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
    0xC061: "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",
    0xC072: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
    0xC073: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
    0xC076: "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
    0xC077: "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
    0xC086: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
    0xC087: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",
    0xC08A: "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
    0xC08B: "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",
    0xC0AC: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
    0xC0AD: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
    0xC0AE: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
    0xC0AF: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAB: "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAC: "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
}
GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001A: "brainpoolP256r1",
    0x001B: "brainpoolP384r1", 0x001C: "brainpoolP512r1", 0x001D: "x25519", 0x001E: "x448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
}  # fmt: skip
SIGNATURES = {
    0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512",
    0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
}  # fmt: skip
EXTENSIONS = {
    0: "server_name", 10: "supported_groups", 11: "ec_point_formats", 13: "signature_algorithms",
    16: "application_layer_protocol_negotiation", 22: "encrypt_then_mac", 23: "extended_master_secret",
    35: "session_ticket", 41: "pre_shared_key", 42: "early_data", 43: "supported_versions", 44: "cookie",
    45: "psk_key_exchange_modes", 47: "certificate_authorities", 49: "post_handshake_auth", 51: "key_share",
    0xFF01: "renegotiation_info",
}  # fmt: skip
POINT_FORMATS = {0: "uncompressed", 1: "ansiX962_compressed_prime", 2: "ansiX962_compressed_char2"}
PSK_MODES = {0: "psk_ke", 1: "psk_dhe_ke"}
# A ServerHello with this random is a HelloRetryRequest (RFC 8446, 4.1.3).
DOWNGRADE = b"DOWNGRD"  # how a server's random ends if it took less than it can do (RFC 8446, 4.1.3)
RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def name(table: dict[int, str], number: int) -> str:
    return table.get(number, f"0x{number:04x}")


class Bytes:
    """Reads numbers and length-prefixed parts, and never past the end."""

    def __init__(self, data: bytes):
        self.data = data

    def __bool__(self) -> bool:
        return bool(self.data)

    def take(self, size: int) -> bytes:
        if size > len(self.data):
            raise ValueError(f"{size} bytes expected, {len(self.data)} left")
        taken, self.data = self.data[:size], self.data[size:]
        return taken

    def number(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def part(self, length_size: int) -> Bytes:
        return Bytes(self.take(self.number(length_size)))

    def der(self) -> tuple[int, Bytes]:
        """The next value of a certificate's encoding: its tag, and what is in it."""
        tag, size = self.number(1), self.number(1)
        return tag, Bytes(self.take(self.number(size & 0x7F) if size & 0x80 else size))

    def ders(self) -> list[tuple[int, Bytes]]:
        found = []
        while self:
            found.append(self.der())
        return found

    def numbers(self) -> list[int]:
        found = []
        while self:
            found.append(self.number(2))
        return found

    def end(self) -> None:
        if self:
            raise ValueError(f"{len(self.data)} bytes left over")


def extensions(data: Bytes, sender: str) -> dict:
    """The names of the extensions in order, and the fields of those the lab
    explains. `sender` is the message: some differ between the hellos."""
    fields: dict = {"extensions": []}
    while data:
        kind, body = data.number(2), data.part(2)
        fields["extensions"].append(name(EXTENSIONS, kind))
        if kind == 0 and body:  # a server answers with an empty one
            names = body.part(2)
            names.number(1)
            fields["sni"] = names.part(2).data.decode("ascii", "replace")
        elif kind == 16:
            protocols, offered = body.part(2), []
            while protocols:
                offered.append(protocols.part(1).data.decode("ascii", "replace"))
            fields["alpn"] = ", ".join(offered)
        elif kind == 43:
            versions = body.part(1).numbers() if sender == "ClientHello" else [body.number(2)]
            fields["versions" if sender == "ClientHello" else "version"] = ", ".join(
                name(VERSIONS, v) for v in versions
            )
        elif kind == 51:
            shares, groups, keys = body.part(2) if sender == "ClientHello" else body, [], []
            while shares:
                groups.append(name(GROUPS, shares.number(2)))
                if sender != "HelloRetryRequest":
                    keys.append(shares.part(2).data.hex())
            fields["key_share"] = ", ".join(groups)
            if keys:
                fields["public_key"] = ", ".join(keys)
        elif kind == 41 and sender == "ClientHello":  # TLS 1.3's tickets, and keys from beforehand
            identities, fields["identities"] = body.part(2), []
            while identities:
                identity = identities.part(2).data
                if identities.number(4):  # the ticket's age, which another key has none of (RFC 8446, 4.2.11)
                    fields["ticket"] = f"{len(identity)} bytes"
                    fields["identities"].append("the ticket")
                else:
                    fields["psk"] = identity.decode("ascii", "replace")
                    fields["identities"].append(fields["psk"])
            binders, fields["binders"] = body.part(2), []
            while binders:
                fields["binders"].append(binders.part(1).data.hex())
        elif kind == 41:
            fields["selected_identity"] = body.number(2)
        elif kind == 35 and body:  # TLS 1.2's; an empty one says that the sender knows tickets
            fields["ticket"] = f"{len(body.data)} bytes"
        elif kind == 10:
            fields["groups"] = [name(GROUPS, g) for g in body.part(2).numbers()]
        elif kind == 42:  # empty, but for how much a ticket allows
            fields["early_data"] = f"{body.number(4)} bytes at most" if sender == "NewSessionTicket" else "yes"
        elif kind == 47:
            fields["authorities"] = common_names(body.part(2))
        elif kind == 11:
            fields["point_formats"] = [POINT_FORMATS.get(f, str(f)) for f in body.part(1).data]
        elif kind == 45:
            fields["psk_modes"] = [PSK_MODES.get(m, str(m)) for m in body.part(1).data]
        elif kind == 0xFF01:  # empty in a first handshake, which is all that the lab makes
            fields["renegotiation"] = body.part(1).data.hex() or "no handshake before"
        elif kind == 13:
            fields["signature_algorithms"] = [name(SIGNATURES, s) for s in body.part(2).numbers()]
    return fields


def hello(body: Bytes, message: str) -> dict:
    version, random = name(VERSIONS, body.number(2)), body.take(32)
    if random == RETRY:
        message = "HelloRetryRequest"
    fields: dict = {"version": version, "random": random.hex(), "session_id": body.part(1).data.hex()}
    if message == "ClientHello":
        # The version field stays at 1.2; supported_versions says the rest.
        fields["cipher_suites"] = [name(SUITES, s) for s in body.part(2).numbers()]
        body.part(1)  # compression methods: only "none" since TLS 1.3
    else:
        fields["cipher_suite"] = name(SUITES, body.number(2))
        body.number(1)
    if body:
        fields |= extensions(body.part(2), message)
    if message == "ClientHello":
        fields["legacy_version"] = fields.pop("version")
        fields.setdefault("versions", fields["legacy_version"])
        # With a ticket the ID is a new one, only for the server to send back; in TLS 1.3 it means nothing. A key share
        # says that the client has TLS 1.3, even if someone on the path struck out the offer.
        if fields["versions"] == "TLS 1.2" and fields["session_id"] and not {"ticket", "key_share"} & set(fields):
            fields["session"] = f"{fields['session_id'][:16]}\u2026"
    else:
        fields["retry"] = message == "HelloRetryRequest"
        if random[-8:-1] == DOWNGRADE:
            fields["downgrade"] = f"{DOWNGRADE.decode()}, {random[-1]}"
    return fields


COMMON_NAME, ALTERNATIVE_NAMES = bytes.fromhex("550403"), bytes.fromhex("551d11")
RSA_KEY = bytes.fromhex("2a864886f70d010101")
CURVES = {bytes.fromhex("2a8648ce3d030107"): "secp256r1", bytes.fromhex("2b81040022"): "secp384r1"}
DNS_NAME, X509_EXTENSIONS = 0x82, 0xA3  # tags


def x509_name(name: Bytes) -> str:
    """The common names in a certificate's or a CA's name, which are all that
    the lab's own have; of others, the bytes."""
    whole, found = name.data, []
    for _, part in name.ders():
        for _, pair in part.ders():
            (_, kind), (_, value) = pair.ders()
            found.append(f"CN={value.data.decode()}" if kind.data == COMMON_NAME else "")
    return ",".join(found) if all(found) else whole.hex()


def key_kind(key: Bytes) -> str:
    (_, algorithm), (_, bits) = key.ders()
    kind, *more = [value.data for _, value in algorithm.ders()]
    if kind == RSA_KEY:
        bits.number(1)  # how many bits of the last byte aren't used: none
        (_, modulus), _ = bits.der()[1].ders()
        return f"RSA {int.from_bytes(modulus.data, 'big').bit_length()}"
    return f"ECDSA {CURVES[more[0]]}" if more and more[0] in CURVES else kind.hex()


def alternative_names(extensions: Bytes) -> str:
    for _, extension in extensions.der()[1].ders():
        kind, *_, (_, value) = extension.ders()
        if kind[1].data == ALTERNATIVE_NAMES:
            return ", ".join(name.data.decode() for tag, name in value.der()[1].ders() if tag == DNS_NAME)
    return ""


def x509_fields(der: bytes) -> dict[str, str]:
    """What the lab shows of a certificate (RFC 5280, 4.1)."""
    (_, signed), *_ = Bytes(der).der()[1].ders()
    # version, serial number, signature, issuer, validity, subject, key, and what is optional
    _, _, _, (_, issuer), _, (_, subject), (_, key), *more = signed.ders()
    names = next((alternative_names(value) for tag, value in more if tag == X509_EXTENSIONS), "")
    return {"subject": x509_name(subject), "issuer": x509_name(issuer), "key": key_kind(key), "names": names}


def certificate(body: Bytes, tls13: bool) -> dict:
    if tls13:
        body.part(1)  # the request's context, empty for a server
    entries, chain = body.part(3), []
    while entries:
        chain.append(x509_fields(entries.part(3).data))
        if tls13:
            entries.part(2)
    return {
        "certificates": len(chain),
        "subjects": ", ".join(c["subject"] for c in chain),
        "issuers": ", ".join(c["issuer"] for c in chain),
        "keys": ", ".join(c["key"] for c in chain),
        "names": chain[0]["names"] if chain else "",
    }


def common_names(names: Bytes) -> str:
    """The common names in a list of CAs' names (DER), which is all that the
    lab's own CAs have."""
    found = []
    while names:
        der = names.part(2).data
        at = der.find(b"\x06\x03\x55\x04\x03")  # the OID of a common name, then a string's tag and length
        found.append(der[at + 7 : at + 7 + der[at + 6]].decode("utf-8", "replace") if at >= 0 else der.hex())
    return ", ".join(found)


def certificate_request(body: Bytes, tls13: bool) -> dict:
    if tls13:
        body.part(1)  # the request's context
        return extensions(body.part(2), "CertificateRequest")
    body.part(1)  # the kinds of key, which the signature algorithms say better
    signatures = [name(SIGNATURES, s) for s in body.part(2).numbers()]
    return {"signature_algorithms": signatures, "authorities": common_names(body.part(2))}


def new_session_ticket(body: Bytes, tls13: bool) -> dict:
    fields = {"lifetime": f"{body.number(4)} s"}
    if tls13:
        fields |= {"age_add": body.number(4), "nonce": body.part(1).data.hex()}
    fields["ticket"] = f"{len(body.part(2).data)} bytes"
    if tls13:
        fields |= extensions(body.part(2), "NewSessionTicket")
    return fields


def signature(body: Bytes) -> dict:
    return {"signature_algorithm": name(SIGNATURES, body.number(2)), "signature": body.part(2).data.hex()}


def decode(message: str, data: bytes, tls13: bool) -> dict:
    """The fields of one message, as lab/messages.py names it. Most values are
    text; long lists are lists."""
    if message.startswith("Alert "):
        return {"alert_level": {1: "warning", 2: "fatal"}.get(data[0], str(data[0])), "alert_number": data[1]}
    if message in ("ChangeCipherSpec", "ApplicationData", "EndOfEarlyData", "unreadable record"):
        return {}
    whole = Bytes(data)
    whole.number(1)
    body = whole.part(3)
    whole.end()
    if message in ("ClientHello", "ServerHello"):
        fields = hello(body, message)
    elif message == "EncryptedExtensions":
        fields = extensions(body.part(2), message)
    elif message == "Certificate":
        fields = certificate(body, tls13)
    elif message == "NewSessionTicket":
        fields = new_session_ticket(body, tls13)
    elif message == "CertificateRequest":
        fields = certificate_request(body, tls13)
    elif message == "CertificateVerify":
        fields = signature(body)
    elif message == "ServerKeyExchange":  # ECDHE, the only kind the lab's suites lead to
        # With a pre-shared key, a hint comes first, which Mbed TLS leaves empty, and no signature follows (RFC 5489, 2).
        hint = {"psk_hint": body.part(2).data.decode("ascii", "replace")} if body.data[:1] == b"\0" else {}
        if body.number(1) != 3:
            return {}
        fields = {**hint, "key_share": name(GROUPS, body.number(2)), "public_key": body.part(1).data.hex()}
        if not hint:
            fields |= signature(body)
    elif message == "ClientKeyExchange":
        # The same: the identity comes first, and its length has two bytes. No public key is empty.
        psk = {"psk": body.part(2).data.decode("ascii", "replace")} if body.data[:1] == b"\0" else {}
        # And it is all that there is without a fresh key exchange (RFC 4279, 2).
        fields = psk if psk and not body else {**psk, "public_key": body.part(1).data.hex()}
    elif message == "Finished":
        fields = {"verify_data": body.take(len(body.data)).hex()}
    else:
        return {}
    body.end()
    return fields
