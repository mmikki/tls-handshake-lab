"""Someone on the path, who recorded a connection and got a key afterwards: the
pre-shared one (LES-9), or that of the server's certificate (LES-12). Can they read what was said? A program of its own, in a
container without a network: it only reads.

It reads a line of JSON from standard input: the records of both sides, in
order, as anyone on the path can see them, and the key. It has nothing else.
So it makes every other key itself, by the RFCs' formulas (RFC 8446, 7.1, and
for TLS 1.2, RFC 4279 and RFC 5246), and tries to open the records with them.
What a key exchange gave never crossed the network. If there was one, that
part is missing here: zeros stand in for it, as TLS itself has it without a
key exchange, and nothing opens.

The key of a certificate goes into none of those formulas: the server only signs
with it. So with that one they have zeros for every part.

As the lab's other programs, it tells what it does in a line of JSON for each
event, on standard error, with the time by the clock that they share.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import time
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import load_pem_private_key

HEADER, RANDOM = 5, 32  # bytes of a record's header, and of a hello's random value
CHANGE_CIPHER_SPEC, HANDSHAKE, DATA = 20, 22, 23  # what is in a record
CLIENT_HELLO, SERVER_HELLO, CLIENT_KEY_EXCHANGE, FINISHED = 1, 2, 16, 20  # handshake messages
SUPPORTED_VERSIONS = 43
RETRY = hashlib.sha256(b"HelloRetryRequest").digest()  # a ServerHello's random, if it asks for another hello
# A cipher suite's hash, cipher, and bytes of a key.
SUITES = {
    0x1301: ("sha256", AESGCM, 16), 0x1302: ("sha384", AESGCM, 32), 0x1303: ("sha256", ChaCha20Poly1305, 32),
    0x00A8: ("sha256", AESGCM, 16), 0x00A9: ("sha384", AESGCM, 32),
    0xC02B: ("sha256", AESGCM, 16), 0xC02C: ("sha384", AESGCM, 32), 0xCCA9: ("sha256", ChaCha20Poly1305, 32),
    0xC02F: ("sha256", AESGCM, 16), 0xC030: ("sha384", AESGCM, 32), 0xCCA8: ("sha256", ChaCha20Poly1305, 32),
    0xCCAB: ("sha256", ChaCha20Poly1305, 32), 0xCCAC: ("sha256", ChaCha20Poly1305, 32),
}  # fmt: skip


def tell(event: str, **fields: object) -> None:
    print(json.dumps({"t": time.monotonic(), "event": event, **fields}), file=sys.stderr, flush=True)


@dataclass
class Keys:
    """One side's key and IV, and how many records it has protected."""

    cipher: object
    iv: bytes
    count: int = 0

    def open(self, record: bytes, tls13: bool) -> bytes:
        header, body, number = record[:HEADER], record[HEADER:], self.count.to_bytes(8, "big")
        if len(self.iv) == 4:  # AES-GCM in TLS 1.2: the rest of the nonce is in the record (RFC 5288, 3)
            nonce, body = self.iv + body[:8], body[8:]
        else:
            nonce = (int.from_bytes(self.iv, "big") ^ self.count).to_bytes(12, "big")
        known = header if tls13 else number + header[:3] + (len(body) - 16).to_bytes(2, "big")
        plain = self.cipher.decrypt(nonce, body, known)
        self.count += 1
        return plain


def expand(secret: bytes, label: str, context: bytes, size: int, name: str) -> bytes:
    """HKDF-Expand-Label (RFC 8446, 7.1), for one block of output, which is all that it is used for."""
    text = b"tls13 " + label.encode()
    info = size.to_bytes(2, "big") + bytes([len(text)]) + text + bytes([len(context)]) + context
    return hmac.digest(secret, info + b"\1", name)[:size]


def prf(secret: bytes, label: bytes, seed: bytes, size: int, name: str) -> bytes:
    """TLS 1.2's (RFC 5246, 5)."""
    out, a = b"", label + seed
    while len(out) < size:
        a = hmac.digest(secret, a, name)
        out += hmac.digest(secret, a + label + seed, name)
    return out[:size]


def split(data: bytes) -> list[bytes]:
    """The handshake messages in a record."""
    found = []
    while data:
        size = 4 + int.from_bytes(data[1:4], "big")
        found.append(data[:size])
        data = data[size:]
    return found


def chosen(hello: bytes) -> tuple[int, bool]:
    """The cipher suite in a ServerHello, and whether it is for TLS 1.3."""
    at = 4 + 2 + RANDOM
    at += 1 + hello[at]  # the session's ID
    suite = int.from_bytes(hello[at : at + 2], "big")
    at += 2 + 1 + 2  # the suite, the compression, and the extensions' length
    kinds = set()
    while at < len(hello):
        kinds.add(int.from_bytes(hello[at : at + 2], "big"))
        at += 4 + int.from_bytes(hello[at + 2 : at + 4], "big")
    return suite, SUPPORTED_VERSIONS in kinds


class Listener:
    """Goes through a recorded connection as each side did, with the pre-shared key only, if there is one."""

    def __init__(self, psk: bytes | None):
        self.psk = psk
        self.seen = b""  # the handshake so far
        self.randoms: dict[int, bytes] = {}
        self.name, self.cipher, self.size, self.tls13 = "", None, 0, False
        self.secret = b""  # the handshake secret, and then the master secret
        self.keys: dict[str, Keys] = {}
        self.next: dict[str, Keys] = {}  # those that a side goes over to later

    def digest(self) -> bytes:
        return hashlib.new(self.name, self.seen).digest()

    def traffic(self, stage: str) -> dict[str, Keys]:
        """TLS 1.3's keys for one part of the connection."""
        found = {}
        for side in ("client", "server"):
            size = hashlib.new(self.name).digest_size
            secret = expand(self.secret, f"{side[0]} {stage} traffic", self.digest(), size, self.name)
            key, iv = (expand(secret, label, b"", n, self.name) for label, n in (("key", self.size), ("iv", 12)))
            found[side] = Keys(self.cipher(key), iv)
        return found

    def onwards(self, secret: bytes) -> bytes:
        """The next secret of TLS 1.3's chain, into which only zeros go."""
        size, empty = hashlib.new(self.name).digest_size, hashlib.new(self.name).digest()
        return hmac.digest(expand(secret, "derived", empty, size, self.name), bytes(size), self.name)

    def message(self, side: str, data: bytes) -> None:
        kind = data[0]
        if kind == SERVER_HELLO:
            suite, self.tls13 = chosen(data)
            self.name, self.cipher, self.size = SUITES[suite]
            if data[6 : 6 + RANDOM] == RETRY:  # a hash stands for the first hello (RFC 8446, 4.4.1)
                first = self.digest()
                self.seen = bytes([254, 0, 0, len(first)]) + first + data
                return
        self.seen += data
        if kind in (CLIENT_HELLO, SERVER_HELLO):
            self.randoms[kind] = data[6 : 6 + RANDOM]
        if self.tls13 and kind == SERVER_HELLO:
            size = hashlib.new(self.name).digest_size
            early = hmac.digest(bytes(size), self.psk or bytes(size), self.name)
            self.secret = self.onwards(early)
            self.keys = self.traffic("hs")
        elif self.tls13 and (kind, side) == (FINISHED, "server"):
            self.secret = self.onwards(self.secret)
            self.next = self.traffic("ap")
        elif kind == CLIENT_KEY_EXCHANGE:
            self.older()
        if self.tls13 and kind == FINISHED:  # each side's own is its last with these keys
            self.keys[side] = self.next[side]

    def older(self) -> None:
        """TLS 1.2's keys, all from one block. Mbed TLS always makes the master secret from the handshake's hash (RFC 7627)."""
        premaster = bytes(32)  # what the key exchange gave
        if self.psk:
            size = len(self.psk).to_bytes(2, "big")
            premaster = size + bytes(len(self.psk)) + size + self.psk
        master = prf(premaster, b"extended master secret", self.digest(), 48, self.name)
        iv = 4 if self.cipher is AESGCM else 12
        block = prf(master, b"key expansion", self.randoms[SERVER_HELLO] + self.randoms[CLIENT_HELLO],
                    2 * (self.size + iv), self.name)  # fmt: skip
        for n, side in enumerate(("client", "server")):
            key, start = block[n * self.size : (n + 1) * self.size], 2 * self.size + n * iv
            self.next[side] = Keys(self.cipher(key), block[start : start + iv])

    def record(self, side: str, record: bytes) -> str | None:
        """The program's data in a record, if there is any. An InvalidTag if it can't be opened."""
        kind, data = record[0], record[HEADER:]
        if kind == CHANGE_CIPHER_SPEC:
            if not self.tls13:
                self.keys[side] = self.next[side]
            return None
        if self.tls13 and kind != DATA:
            if kind == HANDSHAKE:  # a second hello can follow a HelloRetryRequest
                self.clear(side, data)
            return None
        if side in self.keys:
            data = self.keys[side].open(record, self.tls13)
            if self.tls13:  # the true type is at the end, before zeros
                data = data.rstrip(b"\0")
                kind, data = data[-1], data[:-1]
        if kind == HANDSHAKE:
            self.clear(side, data)
        return data.decode("utf-8", "replace") if kind == DATA else None

    def clear(self, side: str, data: bytes) -> None:
        for message in split(data):
            self.message(side, message)


def main() -> None:
    tell("lab.started", format=1)
    given = json.loads(sys.stdin.read())
    records = [(side, bytes.fromhex(data)) for side, data in given["records"]]
    tell("wire.recorded", records=str(len(records)))
    if "certificate" in given:
        certificate = x509.load_pem_x509_certificate(given["certificate"].encode())
        key = load_pem_private_key(given["key"].encode(), None)
        if key.public_key() != certificate.public_key():
            sys.exit("The key isn't that of the certificate.")
        tell("lab.stolen", whose="server", subject=certificate.subject.rfc4514_string())
    else:
        tell("lab.leaked", identity=given["identity"], key=given["key"])
    listener = Listener(None if "certificate" in given else bytes.fromhex(given["key"]))
    for number, (side, record) in enumerate(records):
        try:
            text = listener.record(side, record)
        except InvalidTag:
            tell("wire.sealed", sender=side, records=str(len(records) - number))
            break
        if text is not None:
            tell("wire.opened", sender=side, text=text)
    tell("lab.done")


if __name__ == "__main__":
    main()
