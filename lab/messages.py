"""The TLS messages of a run, rebuilt from Mbed TLS's own debug output
(TLS-2, TLS-4), without a patch.

At level 4, Mbed TLS 4.1.2 dumps each record's plaintext: before it encrypts
one, and after it decrypts one; records in the clear are dumped as they are
on the wire. The texts this reads are Mbed TLS's, not an interface it
promises, so they hold for the pinned release only; tests/test_run.py fails
if they change.
"""

from __future__ import annotations

import re

CCS, ALERT, HANDSHAKE, DATA = 20, 21, 22, 23
CONTENT = {CCS: "ChangeCipherSpec", ALERT: "Alert", HANDSHAKE: "Handshake", DATA: "ApplicationData"}
MESSAGES = {1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket", 8: "EncryptedExtensions", 11: "Certificate",
            12: "ServerKeyExchange", 13: "CertificateRequest", 14: "ServerHelloDone", 15: "CertificateVerify",
            16: "ClientKeyExchange", 20: "Finished"}  # fmt: skip
ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
          42: "bad_certificate", 43: "unsupported_certificate", 45: "certificate_expired", 46: "certificate_unknown",
          48: "unknown_ca", 50: "decode_error", 51: "decrypt_error", 70: "protocol_version", 80: "internal_error",
          109: "missing_extension", 112: "unrecognized_name", 116: "certificate_required",
          120: "no_application_protocol"}  # fmt: skip

_DUMP = re.compile(r"dumping '(.*)' \((\d+) bytes\)$")
_HEX = re.compile(r"[0-9a-f]{4}:  ((?:[0-9a-f]{2} )+)")


def dumps(events: list[dict], program: str):
    """One program's debug lines, each dump with its bytes put together:
    (time, text, None) or (time, the dump's name, bytes)."""
    lines = [(e["t"], e["text"]) for e in events if e["program"] == program and e["event"] == "mbedtls.debug"]
    i = 0
    while i < len(lines):
        t, text = lines[i]
        i += 1
        match = _DUMP.match(text)
        if match is None:
            yield t, text, None
            continue
        name, size, data = match[1], int(match[2]), b""
        while len(data) < size and i < len(lines) and (row := _HEX.match(lines[i][1] + " ")):
            data += bytes.fromhex(row[1])
            i += 1
        if len(data) != size:
            raise ValueError(f"{program}: '{name}' has {len(data)} of its {size} bytes")
        yield t, name, data


def messages(events: list[dict], program: str) -> list[dict]:
    """What `program` sent and received, in its own order."""
    found: list[dict] = []
    writing, reading = DATA, DATA  # the content type of the encrypted record being written or read
    encrypting = False
    unread: tuple | None = None  # a record being decrypted; it stays here if that fails
    clear: tuple | None = None  # a record as it came, until it's known whether it is encrypted

    def add(t: float, way: str, content: int, data: bytes, encrypted: bool) -> None:
        if content == HANDSHAKE:  # a record may hold several messages
            size = 4 + int.from_bytes(data[1:4], "big")
            if len(data) < size:
                raise ValueError(f"{program}: a handshake message split over records isn't read yet")
            if len(data) > size:
                add(t, way, content, data[:size], encrypted)
                add(t, way, content, data[size:], encrypted)
                return
        name = CONTENT.get(content, f"content type {content}")
        if content == HANDSHAKE:
            name = MESSAGES.get(data[0], f"handshake type {data[0]}")
        elif content == ALERT:
            name = f"Alert {ALERTS.get(data[1], data[1])}"
        found.append({"t": t, "program": program, "way": way, "message": name, "encrypted": encrypted, "bytes": data})

    for t, text, data in dumps(events, program):
        if data is None:
            if text == "=> write handshake message":
                writing = HANDSHAKE
            elif text == "=> send alert message":
                writing = ALERT
            elif text == "=> write":
                writing = DATA
            elif text == "=> decrypt buf" and clear is not None:
                reading, unread, clear = clear[2], clear, None  # TLS 1.2 shows an encrypted record's type; 1.3 hides it
            elif text == "<= read record" and clear is not None:
                add(*clear, False)
                clear = None
            elif text.startswith("record type after decrypt"):
                reading = int(text.rpartition(" ")[2])
        elif text == "before encrypt: output payload":
            add(t, "sent", writing, data, True)
            encrypting = True
        elif text == "input payload after decrypt":
            add(t, "received", reading, data, True)
            reading, unread = DATA, None
        elif text == "output record sent to network":
            if not encrypting:
                add(t, "sent", data[0], data[5:], False)
            encrypting = False
        elif text == "input record from network":
            if clear is not None:
                add(*clear, False)
            clear = (t, "received", data[0], data[5:])
    if clear is not None:
        add(*clear, False)
    if unread is not None:
        t, way, _, data = unread
        found.append({"t": t, "program": program, "way": way, "message": "unreadable record", "encrypted": True,
                      "bytes": data})  # fmt: skip
    return found
