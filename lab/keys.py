"""The key schedule of a run (TLS-8): each secret that a side derives, from
Mbed TLS's own debug output, without a patch.

Mbed TLS 4.1.2 dumps the secrets as it derives them, but not the labels and
what goes into each. Those are fixed by RFC 8446 (7.1 and 7.3) and RFC 5246
(6.3 and 8.1), and are added here; tests/test_keys.py derives every secret
again by them. As in messages.py, the texts hold for the pinned release only.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from messages import ATTACKER, as_attacker, as_client, between, rejoined

_DUMP = re.compile(r"dumping '(.*)' \((\d+) bytes\)$")
_ROW = re.compile(r"[0-9a-f]{4}:  ((?:[0-9a-f]{2} )+)")
_SIZES = re.compile(r"keylen: (\d+), minlen: (\d+), ivlen: (\d+), maclen: 0$")

HELLOS, SERVER_DONE = "ClientHello to ServerHello", "ClientHello to the server's Finished"
CLIENT_DONE = "ClientHello to the client's Finished"

# Mbed TLS's name for a secret: ours, and how it is made.
SECRETS = {
    "ssl_tls13_compute_early_secret": ("early secret", {}),
    "Handshake secret": ("handshake secret", {"made_from": "early secret", "label": "derived"}),
    "Master secret": ("master secret", {"made_from": "handshake secret", "label": "derived"}),
    "Resumption master secret": (
        "resumption master secret",
        {"made_from": "master secret", "label": "res master", "covers": CLIENT_DONE},
    ),
    "Ticket-resumed PSK": ("ticket's secret", {"made_from": "resumption master secret", "label": "resumption"}),
    "premaster secret": ("premaster secret", {}),
    "master secret": ("master secret", {}),
}
# Mbed TLS's name for a part of a side's keys: which keys, and which part.
PARTS = {
    "Client early traffic secret": ("early data keys", "client_secret"),
    "client early write_key": ("early data keys", "client_key"),
    "client early write_iv": ("early data keys", "client_iv"),
    "Client handshake traffic secret": ("handshake keys", "client_secret"),
    "Server handshake traffic secret": ("handshake keys", "server_secret"),
    "client_handshake write_key": ("handshake keys", "client_key"),
    "server_handshake write_key": ("handshake keys", "server_key"),
    "client_handshake write_iv": ("handshake keys", "client_iv"),
    "server_handshake write_iv": ("handshake keys", "server_iv"),
    "Client application traffic secret": ("application keys", "client_secret"),
    "Server application traffic secret": ("application keys", "server_secret"),
    "client application_write_key:": ("application keys", "client_key"),
    "server application write key": ("application keys", "server_key"),
    "client application write IV": ("application keys", "client_iv"),
    "server application write IV": ("application keys", "server_iv"),
}
ORDER = [f"{side}_{part}" for side in ("client", "server") for part in ("secret", "key", "iv")]
LABELS = {
    "early data keys": {"made_from": "early secret", "labels": "c e traffic", "covers": "ClientHello"},
    "handshake keys": {"made_from": "handshake secret", "labels": "c hs traffic, s hs traffic", "covers": HELLOS},
    "application keys": {"made_from": "master secret", "labels": "c ap traffic, s ap traffic", "covers": SERVER_DONE},
}


def dumps(events: list[dict]) -> Iterator[tuple[float, str, bytes | str]]:
    """(time, name, bytes) of each dump, and (time, "", text) of any other line."""
    name, size, data, began = "", 0, b"", 0.0
    for e in events:
        if name and (row := _ROW.match(e["text"] + " ")):
            data += bytes.fromhex(row[1])
            if len(data) >= size:
                yield began, name, data
                name = ""
        elif match := _DUMP.match(e["text"]):
            name, size, data, began = match[1], int(match[2]), b"", e["t"]
        else:
            yield e["t"], "", e["text"]


def connections(timeline: list[dict], program: str) -> list[list[dict]]:
    """What `program`'s Mbed TLS said, for each of its connections."""
    found: list[list[dict]] = [[]]
    for e in timeline:
        if e["program"] == program and e["event"] == "lab.reconnect":
            found.append([])
        elif e["program"] == program and e["event"] == "mbedtls.debug":
            found[-1].append(e)
    return found


def split(block: bytes, key: int, least: int, iv: int) -> dict[str, str]:
    """TLS 1.2's key block, cut into its parts (RFC 5246, 6.3). A record of
    `least` bytes holds only a tag of 16, and the part of the nonce that is
    sent with it; the rest of the nonce, of `iv` bytes, is from the block."""
    fixed = iv - (least - 16)
    parts, at = {}, 0
    for name, size in (("client_key", key), ("server_key", key), ("client_iv", fixed), ("server_iv", fixed)):
        parts[name] = block[at : at + size].hex()
        at += size
    return parts


def keys(timeline: list[dict], program: str) -> list[dict]:
    """The secrets that `program` derived, in order: `tls.keys` for those that
    records are encrypted with, and `tls.derived` for those they come from."""
    if between(timeline):
        return rejoined(keys, timeline, program)
    if program == ATTACKER:
        return as_attacker(keys(as_client(timeline), "client"))
    found: list[dict] = []
    for number, events in enumerate(connections(timeline, program), 1):
        parts: dict[str, dict[str, str]] = {name: {} for name in LABELS}
        block = b""

        def add(t: float, event: str, name: str, connection: int = number, **fields: object) -> None:
            found.append({"t": t, "program": program, "connection": connection, "event": event, "name": name, **fields})

        for t, dump, data in dumps(events):
            if dump in SECRETS:
                name, made = SECRETS[dump]
                add(t, "tls.derived", name, **made, secret=data.hex())
            elif dump in PARTS:
                name, part = PARTS[dump]
                parts[name][part] = data.hex()
                if len(parts[name]) == sum(
                    keys == name for keys, _ in PARTS.values()
                ):  # only a client sends early data
                    details = {part: parts[name][part] for part in ORDER if part in parts[name]}
                    add(t, "tls.keys", name, **LABELS[name], details=details)
            elif dump == "key block":
                block = data
            elif not dump and block and (sizes := _SIZES.match(data)):
                made = {"made_from": "master secret", "labels": "key expansion"}
                add(t, "tls.keys", "the connection's keys", **made, details=split(block, *map(int, sizes.groups())))
                block = b""
    return found
