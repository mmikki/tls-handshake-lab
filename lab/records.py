"""The TLS records of a run (TLS-9): what each side sent and read, with its
length, and the keys it was encrypted with, if any.

Mbed TLS 4.1.2 dumps each record as it is on the wire, its content before it
is encrypted or after it is decrypted, and says when a side goes over to other
keys. The number of a record under its keys isn't printed: it is counted here,
as both sides do. tests/test_records.py decrypts each record with the key and
the number that this gives. As in messages.py, the texts hold for the pinned
release only.
"""

from __future__ import annotations

from keys import connections, dumps
from messages import (
    ALERTS,
    ATTACK,
    ATTACKER,
    CONTENT,
    DATA,
    HANDSHAKE,
    MESSAGES,
    SKIPS,
    TOO_MUCH,
    WRITES,
    as_attacker,
    as_client,
    between,
    changed,
    posing,
    rejoined,
)

EARLY_KEYS, HANDSHAKE_KEYS, APPLICATION_KEYS, ONLY_KEYS = (
    "early data keys",
    "handshake keys",
    "application keys",
    "the connection's keys",
)
# How Mbed TLS begins to say that it goes over to other keys: which way, and to which, as keys.py names them.
SWITCHES = {
    "Switch to early data keys for outbound traffic": ("sent", EARLY_KEYS),
    "Switch to early keys for inbound traffic": ("received", EARLY_KEYS),
    "Switch to handshake keys for inbound traffic": ("received", HANDSHAKE_KEYS),
    "Switch to handshake traffic keys for outbound traffic": ("sent", HANDSHAKE_KEYS),
    "switching to handshake transform for outbound data": ("sent", HANDSHAKE_KEYS),
    "Switch to application keys for inbound traffic": ("received", APPLICATION_KEYS),
    "Switch to application keys for outbound traffic": ("sent", APPLICATION_KEYS),
    "switching to new transform spec for inbound data": ("received", ONLY_KEYS),
    "switching to new transform spec for outbound data": ("sent", ONLY_KEYS),
}
HEADER = 5  # bytes: the type, the version and the length
JUST_BEFORE = 1e-6  # a record is read before the message in it


def holds(content: int, data: bytes) -> str:
    """The messages in a record, by name."""
    if content != HANDSHAKE:
        return f"Alert {ALERTS.get(data[1], data[1])}" if CONTENT.get(content) == "Alert" else kind(content)
    found = []
    while data:
        found.append(MESSAGES.get(data[0], f"handshake type {data[0]}"))
        data = data[4 + int.from_bytes(data[1:4], "big") :]
    return ", ".join(found)


def kind(content: int) -> str:
    return CONTENT.get(content, f"content type {content}")


def seen(t: float, program: str, connection: int, way: str, data: bytes) -> dict:
    """A record as it is on the wire, before it is known what it holds."""
    return {"t": t, "program": program, "connection": connection, "event": "tls.record", "way": way, "type": kind(data[0]),
            "holds": "", "length": len(data) - HEADER, "keys": "", "details": {"bytes": data.hex()}}  # fmt: skip


def copied(timeline: list[dict]) -> list[dict]:
    """The records of the attacker, who has no keys. So of an encrypted one,
    it knows only what anyone can see."""
    found = []
    for e in changed(timeline):  # what they pass on as it is isn't told
        for t, way, record in ((e["t"] - 2 * JUST_BEFORE, "received", e["was"]), (e["t"], "sent", e["now"])):
            data = bytes.fromhex(record)
            found.append(seen(t, ATTACKER, 1, way, data) | {"holds": holds(data[0], data[HEADER:])})
    for e in timeline:
        if e["program"] == ATTACKER and e["event"] == "wire.record":
            data = bytes.fromhex(e["bytes"])
            found.append(seen(e["t"] - JUST_BEFORE, ATTACKER, ATTACK, e["way"], data))
            if data[0] != DATA:
                found[-1]["holds"] = holds(data[0], data[HEADER:])
    return found


def records(timeline: list[dict], program: str) -> list[dict]:
    """A `tls.record` for each record that `program` sent or read, in order."""
    if between(timeline):
        return rejoined(records, timeline, program)
    if program == ATTACKER and posing(timeline):
        return as_attacker(records(as_client(timeline), "client"))
    if program == ATTACKER:
        return copied(timeline)
    found: list[dict] = []
    other = "server" if program == "client" else "client"
    for number, events in enumerate(connections(timeline, program), 1):
        keys: dict[str, str] = {}  # by the way: those in use
        count = {"sent": 0, "received": 0}
        plain: bytes | None = None  # what the next record to be sent holds, if it is encrypted
        writing = DATA  # its type
        inner: int | None = None  # the type of the record read last, if it was hidden
        reading: dict | None = None  # the record read last, until its content is known

        def add(t: float, way: str, data: bytes, connection: int = number) -> dict:
            found.append(seen(t, program, connection, way, data))
            return found[-1]

        def protected(record: dict, keys: dict = keys, count: dict = count) -> None:
            """It is encrypted: with which key, and as which record since that came into use."""
            way = record["way"]
            sender = program if way == "sent" else other
            record["keys"] = keys.get(way, "")
            record["details"] = {"key": f"{sender}_key", "number": count[way], **record["details"]}
            count[way] += 1

        def opened(record: dict, content: int, data: bytes) -> None:
            record["holds"] = holds(content, data)
            record["details"] = {"content": kind(content), "content_length": len(data), **record["details"]}

        for t, dump, data in dumps(events):
            if dump == "before encrypt: output payload":
                plain = data
            elif dump == "output record sent to network":
                record = add(t, "sent", data)
                if plain is None:
                    opened(record, data[0], data[HEADER:])
                else:
                    protected(record)
                    opened(record, writing, plain)
                plain = None
            elif dump == "input record from network":
                reading, inner = add(t - JUST_BEFORE, "received", data), None
                opened(reading, data[0], data[HEADER:])
            elif dump == "input payload after decrypt" and reading is not None:
                opened(reading, inner if inner is not None else bytes.fromhex(reading["details"]["bytes"])[0], data)
                reading = None
            elif dump:
                continue
            elif data == "=> decrypt buf" and reading is not None:
                # Until it is opened, nobody knows what it holds.
                reading["holds"] = ""
                reading["details"] = {"bytes": reading["details"]["bytes"]}
                protected(reading)
            elif data.startswith("record type after decrypt"):
                inner = int(data.rpartition(" ")[2])
            elif (data in SKIPS or data.startswith(TOO_MUCH)) and reading is not None:
                # It was early data, which this side has no keys for. It doesn't count as one of those that come after.
                count["received"] -= bool(reading["keys"])
                reading.update(holds="", keys="", skipped="early data", details={"bytes": reading["details"]["bytes"]})
                reading = None
            elif data in WRITES:
                writing = WRITES[data]
            else:
                for text, (way, which) in SWITCHES.items():
                    if data.startswith(text):
                        keys[way], count[way] = which, 0
    return found
