"""A run as files for Wireshark (RUN-5): capture.pcapng, which opens decrypted
as it has the keys in it, and keys.log, the same keys by themselves
(SSLKEYLOGFILE).

Capturing packets takes a privilege (CAP_NET_RAW) that nothing in the lab has
(SEC-4). It isn't needed for TLS: Mbed TLS dumps each record that it sends,
as it is on the wire, with its time. So the records in the capture are the
real ones, and the TCP and IP around them are made up here: each record is a
packet of its own, and nothing is lost or sent twice. The file says so.
"""

from __future__ import annotations

import struct
import time
from pathlib import Path

from keys import connections, dumps
from messages import ATTACK, ATTACKER, POSING, as_client, between, changed, halves, posing

CAPTURE, KEYS = "capture.pcapng", "keys.log"
COMMENT = (
    "Made by tls-handshake-lab. The TLS records are those that the client and the server sent, at the times they sent "
    "them, and those that an attacker sent, if the run has one. The TCP and IP around them were made up afterwards, with the connection's opening and closing. "
    "The keys are in this file: they were made for this run, and are never used again."
)
ADDRESS = bytes([127, 0, 0, 1])
SERVER_PORT, FIRST_CLIENT_PORT = 4433, 50001
FIN, SYN, PUSH, ACK = 0x01, 0x02, 0x08, 0x10
RAW_IP = 101  # the link type of packets that begin with IP


def sent(timeline: list[dict]) -> list[list[tuple[float, str, bytes]]]:
    """For each connection, (time, program, record) of each record sent. An
    attacker in between is the server on one, and the client on the other. If
    someone on the path changed something, there are two as well: what the
    client sent and got, and what the server did."""
    if between(timeline):
        return [records for half in halves(timeline).values() for records in sent(half)]
    found: list[list[tuple[float, str, bytes]]] = []
    for program in ("client", "server"):
        for number, events in enumerate(connections(timeline, program)):
            if number == len(found):
                found.append([])
            found[number] += [
                (t, program, data) for t, name, data in dumps(events) if name == "output record sent to network"
            ]
    if posing(timeline):  # on a connection of their own
        found[POSING - 1] += [(t, ATTACKER, data) for t, name, data in dumps(connections(as_client(timeline), "client")[0])
                              if name == "output record sent to network"]  # fmt: skip
    copies = [(e["t"], ATTACKER, bytes.fromhex(e["bytes"])) for e in timeline
              if e["event"] == "wire.record" and e["way"] == "sent"]  # fmt: skip
    if copies:
        found[ATTACK - 1] += copies
    if altered := changed(timeline):
        found = [as_seen_by(program, found[0], altered) for program in ("client", "server")]
    return [sorted(records, key=lambda r: r[0]) for records in found if records]


def as_seen_by(
    program: str, records: list[tuple[float, str, bytes]], altered: list[dict]
) -> list[tuple[float, str, bytes]]:
    """A connection's records, those of the other side as they came to `program`."""
    came = {bytes.fromhex(e["was"]): (e["t"], bytes.fromhex(e["now"])) for e in altered if e["sender"] != program}
    return [(came[data][0], who, came[data][1]) if who != program and data in came else (t, who, data)
            for t, who, data in records]  # fmt: skip


def key_log(timeline: list[dict]) -> str:
    """The secrets as Wireshark reads them, one from each side being enough.
    It finds them by the client's random value, and a copy of the client's
    hello has the same one. So the first secret of a name counts: of the
    attacker's connection, Wireshark can open only the early data."""
    found: dict[tuple[str, str], str] = {}
    for e in timeline:
        if e["event"] == "tls.secret" and e["name"] != "UNKNOWN":
            found.setdefault((e["name"], e["client_random"]), e["secret"])
    return "".join(f"{name} {random} {secret}\n" for (name, random), secret in found.items())


def checksum(data: bytes) -> int:
    """The Internet checksum (RFC 1071)."""
    data += bytes(len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def packet(source: int, target: int, number: int, expected: int, flags: int, data: bytes = b"") -> bytes:
    """An IPv4 packet with a TCP segment."""

    def tcp(check: int) -> bytes:
        return struct.pack(">HHIIBBHHH", source, target, number, expected, 5 << 4, flags, 0xFFFF, check, 0) + data

    size = 20 + len(data)
    pseudo = ADDRESS + ADDRESS + struct.pack(">BBH", 0, 6, size)

    def ip(check: int) -> bytes:
        return struct.pack(">BBHHHBBH", 0x45, 0, 20 + size, 0, 0x4000, 64, 6, check) + ADDRESS + ADDRESS

    return ip(checksum(ip(0))) + tcp(checksum(pseudo + tcp(0)))


def packets(timeline: list[dict]) -> list[tuple[float, bytes]]:
    """(time, packet) of the whole run."""
    found = []
    for index, records in enumerate(sent(timeline)):
        ports = {"client": FIRST_CLIENT_PORT + index, "server": SERVER_PORT}
        numbers = {"client": 0, "server": 0}

        def add(t: float, sender: str, flags: int, data: bytes = b"", ports=ports, numbers=numbers) -> None:
            program = "server" if sender == "server" else "client"  # or the attacker, on a port of its own too
            other = "server" if program == "client" else "client"
            expected = numbers[other] if flags & ACK else 0
            found.append((t, packet(ports[program], ports[other], numbers[program], expected, flags, data)))
            numbers[program] += len(data) + bool(flags & (SYN | FIN))

        first, last = records[0][0], records[-1][0]
        add(first - 3e-6, "client", SYN)
        add(first - 2e-6, "server", SYN | ACK)
        add(first - 1e-6, "client", ACK)
        for t, program, data in records:
            add(t, program, PUSH | ACK, data)
        add(last + 1e-6, "client", FIN | ACK)
        add(last + 2e-6, "server", FIN | ACK)
        add(last + 3e-6, "client", ACK)
    return found


def padded(data: bytes) -> bytes:
    return data + bytes(-len(data) % 4)


def block(kind: int, body: bytes) -> bytes:
    """A block of a pcapng file, with its length before and after."""
    size = struct.pack("<I", len(body) + 12)
    return struct.pack("<I", kind) + size + body + size


def capture(timeline: list[dict], since_boot: float) -> bytes:
    """The pcapng file. `since_boot` is what the wall clock is ahead of the
    programs' clock."""
    comment, secrets = COMMENT.encode(), key_log(timeline).encode()
    options = struct.pack("<HH", 1, len(comment)) + padded(comment) + bytes(4)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + options)
    out += block(1, struct.pack("<HHI", RAW_IP, 0, 0))
    if secrets:
        out += block(0x0A, struct.pack("<II", 0x544C534B, len(secrets)) + padded(secrets))  # "TLSK": a TLS key log
    for t, data in packets(timeline):
        micros = round((t + since_boot) * 1e6)
        head = struct.pack("<IIIII", 0, micros >> 32, micros & 0xFFFFFFFF, len(data), len(data))
        out += block(6, head + padded(data))
    return out


def write_capture(timeline: list[dict], directory: Path) -> None:
    (directory / KEYS).write_text(key_log(timeline))
    (directory / CAPTURE).write_bytes(capture(timeline, time.time() - time.monotonic()))
