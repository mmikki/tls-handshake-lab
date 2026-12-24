"""The files for Wireshark (RUN-5), read back here by the formats' own rules."""

import struct
import time

import pytest
from conftest import each_version, find, run
from keys import dumps
from wireshark import checksum


def blocks(data):
    """(type, body) of each block of a pcapng file."""
    while data:
        kind, size = struct.unpack("<II", data[:8])
        assert size % 4 == 0 and data[size - 4 : size] == data[4:8]
        yield kind, data[8 : size - 4]
        data = data[size:]


def packets(directory):
    """(time, source port, target port, sequence, acknowledged, flags, data)"""
    for kind, body in blocks((directory / "capture.pcapng").read_bytes()):
        if kind == 6:
            _, high, low, size, whole = struct.unpack("<IIIII", body[:20])
            ip = body[20 : 20 + size]
            assert size == whole == struct.unpack(">H", ip[2:4])[0]
            assert checksum(ip[:20]) == 0 and checksum(ip[12:20] + struct.pack(">HH", 6, size - 20) + ip[20:]) == 0
            yield ((high << 32 | low) / 1e6, *struct.unpack(">HHII", ip[20:32]), ip[33], ip[40:])


def received(timeline, program):
    """The records that a side read, joined, for each connection."""
    joined = [b""]
    lines = [[]]
    for e in (e for e in timeline if e["program"] == program):
        if e["event"] == "lab.reconnect":
            lines.append([])
        elif e["event"] == "mbedtls.debug":
            lines[-1].append(e)
    joined = [b"".join(d for _, name, d in dumps(part) if name == "input record from network") for part in lines]
    return joined


@each_version
@pytest.mark.parametrize(
    "choices",
    [
        {},
        {"resume": "yes"},
        {"broken": "expired"},
        {"key": "rsa3072", "intermediates": "2"},
        {"psk": "same"},
        {"psk": "same", "fresh": "none", "leak": "later"},
    ],
    ids=str,
)
def test_the_capture_holds_what_each_side_sent(own_run, tls, choices):
    before = time.time()
    directory, timeline = run(tls=tls, **choices)
    streams, numbers = {}, {}
    last = before - 1
    for t, source, target, number, expected, flags, data in packets(directory):
        assert last <= t <= time.time() + 1
        last = t
        if flags & 2:
            numbers[source, target] = number
            streams[source, target] = b""
        assert number == numbers[source, target]  # nothing missing, nothing twice
        if flags & 16:
            assert expected == numbers[target, source]
        numbers[source, target] += len(data) + bool(flags & 3)
        streams[source, target] += data
    count = 2 if "resume" in choices else 1
    assert list(streams) == [pair for n in range(count) for pair in ((50001 + n, 4433), (4433, 50001 + n))]
    for n in range(count):
        for pair, reader in (((50001 + n, 4433), "server"), ((4433, 50001 + n), "client")):
            got = received(timeline, reader)[n]
            assert got and streams[pair].startswith(got)  # a side needn't read the last alert


@each_version
def test_the_keys_are_in_the_capture_and_beside_it(tls):
    directory, timeline = run(tls=tls, resume="yes")
    log = (directory / "keys.log").read_text()
    lines = [line.split(" ") for line in log.splitlines()]
    assert len(lines) == {"1.3": 8, "1.2": 2}[tls]
    told = {
        (e["name"], e["client_random"], e["secret"])
        for p in ("client", "server")
        for e in find(timeline, "tls.secret", p)
    }
    assert {tuple(line) for line in lines} == told
    found = list(blocks((directory / "capture.pcapng").read_bytes()))
    assert [kind for kind, _ in found[:3]] == [0x0A0D0D0A, 1, 0x0A]  # the keys before the packets that need them
    kind, size = struct.unpack("<II", found[2][1][:8])
    assert kind == 0x544C534B and found[2][1][8 : 8 + size].decode() == log
    assert b"were made up afterwards" in found[0][1]


def test_a_failure_before_any_key_still_has_a_capture():
    directory, _ = run(sni="other.example")
    assert (directory / "keys.log").read_text() == ""
    assert [d[0] for *_, d in packets(directory) if d] == [22, 21]  # a ClientHello, and an alert


def test_a_run_that_said_nothing_has_an_empty_capture(tmp_path):
    from wireshark import write_capture

    write_capture([{"program": "server", "event": "lab.text", "text": "no such image"}], tmp_path)
    assert list(packets(tmp_path)) == []
