"""Someone on the path who passes everything on, and changes a little of it
to make the two speak an older TLS (LES-10): a program in a container of its own.

    changer.py LISTEN HOST PORT older|unmarked

It takes the client's connection on the port LISTEN, and makes one of its own
to the server. From the client's hello it strikes out the offer of TLS 1.3.
With `unmarked`, it also wipes out the mark by which a server that has TLS 1.3
says that it was asked for less. It has nothing else: no key, no certificate
and no TLS. All that it changes is in the clear. As the lab's other programs,
it tells what it does in a line of JSON for each event, on standard error, with
the time by the clock that they share.
"""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
from collections.abc import Iterator

HEADER = 5  # bytes of a record: its type, a version and its length
HANDSHAKE, CLIENT_HELLO, SERVER_HELLO = 22, 1, 2
SUPPORTED_VERSIONS, TLS13 = 43, b"\x03\x04"
RANDOM = slice(HEADER + 4 + 2, HEADER + 4 + 2 + 32)  # after the message's own header, and a version
MARK = b"DOWNGRD\x01"  # how the random value of such a server ends (RFC 8446, 4.1.3)
PATIENCE = 10  # seconds


def tell(event: str, **fields: object) -> None:
    # In one piece: two threads tell what they do.
    sys.stderr.write(json.dumps({"t": time.monotonic(), "event": event, **fields}) + "\n")
    sys.stderr.flush()


def number(data: bytes) -> int:
    return int.from_bytes(data, "big")


def struck_out(record: bytes) -> bytes:
    """The client's hello, without its offer of TLS 1.3, and with every length put right."""
    body = record[HEADER + 4 :]
    at = 2 + 32
    at += 1 + body[at]  # the session's ID
    at += 2 + number(body[at : at + 2])  # the cipher suites
    at += 1 + body[at]  # the compression methods
    rest, kept = body[at + 2 :], b""
    while rest:
        kind, size = number(rest[:2]), number(rest[2:4])
        data, rest = rest[4 : 4 + size], rest[4 + size :]
        if kind == SUPPORTED_VERSIONS:
            versions = [data[i : i + 2] for i in range(1, len(data), 2)]
            left = b"".join(v for v in versions if v != TLS13)
            data = bytes([len(left)]) + left
        kept += kind.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data
    body = body[:at] + len(kept).to_bytes(2, "big") + kept
    message = bytes([CLIENT_HELLO]) + len(body).to_bytes(3, "big") + body
    return record[:3] + len(message).to_bytes(2, "big") + message


def unmarked(record: bytes) -> bytes:
    """The server's hello, with other bytes where the mark was, if it was there."""
    random = record[RANDOM]
    if not random.endswith(MARK):
        return record
    return record[: RANDOM.start] + random[: -len(MARK)] + bytes(len(MARK)) + record[RANDOM.stop :]


def records(source: socket.socket) -> Iterator[bytes]:
    data = b""
    while True:
        try:
            more = source.recv(65536)
        except OSError:  # another way to close
            return
        if not more:
            return
        data += more
        while len(data) >= HEADER and len(data) >= (size := HEADER + number(data[3:5])):
            yield data[:size]
            data = data[size:]


def pass_on(source: socket.socket, target: socket.socket, sender: str, message: int, what: str, change) -> None:
    """Everything from one side to the other. The first record is changed, if it holds this message."""
    first = True
    for record in records(source):
        now = change(record) if first and (record[0], record[HEADER]) == (HANDSHAKE, message) else record
        first = False
        if now != record:
            tell("wire.changed", sender=sender, what=what, was=record.hex(), now=now.hex())
        try:
            target.sendall(now)
        except OSError:  # it has gone, but what it sent before may still be on its way
            break
    try:
        target.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def main() -> None:
    listen, host, port, how = sys.argv[1:]
    tell("lab.started", format=1)
    with socket.create_server(("127.0.0.1", int(listen))) as door:
        door.settimeout(PATIENCE)
        tell("lab.listening", port=listen)
        client, _ = door.accept()
    with client, socket.create_connection((host, int(port)), timeout=PATIENCE) as server:
        client.settimeout(PATIENCE)
        there = threading.Thread(target=pass_on, args=(client, server, "client", CLIENT_HELLO, "offer", struck_out))
        there.start()
        pass_on(
            server, client, "server", SERVER_HELLO, "mark", unmarked if how == "unmarked" else lambda record: record
        )
        there.join()
    tell("lab.done")


if __name__ == "__main__":
    main()
