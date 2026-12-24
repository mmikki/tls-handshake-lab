"""Someone on the path, who saw what the client sent first and sends it to the
server again (LES-8): a third program, in a container of its own.

    attacker.py HOST PORT WAIT

It waits for WAIT seconds first, and 0 is for not at all. It reads the
records from standard input, a line each, in hexadecimal. It has
nothing else: no key, no certificate and no TLS. So it can't read what it
sends, nor what the server answers, and it can't go on with the handshake. As
the lab's other programs, it tells what it does in a line of JSON for each
event, on standard error, with the time by the clock that they share.
"""

from __future__ import annotations

import json
import socket
import sys
import time

HEADER = 5  # bytes of a record: its type, a version and its length


def tell(event: str, **fields: object) -> None:
    print(json.dumps({"t": time.monotonic(), "event": event, **fields}), file=sys.stderr, flush=True)


def received(server: socket.socket) -> bytes:
    try:
        return server.recv(65536)
    except ConnectionResetError:  # another way to close
        return b""


def main() -> None:
    tell("lab.started", format=1)
    records = [bytes.fromhex(line) for line in sys.stdin.read().split()]
    if wait := int(sys.argv[3]):
        tell("wire.waits", seconds=wait)
        time.sleep(wait)
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=10) as server:
        tell("wire.copied", records=str(len(records)))
        for record in records:
            tell("wire.record", way="sent", bytes=record.hex())
            server.sendall(record)
        # Nothing more to say. The server finds that out when it has read it all.
        server.shutdown(socket.SHUT_WR)
        data = b""
        while more := received(server):
            data += more
            while len(data) >= HEADER and len(data) >= (size := HEADER + int.from_bytes(data[3:5], "big")):
                tell("wire.record", way="received", bytes=data[:size].hex())
                data = data[size:]
    tell("lab.done")


if __name__ == "__main__":
    main()
