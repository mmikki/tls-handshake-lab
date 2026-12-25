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
from collections.abc import Callable, Iterable

from fields import decode

CCS, ALERT, HANDSHAKE, DATA = 20, 21, 22, 23
CONTENT = {CCS: "ChangeCipherSpec", ALERT: "Alert", HANDSHAKE: "Handshake", DATA: "ApplicationData"}
MESSAGES = {1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket", 5: "EndOfEarlyData", 8: "EncryptedExtensions", 11: "Certificate",
            12: "ServerKeyExchange", 13: "CertificateRequest", 14: "ServerHelloDone", 15: "CertificateVerify",
            16: "ClientKeyExchange", 20: "Finished"}  # fmt: skip
ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure", 41: "no_certificate",
          42: "bad_certificate", 43: "unsupported_certificate", 44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
          47: "illegal_parameter", 48: "unknown_ca", 50: "decode_error", 51: "decrypt_error", 70: "protocol_version", 80: "internal_error",
          109: "missing_extension", 112: "unrecognized_name", 115: "unknown_psk_identity", 116: "certificate_required",
          120: "no_application_protocol"}  # fmt: skip

# What Mbed TLS says before it writes a record, and the type of what is in it.
# A write of data can have a ticket's message within it, and goes on after that.
WRITES = {"=> write handshake message": HANDSHAKE, "<= write handshake message": DATA, "=> send alert message": ALERT,
          "=> write": DATA, "=> write early_data": DATA}  # fmt: skip
# What a server says when it leaves out a record of early data, and when it has read one.
SKIPS = (
    "EarlyData: deprotect and discard app data records.",
    "EarlyData: Ignore application message before 2nd ClientHello",
)
TOO_MUCH, TAKEN = "EarlyData: Too much early data received", "Received early data"

# The third connection to the server, if there is one, is from someone who
# sends a copy of the client's early data (lab/attacker.py). An attacker with
# the client's own key comes on the second: they run the lab's client. One in
# between has the client's connection, which is the first, and one of their own
# to the server, the second.
ATTACKER, ATTACK, POSING = "attacker", 3, 2
PEERS = {"client": "server", "server": "client", ATTACKER: "server"}

_DUMP = re.compile(r"dumping '(.*)' \((\d+) bytes\)$")
_HEX = re.compile(r"[0-9a-f]{4}:  ((?:[0-9a-f]{2} )+)")


def posing(timeline: Iterable[dict]) -> bool:
    """Whether the run has an attacker who does TLS as the client, with its key."""
    return any((e["program"], e["event"]) == (ATTACKER, "mbedtls.debug") and "side" not in e for e in timeline)


def between(timeline: Iterable[dict]) -> bool:
    """Whether the run has an attacker in between, who is the server to the
    client and the client to the server. Their events say which (src/between.c)."""
    return any(e["program"] == ATTACKER and "side" in e for e in timeline)


def changed(timeline: Iterable[dict]) -> list[dict]:
    """What someone on the path changed on its way (lab/changer.py)."""
    return [e for e in timeline if e["event"] == "wire.changed"]


# Of each of the two connections of such a run, whom the attacker is there.
SIDES = {1: "server", 2: "client"}


def halves(timeline: Iterable[dict]) -> dict[int, list[dict]]:
    """The two connections of such a run, each as a run of its own, between a
    client and a server. What the attacker did as neither goes with the first."""
    found: dict[int, list[dict]] = {number: [] for number in SIDES}
    for e in timeline:
        if e["program"] != ATTACKER:
            found[1 if e["program"] == "client" else 2].append(e)
        elif "side" not in e:
            found[1].append(e)
        else:
            number = next(n for n, side in SIDES.items() if side == e["side"])
            found[number].append({**e, "program": e["side"]})
    return found


def rejoined(how: Callable[[list[dict], str], list[dict]], timeline: Iterable[dict], program: str) -> list[dict]:
    """What `how` finds of `program` in a run with an attacker in between: it
    is asked of each connection, as of a run of its own."""
    found = []
    for number, half in halves(timeline).items():
        names = {SIDES[number]: ATTACKER}
        for role in ("client", "server"):
            if names.get(role, role) == program:
                found += [
                    {**x, "program": program, "connection": number}
                    | ({"peer": names.get(x["peer"], x["peer"])} if "peer" in x else {})
                    for x in how(half, role)
                ]
    return found


def as_client(timeline: Iterable[dict]) -> list[dict]:
    """What such an attacker's program said, as the client's: it is the same program."""
    return [{**e, "program": "client"} for e in timeline if e["program"] == ATTACKER]


def as_attacker(found: list[dict]) -> list[dict]:
    """What was made of that, as the attacker's again, on their connection."""
    return [{**x, "program": ATTACKER, "connection": x["connection"] + POSING - 1} for x in found]


class Reader:
    """Reads one program's debug lines as they come, and gives its messages."""

    def __init__(self, program: str, attack: int = ATTACK):
        self.program, self.attack = program, attack
        self.connection = ATTACK - 1 if program == ATTACKER else 0
        self.found: list[dict] = []
        self._connect()

    def _connect(self) -> None:
        """A new connection: nothing of the one before is left."""
        self.connection += 1
        self.offered: str | None = None  # the session id of a ClientHello that asks to go on
        self.identities: list[str] = []  # what a TLS 1.3 ClientHello names, to go on from or to share a key by
        self.dump: tuple[float, str, int, bytes] | None = None  # a dump still being read
        self.writing = self.reading = DATA  # the content type of the encrypted record written or read
        self.encrypting = False
        self.unread: tuple | None = None  # a record being decrypted; it stays here if that fails
        self.clear: tuple | None = None  # a record as it came, until it's known whether it is encrypted
        self.tls13 = False
        self.early = False  # whether what is being written is early data
        self.retried = False  # whether the server has asked for another ClientHello

    def feed(self, event: dict) -> list[dict]:
        """The messages that one more event completes: none, for most."""
        if event["event"] == "mbedtls.debug":
            self._line(event["t"], event["text"])
        elif event["event"] == "wire.record" and event["way"] == "sent":
            data = bytes.fromhex(event["bytes"])
            self.early = data[0] == DATA
            # What is encrypted stays so: the attacker has no keys, and sends the record as it is.
            self._add(event["t"], "sent", data[0], data if self.early else data[5:], self.early)
        elif event["event"] == "lab.reconnect":
            found = self.finish()
            self._connect()
            return found
        found, self.found = self.found, []
        return found

    def finish(self) -> list[dict]:
        """What is left when the program has ended."""
        if self.dump is not None:
            _, name, size, data = self.dump
            raise ValueError(f"{self.program}: '{name}' has {len(data)} of its {size} bytes")
        self._came_in_the_clear()
        if self.unread is not None:
            t, way, _, data = self.unread
            self._found(t, way, "unreadable record", data, True)
        found, self.found = self.found, []
        return found

    def _line(self, t: float, text: str) -> None:
        if self.dump is not None:
            began, name, size, data = self.dump
            row = _HEX.match(text + " ")
            if row is None:
                raise ValueError(f"{self.program}: '{name}' has {len(data)} of its {size} bytes")
            data += bytes.fromhex(row[1])
            self.dump = (began, name, size, data)
        elif match := _DUMP.match(text):
            self.dump = (t, match[1], int(match[2]), b"")
        else:
            self._text(t, text)
            return
        began, name, size, data = self.dump
        if len(data) >= size:
            self.dump = None
            self._dumped(began, name, data)

    def _text(self, t: float, text: str) -> None:
        if text in WRITES:
            self.writing, self.early = WRITES[text], text == "=> write early_data"
        elif text in SKIPS and (record := self.unread or self.clear):
            self.unread = self.clear = None
            self._found(record[0], record[1], "ApplicationData", record[3], True, early="skipped")
        elif text.startswith(TOO_MUCH) and self.clear:  # before it gets to say that it skips it
            record, self.clear = self.clear, None
            self._found(record[0], record[1], "ApplicationData", record[3], True, early="too much")
        elif text.startswith((TOO_MUCH, TAKEN)):
            self.last["fields"]["early"] = "too much" if text.startswith(TOO_MUCH) else "taken"
        elif text == "=> decrypt buf" and self.clear is not None:
            # TLS 1.2 shows an encrypted record's type; 1.3 hides it.
            self.reading, self.unread, self.clear = self.clear[2], self.clear, None
        elif text == "<= read record":
            self._came_in_the_clear()
        elif text.startswith("record type after decrypt"):
            self.reading = int(text.rpartition(" ")[2])

    def _dumped(self, t: float, name: str, data: bytes) -> None:
        if name == "before encrypt: output payload":
            self._add(t, "sent", self.writing, data, True)
            self.encrypting = True
        elif name == "input payload after decrypt":
            self._add(t, "received", self.reading, data, True)
            self.reading, self.unread = DATA, None
        elif name == "output record sent to network":
            if not self.encrypting:
                self._add(t, "sent", data[0], data[5:], False)
            self.encrypting = False
        elif name == "input record from network":
            self._came_in_the_clear()
            self.clear = (t, "received", data[0], data[5:])

    def _came_in_the_clear(self) -> None:
        if self.clear is not None:
            clear, self.clear = self.clear, None
            self._add(*clear, False)

    def _add(self, t: float, way: str, content: int, data: bytes, encrypted: bool) -> None:
        name = CONTENT.get(content, f"content type {content}")
        if content == HANDSHAKE:  # a record may hold several messages
            size = 4 + int.from_bytes(data[1:4], "big")
            if len(data) < size:
                raise ValueError(f"{self.program}: a handshake message split over records isn't read yet")
            if len(data) > size:
                self._add(t, way, content, data[:size], encrypted)
                self._add(t, way, content, data[size:], encrypted)
                return
            name = MESSAGES.get(data[0], f"handshake type {data[0]}")
        elif content == ALERT:
            name = f"Alert {ALERTS.get(data[1], data[1])}"
        self._found(
            t, way, name, data, encrypted, early="yes" if self.early and way == "sent" and content == DATA else ""
        )

    def _found(self, t: float, way: str, name: str, data: bytes, encrypted: bool, early: str = "") -> None:
        try:
            fields = decode(name, data, self.tls13)
        except ValueError as e:
            fields = {"undecoded": str(e)}
        if early:
            fields["early"] = early
        if name == "ServerHello":
            self.tls13 = fields.get("version") == "TLS 1.3"
            if fields.get("retry"):  # on the wire, a ServerHello with a fixed random
                name, self.retried = "HelloRetryRequest", True
            else:
                chosen = fields.pop("selected_identity", None)
                taken = self.identities[chosen] if chosen is not None and chosen < len(self.identities) else None
                if self.offered is not None:
                    # In TLS 1.2, a server that resumes sends the client's session id back (RFC 5077, 3.4).
                    fields["resumed"] = (
                        taken == "the ticket" if self.tls13 else fields.get("session_id") == self.offered
                    )
                if taken is not None and taken != "the ticket":
                    fields["psk"] = taken
        elif name == "ClientHello":
            self.offered = fields.get("session_id", "") if "ticket" in fields or "session" in fields else None
            self.identities = fields.get("identities", [])
            if self.retried:
                fields["after_retry"] = True
        peer = ATTACKER if (self.program, self.connection) == ("server", self.attack) else PEERS[self.program]
        self.last = {"t": t, "program": self.program, "connection": self.connection, "peer": peer, "way": way,
                     "message": name, "encrypted": encrypted, "bytes": data, "fields": fields}  # fmt: skip
        self.found.append(self.last)


def passed_on(altered: list[dict]) -> list[dict]:
    """The messages that someone on the path changed, as they read and sent them.
    The rest they pass on as it is, so it goes from one side to the other."""
    found, around = [], 1e-6  # seconds: they read it, change it and send it
    for e in altered:
        for t, way, peer, record in ((e["t"] - around, "received", e["sender"], e["was"]),
                                     (e["t"] + around, "sent", PEERS[e["sender"]], e["now"])):  # fmt: skip
            data = bytes.fromhex(record)[5:]
            name = MESSAGES[data[0]]
            found.append({"t": t, "program": ATTACKER, "connection": 1, "peer": peer, "way": way, "message": name,
                          "encrypted": False, "bytes": data, "fields": decode(name, data, False)})  # fmt: skip
    return found


def messages(events: Iterable[dict], program: str) -> list[dict]:
    """What `program` sent and received, in its own order."""
    events = list(events)
    if between(events):
        return rejoined(messages, events, program)
    altered = changed(events)
    if altered and program == ATTACKER:
        return passed_on(altered)
    posed = posing(events)
    if posed and program == ATTACKER:
        return as_attacker(messages(as_client(events), "client"))
    reader = Reader(program, POSING if posed else ATTACK)
    found = [m for e in events if e["program"] == program for m in reader.feed(e)]
    found += reader.finish()
    theirs = {bytes.fromhex(e[state])[5:] for e in altered for state in ("was", "now")}
    return [m | {"peer": ATTACKER} if m["bytes"] in theirs else m for m in found]
