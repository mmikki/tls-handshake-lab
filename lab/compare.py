"""What tells two runs apart (VIS-6): their setups, and what came of them,
from the setup and the events that each run keeps in its directory."""

from __future__ import annotations

import itertools
import json
from pathlib import Path

from causes import causes
from messages import messages
from scenario import CHOICES, load

FORMAT = 1  # of the events, as docs/events.md says; src/lab.h has it too
NOT_REACHED = "it didn't get that far"


def failures(timeline: list[dict]) -> list[str]:
    """Why each program that failed did, as far as it is known."""
    why = {"lab.failed": lambda e: e["error"], "lab.timeout": lambda e: f"stopped after {e['seconds']} seconds"}
    return [f"{e['program']}: {why[e['event']](e)}" for e in timeline if e["event"] in why]


def facts(timeline: list[dict]) -> dict[str, str]:
    """What came of a run, by what the page calls it. Of a run that connects
    twice, what is counted is the second connection."""
    said = {program: messages(timeline, program) for program in ("client", "server")}
    last = max((m["connection"] for told in said.values() for m in told), default=1)
    client = [m for m in said["client"] if m["connection"] == last]
    sent = [m for told in said.values() for m in told if m["way"] == "sent" and m["connection"] == last]
    again = next((i for i, e in enumerate(timeline) if (e["event"], e["program"]) == ("lab.reconnect", "client")), 0)
    checked = sum((e["event"], e["program"]) == ("cert.checked", "client") for e in timeline[again:])
    request = next((i for i, m in enumerate(client) if (m["way"], m["message"]) == ("sent", "ApplicationData")), None)
    before = client[:request] if request is not None else []
    # The client waits once each time that it reads after it has sent.
    waits = sum((a["way"], b["way"]) == ("sent", "received") for a, b in itertools.pairwise(before))
    handshake = [m for m in sent if m["message"] != "ApplicationData" and not m["message"].startswith("Alert ")]
    size = {p: sum(len(m["bytes"]) for m in handshake if m["program"] == p) for p in ("client", "server")}
    clear = dict.fromkeys(m["message"] for m in sorted(sent, key=lambda m: m["t"]) if not m["encrypted"])
    hello = next((m["fields"] for m in client if m["message"] == "ServerHello"), {})
    connected = next((e for e in timeline[again:] if e["event"] == "tls.connected"), None)
    fatal = [m for m in sent if m["fields"].get("alert_level") == "fatal"]
    why = causes(timeline)
    answered = any(e["event"] == "app.answer" and e["program"] == "client" for e in timeline[again:])
    return {
        "The outcome": "the client got its answer" if answered else "it failed: "
        + "; ".join(failures(timeline)),
        "The alerts that ended it": "; ".join(
            f"{m['message'].removeprefix('Alert ')}, from the {m['program']}" for m in sorted(fatal, key=lambda m: m["t"])
        )
        or "none",
        "What caused them": "; ".join(
            why.get((m["program"], m["t"]), "not known") for m in sorted(fatal, key=lambda m: m["t"])
        )
        or "none",
        "Round trips before the client's request": str(waits) if request is not None else NOT_REACHED,
        "Bytes of handshake messages": f"{size['client']} from the client, {size['server']} from the server",
        "Certificates the client checked": str(checked),
        "What anyone on the path can read": ", ".join(clear) or "nothing",
        "TLS version": hello.get("version", NOT_REACHED),
        "Cipher suite": hello.get("cipher_suite", NOT_REACHED),
        "Application protocol": (connected["alpn"] or "none") if connected else NOT_REACHED,
    }  # fmt: skip


def read(directory: Path) -> tuple[dict[str, str], dict[str, str]]:
    """A run's setup, and what came of it."""
    timeline = [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()]
    # A run from before the format had a number has none, and is read as the first.
    if other := {e["format"] for e in timeline if e["event"] == "lab.started"} - {FORMAT}:
        found = ", ".join(map(str, sorted(other)))
        raise ValueError(f"The run's events are of format {found}, and this lab reads {FORMAT}.")
    return load((directory / "setup.json").read_bytes()), facts(timeline)


def differences(first: Path, second: Path) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    """(name, in the first, in the second): the choices that differ, and all that came of them."""
    (one, came), (other, came_other) = read(first), read(second)
    chosen = [
        (choice.title, choice.says(one[name]), choice.says(other[name]))
        for name, choice in CHOICES.items()
        if one[name] != other[name]
    ]
    return chosen, [(name, value, came_other[name]) for name, value in came.items()]
