"""A run's sequence diagram (VIS-1, VIS-4), drawn by tiny-test-harness.

The harness draws a log event sent `to` or received `from` a peer as an
arrow. This writes a run's events and messages into a journal of the
harness's, in the order they happened by the clock the two programs share.
The harness stamps a record with the time it is stored, so the events' own
times are put in afterwards.
"""

from __future__ import annotations

import sqlite3
import sys
import time
from pathlib import Path

from messages import messages

sys.path.insert(0, str(Path(__file__).parents[1] / "build" / "tools"))
try:
    from tiny_test_harness.journal import Journal
    from tiny_test_harness.reports import sequence
except ImportError:
    sys.exit("The lab isn't set up: run scripts/setup.sh first.")

PEER = {"client": "server", "server": "client"}
# What the diagram shows beside a message. The rest is a click away.
SHOWN = ("sni", "alpn", "versions", "version", "cipher_suite", "key_share", "signature_algorithm", "subjects",
         "alert_level", "undecoded")  # fmt: skip


def message_event(message: dict) -> dict:
    fields = message["fields"]
    event = {
        "level": "error" if fields.get("alert_level") == "fatal" else "info",
        "event": f"tls.{message['way']}",
        "to" if message["way"] == "sent" else "from": PEER[message["program"]],
        "message": message["message"],
        **{k: fields[k] for k in SHOWN if k in fields},
        "details": {k: v for k, v in fields.items() if k not in SHOWN} | {"bytes": message["bytes"].hex()},
    }
    if message["encrypted"]:
        event["encrypted"] = True
    return event


def story(timeline: list[dict]) -> list[tuple[float, str, dict]]:
    """(time, program, event) for each step worth showing, in order."""
    told = [m for program in PEER for m in messages(timeline, program)]
    steps = [(m["t"], m["program"], message_event(m)) for m in told]
    for m, (_, program, event) in zip(told, steps, strict=True):
        if m["message"] == "unreadable record":
            # It is one that the other side sent, so it isn't an arrow of its own.
            sent = next(
                (s for o, s in zip(told, steps, strict=True)
                 if o["way"] == "sent" and o["program"] == PEER[program] and o["bytes"] == m["bytes"]), None
            )  # fmt: skip
            if sent is not None:
                event["message"] = sent[2]["message"]
                sent[2][f"read_by_{program}"] = False
    for e in timeline:
        if e["event"] != "mbedtls.debug" and "t" in e:
            level = "error" if e["event"] == "lab.failed" else "info"
            steps.append(
                (e["t"], e["program"], {"level": level, **{k: v for k, v in e.items() if k not in ("t", "program")}})
            )
    return sorted(steps, key=lambda step: step[0])


def write_report(timeline: list[dict], title: str, directory: Path) -> Path:
    """Writes the journal and the diagram, and returns the diagram's path."""
    steps = story(timeline)
    path, page = directory / "run.db", directory / "handshake.html"
    failed = [f"{e['program']}: {e['error']}" for e in timeline if e["event"] == "lab.failed"]
    done = sum(e["event"] == "lab.done" for e in timeline)
    journal = Journal(path)
    try:
        times = {}
        journal.start_test(title)
        first = steps[0][0] if steps else time.monotonic()
        for program in PEER:
            started = journal.append("lifecycle", "dut.started", channel=program, attributes={"run": 1})
            times[started.seq] = first
        times[journal.append("lifecycle", "test.call_started").seq] = first
        for t, program, event in steps:
            times[
                journal.append("message", "log.event", channel=program, direction="inbound", attributes=event).seq
            ] = t
        times[journal.append("lifecycle", "test.call_finished").seq] = steps[-1][0] if steps else first
        journal.finish_test("passed" if done == 2 else "failed", "; ".join(failed) or None)
        run_id = journal.run_id
    finally:
        journal.close()
    since_boot = time.time() - time.monotonic()
    with sqlite3.connect(path) as db:
        db.executemany(
            "UPDATE records SET mono_time = ?, wall_time = ? WHERE run_id = ? AND seq = ?",
            [(t, t + since_boot, run_id, seq) for seq, t in times.items()],
        )
    db.close()
    page.write_text(sequence.render(sequence.build(path, title, run_id, directory)))
    return page
