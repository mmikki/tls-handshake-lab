"""docs/events.md names every event and field that a run records, and no
others (TLS-10)."""

import re
from pathlib import Path

from conftest import run

DOCUMENT = Path(__file__).parents[1] / "docs" / "events.md"
RUNS = (  # between them, every event but lab.text, a program's plain output, and
    # lab.timeout, which tests/test_run.py has
    {"resume": "lost"},
    {"checks": "nothing"},
    {"client_auth": "required", "client_cert": "wrong-usage"},
    {"key_usage": "both"},
    {"psk": "same"},
    {"alpn": "none", "no_alpn": "refuse"},
    {"tls": "1.2", "resume": "id-lost"},
)


def documented():
    rows = re.findall(r"^\| `([a-z._]+)` \|([^|]*)\|", DOCUMENT.read_text(), re.MULTILINE)
    assert len(rows) == len(dict(rows))
    return {event: set(re.findall(r"`(\w+)`", fields)) for event, fields in rows}


def test_the_document_has_the_events_and_fields_of_the_runs():
    recorded = {"lab.text": {"text"}, "lab.timeout": {"seconds"}}
    for choices in RUNS:
        for e in run(**choices)[1]:
            recorded.setdefault(e["event"], set()).update(set(e) - {"program", "t", "event"})
    assert documented() == recorded
