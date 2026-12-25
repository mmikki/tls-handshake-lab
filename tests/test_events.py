"""docs/events.md names every event and field that a run records, and no
others (TLS-10)."""

import os
import re
from pathlib import Path

from compare import FORMAT
from conftest import each_version, find, run

DOCUMENT = Path(__file__).parents[1] / "docs" / "events.md"
RUNS = (  # between them, every event but lab.text, a program's plain output, and
    # lab.timeout, which tests/test_run.py has
    {"resume": "lost"},
    {"checks": "nothing"},
    {"client_auth": "required", "client_cert": "wrong-usage"},
    {"key_usage": "both"},
    {"psk": "same", "leak": "later"},
    {"psk": "same", "fresh": "none", "leak": "later"},
    {"psk": "same", "leak": "posing"},
    {"psk": "same", "leak": "between"},
    {"stolen": "between"},
    {"stolen": "later"},
    {"stolen_ca": "intermediate"},
    {"broken": "revoked-intermediate"},
    {"client_auth": "required", "client_cert": "good", "stolen_client": "revoked"},
    {"alpn": "none", "no_alpn": "refuse"},
    {"tls": "1.2", "resume": "id-lost"},
    {"resume": "yes", "early": "refused"},
    {"resume": "yes", "early": "once"},
    {"resume": "yes", "early": "late"},
    {"tls": "1.3,1.2", "path": "unmarked"},
)


def documented():
    rows = re.findall(r"^\| `([a-z._]+)` \|([^|]*)\|", DOCUMENT.read_text(), re.MULTILINE)
    assert len(rows) == len(dict(rows))
    return {event: set(re.findall(r"`(\w+)`", fields)) for event, fields in rows}


def test_the_document_has_the_events_and_fields_of_the_runs():
    recorded = {"lab.text": {"text"}, "lab.timeout": {"seconds"}}
    for choices in RUNS:
        for e in run(**choices)[1]:
            recorded.setdefault(e["event"], set()).update(set(e) - {"program", "t", "event", "side"})
    assert documented() == recorded


@each_version
def test_each_program_says_its_format_and_its_mbed_tls(tls):
    """QUA-4: first of all, so that a reader can stop there."""
    pinned = re.search(r"^ARG MBEDTLS=(\S+)$", (DOCUMENT.parents[1] / "Containerfile").read_text(), re.MULTILINE)[1]
    release = os.environ.get("LAB_MBEDTLS") or pinned  # scripts/try-mbedtls.sh tries another
    _, timeline = run(tls=tls)
    for program in ("client", "server"):
        first = next(e for e in timeline if e["program"] == program)
        assert first == find(timeline, "lab.started", program)[0]
        assert (first["format"], first["mbedtls"]) == (FORMAT, release)
    assert f"**The format is version {FORMAT}.**" in DOCUMENT.read_text()
