"""What the tests share."""

import fcntl
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))
# The tests' runs, apart from the learner's: hundreds each time.
RUNS = Path(__file__).parents[1] / "build" / "test-runs"
os.environ["LAB_RUNS"] = str(RUNS)

BOTH = "hello/2,hello/1"
each_version = pytest.mark.parametrize("tls", ["1.3", "1.2"])


def pytest_sessionstart(session):
    if not hasattr(session.config, "workerinput"):  # once, not in each of xdist's processes
        shutil.rmtree(RUNS, ignore_errors=True)


def pytest_sessionfinish(session, exitstatus):
    """The runs are kept only if a test failed, until the tests run again."""
    if not hasattr(session.config, "workerinput") and exitstatus == 0:
        shutil.rmtree(RUNS, ignore_errors=True)


def find(timeline, event, program):
    return [e for e in timeline if e["event"] == event and e["program"] == program]


SHARED = RUNS / "shared"  # which run each setup had, for the tests in every process
# What this test has run, or None if it may have changed the lab, and so shares no run.
used = {"setups": set()}


@pytest.fixture
def own_run():
    """For a test that looks at when its run was made, or at what it left behind."""


@pytest.fixture(autouse=True)
def _sharing(request):
    alone = {"monkeypatch", "own_run"} & set(request.fixturenames) or os.environ.get("LAB_SHARE_RUNS") == "no"
    used["setups"] = None if alone else set()


def run(sni="api.example", alpn=BOTH, server_alpn=BOTH, tls="1.3", **choices):
    """Runs the defaults, with what a test changes. Many tests look at the same
    setup, and share its run: a test must leave the run's files as they are. One
    that asks for a setup twice gets two runs, and one with `own_run` or
    `monkeypatch` shares none. With LAB_SHARE_RUNS=no, no test
    shares any."""
    from run import run as run_setup
    from scenario import checked, dump

    given = {"sni": sni, "alpn": alpn, "server_alpn": server_alpn, "tls": tls, **choices}
    setup = dump(checked(given))
    if used["setups"] is None or setup in used["setups"]:
        return run_setup(given)
    used["setups"].add(setup)
    SHARED.mkdir(parents=True, exist_ok=True)
    note = SHARED / hashlib.sha256(setup.encode()).hexdigest()
    with open(note, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)  # whoever comes second waits for the first one's run
        f.seek(0)
        if not (name := f.read()):
            directory, timeline = run_setup(given)
            f.write(directory.name)
            return directory, timeline
    directory = RUNS / name
    return directory, [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()]
