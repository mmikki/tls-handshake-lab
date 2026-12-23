"""What the tests share."""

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


def run(sni="api.example", alpn=BOTH, server_alpn=BOTH, tls="1.3", **choices):
    """Runs the defaults, with what a test changes."""
    from run import run as run_setup

    return run_setup({"sni": sni, "alpn": alpn, "server_alpn": server_alpn, "tls": tls, **choices})
