"""What the tests share."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))

BOTH = "hello/2,hello/1"
each_version = pytest.mark.parametrize("tls", ["1.3", "1.2"])


def find(timeline, event, program):
    return [e for e in timeline if e["event"] == event and e["program"] == program]


def run(sni="api.example", alpn=BOTH, server_alpn=BOTH, tls="1.3", **choices):
    """Runs the defaults, with what a test changes."""
    from run import run as run_setup

    return run_setup({"sni": sni, "alpn": alpn, "server_alpn": server_alpn, "tls": tls, **choices})
