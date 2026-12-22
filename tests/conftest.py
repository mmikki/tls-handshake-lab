"""What the tests share."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))

BOTH = "hello/2,hello/1"
each_version = pytest.mark.parametrize("tls", ["1.3", "1.2"])


def find(timeline, event, program):
    return [e for e in timeline if e["event"] == event and e["program"] == program]
