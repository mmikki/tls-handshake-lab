"""What the tests share."""

import fcntl
import hashlib
import json
import os
import shutil
import subprocess
import sys
from dataclasses import asdict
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


def part_of(items, part):
    """Those of the tests that are in this part, such as 2/3: every third, from
    the second. In turns, as tests of a kind follow each other and take as long."""
    number, _, count = part.partition("/")
    if not (number.isdecimal() and count.isdecimal() and 1 <= int(number) <= int(count)):
        raise pytest.UsageError(f"LAB_PART is {part!r}, and not a part such as 2/3.")
    return items[int(number) - 1 :: int(count)]


def pytest_collection_modifyitems(config, items):
    """CI has several machines, and runs a part of the tests on each."""
    if part := os.environ.get("LAB_PART"):
        kept = part_of(items, part)
        config.hook.pytest_deselected(items=[item for item in items if item not in set(kept)])
        items[:] = kept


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


# What lab/make_certificates.py does once, for each line that it is given.
MAKER = """
import json, sys
sys.path.insert(0, "/lab")
from make_certificates import Certificates, make
for line in sys.stdin:
    print(json.dumps(make(Certificates(**json.loads(line)))), flush=True)
"""
maker = {}  # this process's, once it has one


def certificates_from_the_maker(directory, wanted):
    """What run.make_certificates does, by the same program in the same image,
    but in one container for all the runs of this process: to start one for each
    run is a quarter of the tests' time. It ends when this process does."""
    import run as runner

    if not maker:
        command = runner.closed("none")
        command[command.index("--timeout") + 1] = "3600"
        maker["process"] = subprocess.Popen([*command, "--rm", "--interactive", runner.IMAGE, "python3", "-c", MAKER],
                                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)  # fmt: skip
    process = maker["process"]
    process.stdin.write(json.dumps(asdict(wanted)) + "\n")
    process.stdin.flush()
    for name, text in json.loads(process.stdout.readline()).items():
        (directory / name).write_text(text)
        (directory / name).chmod(0o644)


def run_setup(given, alone):
    """A run of its own: just as the lab does it if `alone`, or else with the maker's certificates."""
    import run as runner

    if alone:
        return runner.run(given)
    own, runner.make_certificates = runner.make_certificates, certificates_from_the_maker
    try:
        return runner.run(given)
    finally:
        runner.make_certificates = own


def run(sni="api.example", alpn=BOTH, server_alpn=BOTH, tls="1.3", **choices):
    """Runs the defaults, with what a test changes. Many tests look at the same
    setup, and share its run: a test must leave the run's files as they are. One
    that asks for a setup twice gets two runs, and one with `own_run` or
    `monkeypatch` shares none, nor the container that makes the certificates.
    With LAB_SHARE_RUNS=no, no test shares any."""
    from scenario import checked, dump

    given = {"sni": sni, "alpn": alpn, "server_alpn": server_alpn, "tls": tls, **choices}
    setup = dump(checked(given))
    if (alone := used["setups"] is None) or setup in used["setups"]:
        return run_setup(given, alone)
    used["setups"].add(setup)
    SHARED.mkdir(parents=True, exist_ok=True)
    note = SHARED / hashlib.sha256(setup.encode()).hexdigest()
    with open(note, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)  # whoever comes second waits for the first one's run
        f.seek(0)
        if not (name := f.read()):
            directory, timeline = run_setup(given, alone=False)
            f.write(directory.name)
            return directory, timeline
    directory = RUNS / name
    return directory, [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()]
