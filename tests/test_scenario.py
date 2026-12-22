"""Setup files (CFG-7, RUN-4), and that nothing but the lab's own choices gets
through, from a file or anywhere else (SEC-3)."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
import run as runner
from conftest import find, run
from scenario import CHOICES, DEFAULTS, MOST_BYTES, PRESETS, checked, dump, load


def file(**changes):
    whole = json.loads(dump(DEFAULTS)) | changes
    return json.dumps(whole).encode()


@pytest.mark.parametrize("preset", PRESETS, ids=lambda p: p[0])
def test_every_lesson_survives_a_file(preset):
    setup = checked(preset[2])
    assert load(dump(setup).encode()) == setup


def test_a_file_from_before_a_choice_existed_still_opens():
    assert load(file(setup={"sni": "shop.example"})) == DEFAULTS | {"sni": "shop.example"}


@pytest.mark.parametrize(
    "data",
    [
        b"", b"[]", b"null", b"\xff", b"[" * 5000, b" " * (MOST_BYTES + 1), b"{}",
        file(kind="something else"), file(version=2), file(version="1"), file(version=True), file(setup=[]),
        file(extra=1), file(setup={"volume": "/"}), file(setup={"sni": "--privileged"}), file(setup={"sni": None}),
        file(setup={"sni": ["api.example"]}), file(setup={"intermediates": 1}), file(setup={"tls": "1.3\n"}),
        file(setup={"intermediates": "0", "broken": "missing-intermediate"}),
        b'{"kind": "tls-handshake-lab setup", "version": 1, "setup": {"tls": "1.2", "tls": "1.3"}}',
    ],
    ids=lambda d: d[:60].decode("ascii", "replace"),
)  # fmt: skip
def test_anything_else_is_refused(data):
    with pytest.raises(ValueError, match="^(The |There |.* isn't one of the lab's choices)"):
        load(data)


@pytest.mark.parametrize("wrong", [{"sni": "--privileged"}, {"volume": "/:/host"}, {"key": "rsa512"}, {"broken": None}])
def test_a_run_checks_its_setup_whoever_asks(monkeypatch, wrong):
    monkeypatch.setattr(runner.subprocess, "Popen", lambda *_, **__: pytest.fail("a container was started"))
    with pytest.raises(ValueError):
        runner.run(wrong)


def test_a_saved_run_can_be_run_again_from_the_command_line(tmp_path):
    first, timeline = run("shop.example", "hello/1", tls="1.2")
    lab = [sys.executable, "-B", str(Path(runner.__file__)), "--setup", str(first / "setup.json")]
    again = subprocess.run(lab, capture_output=True, text=True, check=True).stdout
    assert find(timeline, "app.answer", "client")[0]["text"] in again
    changed = subprocess.run([*lab, "--sni", "api.example"], capture_output=True, text=True, check=True).stdout
    assert "hello world from api.example" in changed
    refused = subprocess.run([*lab, "--sni", "x"], capture_output=True, text=True, check=False)
    assert refused.returncode == 2 and "isn't one of the lab's choices" in refused.stderr


def test_every_choice_has_an_option_and_a_default():
    shown = subprocess.run(
        [sys.executable, "-B", runner.__file__, "--help"], capture_output=True, text=True, check=True
    ).stdout
    for name, choice in CHOICES.items():
        assert f"--{name.replace('_', '-')}" in shown
        assert DEFAULTS[name] in choice.options
