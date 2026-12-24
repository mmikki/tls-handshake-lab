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
        file(setup={"intermediates": "0", "broken": "missing-intermediate"}), file(setup={"hosts": ["my.example"]}),
        b'{"kind": "tls-handshake-lab setup", "version": 1, "setup": {"tls": "1.2", "tls": "1.3"}}',
    ],
    ids=lambda d: d[:60].decode("ascii", "replace"),
)  # fmt: skip
def test_anything_else_is_refused(data):
    with pytest.raises(ValueError, match="^(The |There |.* isn't one of the lab's choices|.* for the lab: )"):
        load(data)


@pytest.mark.parametrize("wrong", [{"sni": "--privileged"}, {"volume": "/:/host"}, {"key": "rsa512"}, {"broken": None}])
def test_a_run_checks_its_setup_whoever_asks(monkeypatch, wrong):
    monkeypatch.setattr(runner.subprocess, "Popen", lambda *_, **__: pytest.fail("a container was started"))
    with pytest.raises(ValueError):
        runner.run(wrong)


GOOD = {
    "sni": ["my.example", "a.b.c.example", "x-1.example", "1.example", "xn--bcher-kva.example", "a" * 52 + ".example"],
    "hosts": ["my.example", "a.example,b.example,c.example,d.example"],
    "names": ["my.example", "*.my.example", "*.example,my.example"],
    "subject": ["My Server", "*.my.example", "a", "St. John_2 - x"],
    "valid_from": ["2000-01-01", "2024-02-29"],
}
BAD = {
    "sni": ["example", "My.example", "-a.example", "a-.example", "a..example", ".example", "a.example.", "a_b.example",
            "../a.example", "/a.example", "a.example\n", "a b.example", "192.0.2.1", "a.1", "b\u00fccher.example",
            "*.my.example", "a.example,b.example", "a.example\0", "a" * 53 + ".example"],
    "hosts": ["a.example,", ",", "a.example,a.example", "*.example", "a.example;b.example",
              "a.example,b.example,c.example,d.example,e.example", "a.example,-p"],
    "names": ["*", "*.", "*.*.example", "a.*.example", "**.example", "both,my.example", "*." + "a" * 59],
    "subject": [" a", "a ", "-a", "a,CN=b", "a=b", "a/b", "a\nb", "<b>", "a\"b", "\u00e4", "a" * 61, "a::b"],
    "valid_from": ["2025-02-29", "24-12-2026", "2026-1-1", "1999-12-31", "2100-01-01", "20261224", "2026-12-24T00:00",
                   "\u0662\u0660\u0662\u0666-01-01", "2026-12-24\n"],
}  # fmt: skip


@pytest.mark.parametrize("name, value", [(name, value) for name, values in GOOD.items() for value in values])
def test_a_value_of_one_s_own_has_the_choice_s_form(name, value):
    assert checked({name: value}) == DEFAULTS | {name: value}
    assert load(dump(checked({name: value})).encode())[name] == value


@pytest.mark.parametrize("name, value", [(name, value) for name, values in BAD.items() for value in values], ids=ascii)
def test_no_other_value_gets_through(name, value):
    """Whatever a program could take for an option, a path, another value or markup is refused."""
    with pytest.raises(ValueError, match="for the lab: |Give each name once"):
        checked({name: value})


def test_spaces_after_the_commas_are_dropped():
    assert checked({"hosts": "a.example, b.example"})["hosts"] == "a.example,b.example"


@pytest.mark.parametrize("given", [
    {"valid_from": "2026-12-24", "valid_until": "2026-12-23"}, {"broken": "expired", "valid_until": "2099-01-01"},
    {"broken": "not-yet-valid", "valid_from": "2020-01-01"}, {"broken": "wrong-name", "names": "my.example"},
    {"broken": "wrong-name", "names": "subject"},
], ids=str)  # fmt: skip
def test_what_contradicts_itself_is_refused(given):
    with pytest.raises(ValueError, match="before its first|The mistake says"):
        checked(given)


def test_a_saved_run_can_be_run_again_from_the_command_line(tmp_path):
    first, timeline = run("shop.example", "hello/1", tls="1.2")
    lab = [sys.executable, "-B", str(Path(runner.__file__)), "--setup", str(first / "setup.json")]
    again = subprocess.run(lab, capture_output=True, text=True, check=True).stdout
    assert find(timeline, "app.answer", "client")[0]["text"] in again
    changed = subprocess.run([*lab, "--sni", "api.example"], capture_output=True, text=True, check=True).stdout
    assert "hello world from api.example" in changed
    refused = subprocess.run([*lab, "--sni", "x x"], capture_output=True, text=True, check=False)
    assert refused.returncode == 2 and "isn't a host's name for the lab" in refused.stderr


def test_every_choice_has_an_option_and_a_default():
    shown = subprocess.run(
        [sys.executable, "-B", runner.__file__, "--help"], capture_output=True, text=True, check=True
    ).stdout
    for name, choice in CHOICES.items():
        assert f"--{name.replace('_', '-')}" in shown
        assert DEFAULTS[name] in choice.options


@pytest.mark.parametrize("setup, says", [
    ({"root_from": "2026-01-02", "root_until": "2026-01-01"}, "The last day of the root's certificate is before its first"),
    ({"intermediate_from": "2026-01-02", "intermediate_until": "2026-01-01"}, "of the intermediate's certificate"),
    ({"client_from": "2026-01-02", "client_until": "2026-01-01"}, "of the client's certificate"),
    ({"valid_from": "2026-01-02", "valid_until": "2026-01-01"}, "of the server's certificate"),
    ({"broken": "wrong-usage", "usage": "both"}, "leave what it is for to the lab"),
    ({"broken": "wrong-usage-sent", "key_usage": "sign"}, "leave what it is for to the lab"),
    ({"client_cert": "expired", "client_until": "2099-01-01"}, "leave its dates to the lab"),
    ({"client_cert": "wrong-usage", "client_usage": "both"}, "leave what it is for to the lab"),
    ({"root_subject": "Lab Intermediate"}, "The CAs need a name each"),
    ({"intermediate_subject": "Lab Upper Intermediate"}, "The CAs need a name each"),
    ({"root_subject": "My CA", "intermediate_subject": "My CA"}, "The CAs need a name each"),
], ids=str)  # fmt: skip
def test_the_choices_for_every_certificate_fit_together(setup, says):
    with pytest.raises(ValueError, match=says):
        checked(setup)
    for name in setup:  # and each alone is fine
        checked({k: v for k, v in setup.items() if k != name})


def test_the_client_s_own_fields_have_the_same_strict_forms():
    for name, like in (("root_subject", "subject"), ("intermediate_subject", "subject"), ("client_subject", "subject"),
                       ("client_names", "names"), ("root_from", "valid_from"), ("client_until", "valid_from")):  # fmt: skip
        for value in BAD[like]:
            with pytest.raises(ValueError):
                checked({name: value})
