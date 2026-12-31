"""The recorded lessons: a site of plain files that needs nothing but itself (VIS-9)."""

import html
import re

import pytest
import recorded
from conftest import run
from scenario import DEFAULTS, PRESETS, load
from words import WORDS

ENDED = [{"program": "client", "event": "app.answer", "t": 1.0}]


@pytest.fixture
def site(tmp_path, monkeypatch):
    monkeypatch.setattr(recorded, "SITE", tmp_path / "site")
    return tmp_path / "site"


@pytest.fixture
def quick(tmp_path, monkeypatch):
    """Runs that only leave the files of one, and what each was asked for."""
    asked = []

    def pretend(setup):
        directory = tmp_path / f"run-{len(asked)}"
        directory.mkdir()
        for name in recorded.KEPT:
            (directory / name).write_text(f"{name} of {len(asked)}")
        asked.append(setup)
        return directory, ENDED

    monkeypatch.setattr(recorded, "run", pretend)
    return asked


def links(page):
    return [html.unescape(found) for found in re.findall(r'(?:href|src)="([^"]*)"', page.read_text())]


def test_every_lesson_is_recorded_once_with_its_own_run(site, quick):
    assert recorded.main() == 0
    assert quick == [DEFAULTS | changes for _, _, changes in PRESETS]
    for number, (title, about, _) in enumerate(PRESETS):
        name = recorded.name_of(title)
        page = html.unescape((site / f"{name}.html").read_text())
        assert title in page and about in page and f'<iframe src="{name}/handshake.html"' in page
        assert [(site / name / kept).read_text() for kept in recorded.KEPT] == [
            f"{kept} of {number}" for kept in recorded.KEPT
        ]


def test_the_site_links_only_to_itself_and_to_the_lab(site, quick):
    """Each link is relative, as the site isn't at the root of its server, and leads to a file or a place in one."""
    recorded.main()
    for page in site.glob("*.html"):
        for link in links(page):
            if link == recorded.THE_LAB:
                continue
            assert not link.startswith("/") and ":" not in link, (page.name, link)
            name, _, place = link.partition("#")
            assert (site / name).is_file(), (page.name, link)
            assert not place or f'id="{place}"' in (site / name).read_text(), (page.name, link)


def test_the_lessons_lead_from_the_first_to_the_last(site, quick):
    recorded.main()
    home = links(site / recorded.HOME)
    names = [f"{recorded.name_of(title)}.html" for title, _, _ in PRESETS]
    assert [link for link in home if link in names] == names
    for name, following in zip(names, [*names[1:], None], strict=True):
        assert [link for link in links(site / name) if link in names] == ([following] if following else [])


def test_the_site_says_that_it_is_recorded_and_can_start_nothing(site, quick):
    recorded.main()
    assert "These are recordings" in (site / recorded.HOME).read_text()
    for page in site.glob("*.html"):
        assert not re.search(r"<(form|button|input|select|script)\b", page.read_text()), page.name
    for title, _, _ in PRESETS:
        page = (site / f"{recorded.name_of(title)}.html").read_text()
        assert re.search(r"Recorded on \d{4}-\d\d-\d\d<", page) and 'sandbox="allow-scripts ' in page
    words = html.unescape((site / recorded.WORDS_PAGE).read_text())
    assert all(means in words for means in WORDS.values())


def test_a_recording_is_the_run_as_the_lab_shows_it(tmp_path, monkeypatch):
    title, _, changes = next(preset for preset in PRESETS if preset[0] == "A forged certificate")
    ran = []

    def once(setup):
        ran.append(run(**setup))
        return ran[-1]

    monkeypatch.setattr(recorded, "run", once)
    recorded.record(title, changes, tmp_path)
    kept = tmp_path / recorded.name_of(title)
    assert sorted(path.name for path in kept.iterdir()) == sorted(recorded.KEPT)  # not its logs, or its certificates
    for name in recorded.KEPT:
        assert (kept / name).read_bytes() == (ran[0][0] / name).read_bytes()
    assert load((kept / "setup.json").read_bytes()) == DEFAULTS | changes


@pytest.mark.parametrize("timeline", [
    [{"program": "server", "event": "lab.text", "text": "no such image"}],
    [*ENDED, {"program": "server", "event": "lab.timeout", "t": 21.0}],
], ids=["didn't start", "was stopped"])  # fmt: skip
def test_a_run_that_went_wrong_is_not_published(site, tmp_path, monkeypatch, timeline):
    monkeypatch.setattr(recorded, "run", lambda setup: (tmp_path, timeline))
    with pytest.raises(SystemExit, match="A handshake that works"):
        recorded.main()
    assert not (site / recorded.HOME).exists()


def test_a_recording_leaves_nothing_of_the_one_before(site, quick):
    site.mkdir()
    (site / "a-lesson-of-old.html").touch()
    recorded.main()
    assert not (site / "a-lesson-of-old.html").exists()
