"""The lessons, recorded: runs each one once, and writes a site of plain files
with their diagrams (VIS-9). Whoever opens it installs nothing and starts
nothing, so any web server can hold it, and it opens from a disk too.

    scripts/record.sh                   # then open build/site/index.html

What needs the lab itself isn't there: to change a setup and run it.
"""

from __future__ import annotations

import html
import shutil
import sys
import time
from pathlib import Path

from run import ROOT, run
from scenario import DEFAULTS, LESSONS, PRESETS
from web import STYLE, diagram, lesson_id, lesson_told, page, words_page
from wireshark import CAPTURE

SITE = ROOT / "build" / "site"
# Every page is at the top of the site, so these work wherever the site is.
HOME, WORDS_PAGE, STYLES = "index.html", "words.html", "style.css"
KEPT = ("handshake.html", CAPTURE, "setup.json")  # of each run, in a directory of the lesson's own
THE_LAB = "https://github.com/mmikki/tls-handshake-lab#try-it"


def name_of(title: str) -> str:
    """The lesson's page, without its .html, and the directory of its run."""
    return lesson_id(title).removeprefix("lesson-")


def lesson_page(number: int, day: str) -> str:
    title, about, _ = PRESETS[number]
    name, after = name_of(title), ""
    if number + 1 < len(PRESETS):
        following = PRESETS[number + 1][0]
        after = f'<a href="{name_of(following)}.html">Next lesson: {html.escape(following)}</a>'
    every = f'<a href="{HOME}#{lesson_id(title)}">All lessons</a>'
    return page(
        f"{title}: a TLS handshake, explained",
        f"""<nav><span>Recorded on {day}</span><a href="{THE_LAB}">Change it and run it yourself</a>
<a href="{name}/setup.json" download="tls-handshake-setup.json">Save this setup</a>
<a href="{name}/{CAPTURE}" download="tls-handshake-{name}.pcapng">Open in Wireshark</a>
<a href="{WORDS_PAGE}" target="_blank" rel="noopener">What the words mean</a>
<a href="{name}/handshake.html" target="_blank" rel="noopener">The diagram on its own</a></nav>
{lesson_told(title, about, after + every)}{diagram(f"{name}/handshake.html")}""",
        "report",
        STYLES,
    )


def home_page(day: str) -> str:
    lessons = ""
    for group, matter, its in LESSONS:
        lessons += f'<h3>{html.escape(group)}</h3><p>{html.escape(matter)}</p><div class="presets">'
        for title, about, _ in its:
            lessons += (
                f'<a href="{name_of(title)}.html" id="{lesson_id(title)}"><strong>{html.escape(title)}</strong>'
                f"<span>{html.escape(about)}</span></a>"
            )
        lessons += "</div>"
    return page(
        "TLS handshake lab: the lessons, recorded",
        f"""<main><header><h1>TLS handshake lab</h1>
<p>Real handshakes between a client and a server, seen from inside, with what each step does and why.
New to TLS? See <a href="{WORDS_PAGE}">what the words mean</a>.</p></header>
<p class="against"><strong>These are recordings,</strong> which the lab made on {day}. Pick a lesson, and click a step of its
diagram to read about it. To change a setup and run it yourself, <a href="{THE_LAB}">get the lab</a>: it is free, and runs on
Linux.</p>
<h2>The lessons</h2><nav class="lessons" aria-label="Lessons">{lessons}</nav>
<p class="keys"><strong>The lab shows secrets on purpose.</strong> Every key was made for one run and is never used again.
Don't use its certificates or its build of Mbed TLS anywhere else.</p></main>""",
        style=STYLES,
    )


def record(title: str, changes: dict[str, str], site: Path) -> None:
    """Runs the lesson, and keeps what its page links to."""
    directory, timeline = run(DEFAULTS | changes)
    # No lesson is about a program that didn't start, or that had to be stopped.
    if not any("t" in e for e in timeline) or any(e["event"] == "lab.timeout" for e in timeline):
        raise ValueError(f"The lesson {title!r} didn't run to its end: see {directory}.")
    kept = site / name_of(title)
    kept.mkdir()
    for name in KEPT:
        shutil.copyfile(directory / name, kept / name)


def main() -> int:
    day = time.strftime("%Y-%m-%d")
    shutil.rmtree(SITE, ignore_errors=True)
    SITE.mkdir(parents=True)
    for number, (title, _, changes) in enumerate(PRESETS):
        print(f"{number + 1}/{len(PRESETS)}  {title}", flush=True)
        try:
            record(title, changes, SITE)
        except (OSError, ValueError) as e:
            sys.exit(str(e))
        (SITE / f"{name_of(title)}.html").write_text(lesson_page(number, day))
    (SITE / WORDS_PAGE).write_text(words_page(HOME, STYLES))
    (SITE / STYLES).write_text(STYLE)
    (SITE / HOME).write_text(home_page(day))  # last: a site without it isn't finished
    print(f"The recorded lessons: {SITE / HOME}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
