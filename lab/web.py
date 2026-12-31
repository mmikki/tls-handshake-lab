"""The web application: set up a client and a server on a page, run the
handshake, and read its explained diagram (CFG-1, CFG-6, VIS-8). Two runs
can be shown side by side (VIS-6). A setup that can't work is run only once
the page has said so (CFG-8).

    python3 lab/web.py                  # http://localhost:8600
    python3 lab/web.py --port 9000

A run starts containers on this computer, so the server is careful about who
can ask for one (SEC-1). It listens on the loopback address only. Another web
site open in the same browser can reach that address too, so a request must
name this server as its host, and a run must be asked for from its own page.
Every value is one of the choices below, or of the strict form that the
choice has for the learner's own (SEC-3).
"""

from __future__ import annotations

import argparse
import email
import html
import re
import subprocess
import sys
import threading
import urllib.parse
from collections.abc import Iterable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from compare import differences
from forecast import conflicts
from run import RUNS, run
from scenario import (
    BOTH,
    CERTIFICATES,
    CHOICES,
    DEFAULTS,
    DEVICE,
    LESSONS,
    MOST_BYTES,
    PRESETS,
    Choice,
    checked,
    dump,
    load,
)  # fmt: skip
from wireshark import CAPTURE
from words import ASKED, WORDS

# The client's choices and the server's, each beside its counterpart. One without a counterpart has "" there.
FACING = (
    ("tls", "server_tls"),
    ("sni", "hosts"),
    ("alpn", "server_alpn"),
    ("", "no_alpn"),
    ("ciphers", "server_ciphers"),
    ("groups", "server_groups"),
    ("client_cert", "client_auth"),
    ("trusts", "server_trusts"),
    ("checks", ""),
    ("lists", ""),
)
# The CAs' choices: those about all of them, and then the root's, each beside the intermediates' own.
ALL_CAS = ("intermediates", "ca_key", "ca_usage")
ROOT_FACING = (
    ("root_subject", "intermediate_subject"),
    ("root_from", "intermediate_from"),
    ("root_until", "intermediate_until"),
)

RUN = re.compile(r"\d{8}-\d{6}-[0-9a-f]{8}")

STYLE = """
:root { --bg: #f4f6f7; --panel: #fff; --ink: #172026; --muted: #5a6872; --line: #d3dade; --accent: #1d5d8a;
  --tint: #e3eef6; --on-accent: #fff; --warn: #a86200; --warn-tint: #fbefdc; color-scheme: light dark; }
@media (prefers-color-scheme: dark) { :root { --bg: #11171b; --panel: #182026; --ink: #e2e8ec; --muted: #94a2ab;
  --line: #2e3a42; --accent: #74b3e2; --tint: #19303f; --on-accent: #11171b; --warn: #e6a54a; --warn-tint: #3a2c16; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink);
  font: 15px/1.5 "IBM Plex Sans", system-ui, "Segoe UI", sans-serif; }
main { max-width: 1080px; margin: 0 auto; padding: 32px 20px 56px; }
h1 { font-size: 26px; margin: 0; } h2 { font-size: 17px; margin: 0 0 10px; }
header p { margin: 4px 0 24px; color: var(--muted); }
.presets { display: grid; grid-template-columns: repeat(auto-fill, minmax(235px, 1fr)); gap: 10px; }
.lessons { margin-bottom: 28px; } .lessons h3 { font-size: 15px; margin: 18px 0 0; } .lessons p { margin: 0 0 8px; color: var(--muted); font-size: 13px; }
.presets a { background: var(--panel); border: 1px solid var(--line); border-radius: 6px; padding: 10px 12px;
  color: inherit; text-decoration: none; }
.presets a { scroll-margin-top: 80px; }
.presets a:hover, .presets a[aria-current] { border-color: var(--accent); background: var(--tint); }
.presets strong { display: block; color: var(--accent); } .presets span { color: var(--muted); font-size: 13px; }
.lesson { margin-bottom: 16px; padding: 12px 16px 14px; background: var(--tint); border-left: 4px solid var(--accent); }
.lesson h3, .lesson p { margin: 0; } .lesson button { margin-top: 12px; }
.sides { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; }
fieldset, .side { min-width: 0; margin: 0; background: var(--panel); border: 1px solid var(--line); border-radius: 6px; padding: 16px; }
legend { float: left; width: 100%; font-weight: 600; font-size: 17px; margin-bottom: 8px; } legend + * { clear: both; }
.side h3 { font-size: 17px; margin: 0; }
label { display: block; font-weight: 600; margin-top: 12px; }
select, input[type=text], input[type=date] { width: 100%; margin: 4px 0; padding: 8px; font: inherit; color: inherit; background: var(--bg);
  border: 1px solid var(--line); border-radius: 4px; }
small { display: block; color: var(--muted); font-size: 13px; }
.asked { display: flex; flex-wrap: wrap; gap: 0 16px; } .asked details[open] { flex-basis: 100%; }
.asked summary { color: var(--accent); cursor: pointer; } .asked p { margin: 2px 0 6px; padding: 6px 10px; color: var(--ink); background: var(--tint); border-radius: 4px; }
.both { margin-top: 16px; }
button { margin-top: 20px; padding: 10px 22px; font: inherit; font-weight: 600; color: var(--on-accent);
  background: var(--accent); border: 0; border-radius: 6px; cursor: pointer; }
button.second { color: var(--accent); background: transparent; border: 1px solid var(--accent); }
form.open { margin-top: 28px; padding-top: 12px; border-top: 1px solid var(--line); } form.open label { margin-bottom: 6px; }
:focus-visible { outline: 3px solid var(--warn); outline-offset: 2px; }
.warned { margin-top: 20px; padding: 12px 14px; background: var(--warn-tint); border-left: 4px solid var(--warn); }
.warned h2 { margin: 0; } .warned p, .warned ul { margin: 6px 0 0; }
.keys { margin-top: 28px; padding: 10px 14px; background: var(--warn-tint); border-left: 4px solid var(--warn); }
pre { white-space: pre-wrap; background: var(--panel); border: 1px solid var(--line); padding: 12px; }
.report { display: flex; flex-direction: column; height: 100vh; }
.report nav { display: flex; flex-wrap: wrap; gap: 4px 20px; padding: 10px 20px; background: var(--panel);
  border-bottom: 1px solid var(--line); }
a { color: var(--accent); }
.against { padding: 10px 14px; background: var(--tint); border-left: 4px solid var(--accent); }
.compare main { max-width: 1800px; } .compare table { border-collapse: collapse; width: 100%; background: var(--panel); margin: 16px 0; }
.compare th, .compare td { border: 1px solid var(--line); padding: 7px 12px; text-align: left; vertical-align: top; }
.compare tbody th { font-weight: 600; width: 20%; } .compare td { width: 40%; overflow-wrap: anywhere; }
.compare .differs td { background: var(--tint); }
.compare .sides { grid-template-columns: 1fr 1fr; gap: 12px; } .compare section { min-width: 0; }
.compare iframe { width: 100%; height: 85vh; border: 1px solid var(--line); border-radius: 6px; }
@media (max-width: 900px) { .compare .sides { grid-template-columns: 1fr; } }
.report .lesson { margin: 0; padding: 8px 20px 10px; } .report .lesson h1 { display: inline; font-size: 17px; margin-right: 8px; }
.report .lesson p { display: inline; } .report .lesson nav { display: inline-flex; padding: 0; margin-left: 20px; background: none; border: 0; }
.words dt { font-weight: 600; margin-top: 14px; } .words dd { margin: 0; max-width: 70ch; }
.report iframe { flex: 1; width: 100%; border: 0; }
"""
# Side by side, the two share the rows of one grid: the headings, and then a row for each pair. On a narrow page the
# server's follow the client's. They aren't fieldsets, as Chrome lines up no rows of those.
STYLE += f"""@media (min-width: 660px) {{ .facing {{ grid-template-columns: 1fr 1fr; row-gap: 0; }}
  .side {{ display: grid; grid-template-rows: subgrid; grid-row: span {len(FACING) + 1}; }}
  .paired {{ display: grid; grid-auto-flow: column; grid-template: repeat({len(ROOT_FACING)}, auto) / 1fr 1fr; gap: 0 16px; }}
  .two {{ grid-template-columns: 1fr 1fr; }} }}
"""


def query(setup: dict[str, str], against: str = "", both: bool = False) -> str:
    more = ({"against": against} if against else {}) | ({"both": "tls"} if both else {})
    return "?" + urllib.parse.urlencode(setup | more)


def versions(setup: dict[str, str], both: bool) -> list[dict[str, str]]:
    """The setups to run: this one, or it in both versions of TLS, with a
    server that takes both."""
    return (
        [setup | {"tls": version, "server_tls": DEFAULTS["server_tls"]} for version in ("1.2", "1.3")]
        if both
        else [setup]
    )


def foreseen(setup: dict[str, str], both: bool) -> dict[str, str]:
    """Why a run of it will fail, in any of its versions."""
    return {name: why for each in versions(setup, both) for name, why in conflicts(each).items()}


def warning(problems: dict[str, str]) -> str:
    """What the page says of them, and which ones it said, for the form."""
    if not problems:
        return ""
    reasons = "".join(f"<li>{html.escape(why)}</li>" for why in problems.values())
    return (
        f'<section class="warned" id="warned" aria-labelledby="warned-title"><h2 id="warned-title">This setup can\'t work</h2>'
        f"<ul>{reasons}</ul><p>Change it, or run it anyway to see where the handshake fails, and how.</p>"
        f'<input type="hidden" name="warned" value="{",".join(problems)}"></section>'
    )


def page(title: str, body: str, kind: str = "", style: str = "/style.css") -> str:
    return (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title>'
        f'<meta name="viewport" content="width=device-width, initial-scale=1"><link rel="stylesheet" href="{style}">'
        f'</head><body class="{kind}">{body}</body></html>'
    )


def word_id(word: str) -> str:
    """Where the word is on the page that explains them."""
    return "word-" + re.sub(r"[^a-z0-9]+", "-", word.lower()).strip("-")


def asked(name: str) -> str:
    """What the words of a choice mean, to open in place: whoever is filling in the form needn't leave it."""
    found = "".join(
        f"<details><summary>{html.escape(question)}</summary><p>{html.escape(WORDS[word])} "
        f'<a href="/words#{word_id(word)}" target="_blank" rel="noopener">More words</a></p></details>'
        for word, (question, names) in ASKED.items()
        if name in names
    )
    return f'<small class="asked">{found}</small>' if found else ""


OWN = "-own"  # the page's field for a value of the learner's own, beside the choice's


def field(name: str, choice: Choice, chosen: str) -> str:
    options = "".join(
        f'<option value="{html.escape(value)}"{" selected" if value == chosen else ""}>{html.escape(text)}</option>'
        for value, text in choice.options.items()
    )
    alone = list(choice.options) == [""]  # there is nothing to choose from, only to write or leave empty
    counts = " What you write counts, whatever is selected." if choice.own and not alone else ""
    own, about = "", f'<small id="{name}-about">{html.escape(choice.about)}{counts}</small>{asked(name)}'
    if choice.own:
        value = "" if chosen in choice.options else chosen
        label = "" if alone else f' aria-label="{html.escape(choice.title)}: your own"'
        own = (
            f'<input type="{choice.own.kind}" id="{name}{"" if alone else OWN}" name="{name}{"" if alone else OWN}"'
            f' value="{html.escape(value)}" maxlength="{choice.own.most}" autocomplete="off" spellcheck="false"'
            f' placeholder="{"" if alone else "or "}{html.escape(choice.own.about)}"{label} aria-describedby="{name}-about">'
        )
        if value:  # if the learner empties the field, the default counts
            options = (
                f'<option value="{html.escape(next(iter(choice.options)))}" selected>your own, below</option>{options}'
            )
        if alone:
            return f'<div><label for="{name}">{html.escape(choice.title)}</label>{own}{about}</div>'
    return (
        f'<div><label for="{name}">{html.escape(choice.title)}</label>'
        f'<select id="{name}" name="{name}" aria-describedby="{name}-about">{options}</select>{own}{about}</div>'
    )


def lesson_id(title: str) -> str:
    """Where the lesson is on the page."""
    return "lesson-" + re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")


def lesson_told(title: str, about: str, links: str) -> str:
    """What a page with a lesson's diagram says of the lesson."""
    return (
        f'<section class="lesson" aria-label="The lesson"><h1>{html.escape(title)}</h1><p>{html.escape(about)}</p>'
        f'<nav aria-label="Lessons">{links}</nav></section>\n'
    )


def diagram(source: str, title: str = "The sequence diagram of the handshake") -> str:
    """A run's diagram, in a page. It has a script of its own, and in the sandbox it can't act as that page."""
    return (
        f'<iframe src="{source}" title="{title}"\n'
        ' sandbox="allow-scripts allow-popups allow-popups-to-escape-sandbox"></iframe>'
    )


def lesson_run(setup: dict[str, str]) -> str:
    """Which lesson a run was of, what to look for, and the next one, or "" if it was of none."""
    for number, (title, about, changes) in enumerate(PRESETS):
        if DEFAULTS | changes != setup:
            continue
        after = ""
        if number + 1 < len(PRESETS):
            following, _, its = PRESETS[number + 1]
            after = f'<a href="/{html.escape(query(DEFAULTS | its))}#setup">Next lesson: {html.escape(following)}</a>'
        every = f'<a href="/{html.escape(query(setup))}#{lesson_id(title)}">All lessons</a>'
        return lesson_told(title, about, after + every)
    return ""


def words_page(home: str = "/", style: str = "/style.css") -> str:
    told = "".join(
        f'<dt id="{word_id(word)}">{html.escape(word)}</dt><dd>{html.escape(means)}</dd>'
        for word, means in WORDS.items()
    )
    return page(
        "What the words mean",
        f"""<main class="words"><header><h1>What the words mean</h1><p>Those that the lessons use, in an order to read them in.</p></header>
<a href="{home}">To the lessons</a><dl>{told}</dl></main>""",
        style=style,
    )


def setup_page(setup: dict[str, str], against: str = "", in_both: bool = False) -> str:
    presets, kept, beside, lesson = "", "", "", ""
    problems = warning(foreseen(setup, in_both))
    both = '<button class="second" name="both" value="tls">Run it in TLS 1.2 and 1.3, side by side</button>'
    if against:
        both = ""  # one comparison at a time
        kept = f'<input type="hidden" name="against" value="{against}">'
        beside = (
            '<p class="against">The next run is shown <strong>beside the one before it</strong>. Change what you want to '
            f'compare, or pick a lesson. <a href="/{html.escape(query(setup))}">Run it on its own instead</a></p>'
        )
    for group, matter, lessons in LESSONS:
        presets += f'<h3>{html.escape(group)}</h3><p>{html.escape(matter)}</p><div class="presets">'
        for title, about, changes in lessons:
            preset = DEFAULTS | changes
            current = ""
            if preset == setup:
                current = ' aria-current="true"'
                # What the page has to say of it comes with the button (CFG-8), if this is the button that was pressed.
                here, problems = ("", problems) if in_both else (problems, "")
                lesson = (
                    f'<section class="lesson" aria-labelledby="lesson"><h3 id="lesson">{html.escape(title)}</h3>'
                    f"<p>{html.escape(about)}</p>{here}<button>Run this lesson</button> "
                    "<small>Or change something in it first.</small></section>"
                )
            presets += (
                f'<a href="/{html.escape(query(preset, against))}#setup"{current} id="{lesson_id(title)}"><strong>{html.escape(title)}</strong>'
                f"<span>{html.escape(about)}</span></a>"
            )
        presets += "</div>"

    def fields(choices: dict[str, Choice]) -> str:
        return "".join(field(name, choice, setup[name]) for name, choice in choices.items())

    def some(names: Iterable[str]) -> str:
        return "".join(field(name, CHOICES[name], setup[name]) for name in names)

    def facing(column: int) -> str:
        """One side's choices, with an empty place wherever only the other side has one."""
        names = [pair[column] for pair in FACING]
        return "".join(field(name, CHOICES[name], setup[name]) if name else "<div></div>" for name in names)

    return page(
        "TLS handshake lab",
        f"""<main><header><h1>TLS handshake lab</h1>
<p>Set up a client and a server, run a real handshake between them, and read what each step does and why.
New to TLS? See <a href="/words">what the words mean</a>.</p></header>{beside}
<h2>Start from a lesson</h2><nav class="lessons" aria-label="Lessons">{presets}</nav>
<form method="post" action="/run">{kept}<h2 id="setup">The setup</h2>{lesson}
<div class="sides facing"><div class="side" role="group" aria-labelledby="client"><h3 id="client">Client</h3>{facing(0)}</div>
<div class="side" role="group" aria-labelledby="server"><h3 id="server">Server</h3>{facing(1)}</div></div>
<fieldset class="both"><legend>The server's certificate</legend><div class="sides two">{fields(CERTIFICATES)}</div></fieldset>
<fieldset class="both"><legend>The CAs above it</legend><div class="sides">{some(ALL_CAS)}</div>
<div class="paired">{some(root for root, _ in ROOT_FACING)}{some(own for _, own in ROOT_FACING)}</div></fieldset>
<fieldset class="both"><legend>The client's certificate, if it has one</legend><div class="sides two">{fields(DEVICE)}</div></fieldset>
<fieldset class="both"><legend>Both</legend>{fields(BOTH)}</fieldset>
{problems}<button>Run the handshake</button> {both}
<small>It takes a few seconds: a container starts for each side, they talk, and are removed.</small></form>
<form class="open" method="post" action="/open" enctype="multipart/form-data">
<label for="file">Or open a setup you saved</label><input type="file" id="file" name="file" accept=".json" required>
<button class="second">Open it</button> <small>A run's page saves its setup as a file, to keep or to share.
<code>python3 lab/run.py --setup FILE</code> runs it too.</small></form>
<p class="keys"><strong>The lab shows secrets on purpose.</strong> Every key is made for one run and never used again.
Don't use its certificates or its build of Mbed TLS anywhere else.</p></main>""",
    )


def report_page(ident: str, setup: dict[str, str]) -> str:
    wireshark = ""
    if (RUNS / ident / CAPTURE).is_file():  # a run from before the lab made one has none
        wireshark = f'<a href="/runs/{ident}/{CAPTURE}">Open in Wireshark</a>\n'
    return page(
        "A handshake, explained",
        f"""<nav><a href="/{html.escape(query(setup))}#setup">Change the setup</a><a href="/">Start over</a>
<a href="/setup.json{html.escape(query(setup))}">Save this setup</a>
<a href="/{html.escape(query(setup, ident))}">Compare with another setup</a>
{wireshark}<a href="/words" target="_blank" rel="noopener">What the words mean</a>
<a href="/runs/{ident}/handshake.html" target="_blank" rel="noopener">The diagram on its own</a></nav>
{lesson_run(setup)}{diagram(f"/runs/{ident}/handshake.html")}""",
        "report",
    )


def compare_page(first: str, second: str) -> str:
    chosen, came = differences(RUNS / first, RUNS / second)

    def table(title: str, rows: list[tuple[str, str, str]]) -> str:
        shown = "".join(
            f'<tr{" class=differs" if a != b else ""}><th scope="row">{html.escape(name)}</th>'
            f"<td>{html.escape(a)}</td><td>{html.escape(b)}</td></tr>"
            for name, a, b in rows
        )
        return (
            f'<table><thead><tr><th scope="col">{title}</th><th scope="col">Left</th><th scope="col">Right</th></tr></thead>'
            f"<tbody>{shown}</tbody></table>"
        )

    setups = table("What was chosen differently", chosen) if chosen else "<p>Both runs have the same setup.</p>"
    diagrams = "".join(
        f'<section><h2>{side} <a href="/runs/{ident}">on its own</a></h2>'
        f"{diagram(f'/runs/{ident}/handshake.html', f'The sequence diagram of the run on the {side.lower()}')}</section>"
        for side, ident in (("Left", first), ("Right", second))
    )
    return page(
        "Two handshakes, side by side",
        f"""<main><header><h1>Two handshakes, side by side</h1></header><a href="/">Start over</a>
{setups}{table("What came of it", came)}
<p>Of a run that connects twice, the table counts the second connection.</p><div class="sides">{diagrams}</div></main>""",
        "compare",
    )


def error_page(title: str, text: str, detail: str = "") -> str:
    shown = f"<pre>{html.escape(detail)}</pre>" if detail else ""
    return page(
        title,
        f'<main><h1>{html.escape(title)}</h1><p>{html.escape(text)}</p>{shown}<a href="/">Back</a></main>',
    )


def has_run(ident: str) -> bool:
    """Whether it is the name of a finished run, and nothing else."""
    made = RUNS / ident
    return bool(RUN.fullmatch(ident)) and all(
        (made / name).is_file() for name in ("setup.json", "events.jsonl", "handshake.html")
    )


def read_form(text: str) -> tuple[dict[str, str], str, bool, set[str]]:
    """The setup in a query or a form, where the choices left out are the
    defaults; the run to compare it with, or ""; whether to run it in both
    versions of TLS; and the warnings that the page has shown."""
    given = dict(urllib.parse.parse_qsl(text, keep_blank_values=True, max_num_fields=2 * len(CHOICES) + 3))
    against, both = given.pop("against", ""), given.pop("both", "")
    warned = set(given.pop("warned", "").split(","))
    for name, choice in CHOICES.items():
        if choice.own and (own := given.pop(name + OWN, "").strip()):
            given[name] = own
    if against and not has_run(against):
        raise ValueError("The run to compare with isn't there any more.")
    if both not in ("", "tls"):
        raise ValueError("The lab can't run that side by side.")
    return checked(given), against, bool(both), warned


def read_setup(text: str) -> dict[str, str]:
    return read_form(text)[0]


def uploaded(kind: str, body: bytes) -> bytes:
    """The one file in a form sent as multipart/form-data."""
    form = email.message_from_bytes(b"Content-Type: " + kind.encode("ascii") + b"\r\n\r\n" + body)
    parts = form.get_payload() if form.is_multipart() else []
    if len(parts) != 1 or parts[0].is_multipart():
        raise ValueError("Choose one setup file.")
    return parts[0].get_payload(decode=True)


APP_POLICY = "default-src 'none'; style-src 'self'; frame-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
# The report has its own script and shows what the programs logged. In its
# sandbox it can't act as the application's page, or fetch anything.
REPORT_POLICY = (
    "sandbox allow-scripts allow-popups allow-popups-to-escape-sandbox; default-src 'none'; "
    "script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'self'"
)


class Handler(BaseHTTPRequestHandler):
    server: Lab
    timeout = 10  # seconds for a request to arrive
    server_version, sys_version = "tls-handshake-lab", ""

    def reply(
        self,
        status: int,
        body: str | bytes,
        kind: str = "text/html",
        policy: str = APP_POLICY,
        location: str = "",
        save_as: str = "",
    ) -> None:
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        if save_as:
            self.send_header("Content-Disposition", f'attachment; filename="{save_as}"')
        self.send_header("Content-Type", kind if isinstance(body, bytes) else f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", policy)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def ours(self) -> bool:
        """Whether the request names this server. A name that another site's
        owner points at 127.0.0.1 (DNS rebinding) doesn't."""
        if self.headers.get("Host") in self.server.names:
            return True
        self.reply(403, error_page("Not this server", f"Open http://localhost:{self.server.server_port}/ instead."))
        return False

    def do_GET(self) -> None:
        if not self.ours():
            return
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/style.css":
            return self.reply(200, STYLE, "text/css")
        try:
            setup, against, both, _ = read_form(url.query)
        except ValueError as e:
            return self.reply(400, error_page("This can't be set up", str(e)))
        try:
            return self.show(url.path, setup, against, both)
        except ValueError as e:  # a setup that this version of the lab doesn't have
            return self.reply(400, error_page("This run can't be shown", str(e)))

    def show(self, path: str, setup: dict[str, str], against: str, both: bool) -> None:
        parts = path.strip("/").split("/")
        if path == "/setup.json":
            return self.reply(200, dump(setup), "application/json", save_as="tls-handshake-setup.json")
        if path == "/words":
            return self.reply(200, words_page())
        if path == "/":
            return self.reply(200, setup_page(setup, against, both))
        if parts[0] == "runs" and len(parts) in (2, 3) and has_run(parts[1]):
            directory = RUNS / parts[1]
            if len(parts) == 2:
                return self.reply(200, report_page(parts[1], load((directory / "setup.json").read_bytes())))
            if parts[2] == "handshake.html":
                return self.reply(200, (directory / parts[2]).read_text(), policy=REPORT_POLICY)
            if parts[2] == CAPTURE and (directory / CAPTURE).is_file():
                made = (directory / CAPTURE).read_bytes()
                return self.reply(200, made, "application/x-pcapng", save_as=f"tls-handshake-{parts[1]}.pcapng")
        if parts[0] == "compare" and len(parts) == 3 and has_run(parts[1]) and has_run(parts[2]):
            return self.reply(200, compare_page(parts[1], parts[2]))
        return self.reply(404, error_page("Not found", "There is no such page or run."))

    def do_POST(self) -> None:
        if not self.ours():
            return
        # A browser always says which site a form was sent from.
        if self.headers.get("Origin") not in {f"http://{name}" for name in self.server.names}:
            return self.reply(403, error_page("Not from here", "A run is started from the lab's own page only."))
        if self.path not in ("/run", "/open"):
            return self.reply(404, error_page("Not found", "There is no such page."))
        length = self.headers.get("Content-Length", "")
        if not (length.isascii() and length.isdigit() and int(length) <= MOST_BYTES + 1000):
            return self.reply(400, error_page("Not a setup", "It is too long for a setup, or doesn't say its length."))
        body = self.rfile.read(int(length))
        try:
            if self.path == "/open":
                setup = load(uploaded(self.headers.get("Content-Type", ""), body))
                return self.reply(303, "", location="/" + query(setup))
            setup, against, both, warned = read_form(body.decode("ascii"))
        except ValueError as e:
            return self.reply(400, error_page("This can't be set up", str(e)))
        if foreseen(setup, both).keys() - warned:  # the page hasn't said it yet, so it does, and then asks again
            return self.reply(303, "", location=f"/{query(setup, against, both)}#warned")
        done = [against] if against and not both else []
        try:
            with self.server.one_run:
                runs = [run(each) for each in versions(setup, both)]
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            self.log_error("the run failed: %r", e)
            return self.reply(500, error_page("The run failed", "The lab couldn't run the handshake.", str(e)))
        for directory, timeline in runs:
            if not any("t" in e for e in timeline):  # neither program started, so there is no handshake to show
                said = "\n".join(e["text"] for e in timeline if "text" in e)
                return self.reply(500, error_page("The run failed", "The programs didn't start.", said))
            done.append(directory.name)
        return self.reply(303, "", location="/" + "/".join(["runs" if len(done) == 1 else "compare", *done]))


class Lab(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int) -> None:
        super().__init__(("127.0.0.1", port), Handler)
        self.names = {f"localhost:{self.server_port}", f"127.0.0.1:{self.server_port}"}
        self.one_run = threading.Lock()  # one at a time, so clicks can't fill the computer with containers


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=8600)
    try:
        lab = Lab(parser.parse_args().port)
    except OSError as e:
        sys.exit(f"The lab can't listen on that port: {e.strerror}. Try another with --port.")
    print(f"The lab is at http://localhost:{lab.server_port}/ (stop it with Ctrl+C)", flush=True)
    try:
        lab.serve_forever()
    except KeyboardInterrupt:
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
