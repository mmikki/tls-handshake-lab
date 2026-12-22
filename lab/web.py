"""The web application: set up a client and a server on a page, run the
handshake, and read its explained diagram (CFG-1, CFG-6, VIS-8).

    python3 lab/web.py                  # http://localhost:8600
    python3 lab/web.py --port 9000

A run starts containers on this computer, so the server is careful about who
can ask for one (SEC-1). It listens on the loopback address only. Another web
site open in the same browser can reach that address too, so a request must
name this server as its host, and a run must be asked for from its own page.
Every value is one of the choices below, never free text (SEC-3).
"""

from __future__ import annotations

import argparse
import html
import re
import subprocess
import sys
import threading
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from certificates import BROKEN, KEYS, NAMES, Certificates
from run import ROOT, run


@dataclass(frozen=True)
class Choice:
    title: str
    about: str
    options: dict[str, str]  # value: what the page calls it; the first is the default


def protocols(*others: str) -> dict[str, str]:
    values = ("hello/2,hello/1", "hello/1,hello/2", "hello/2", "hello/1", *others)
    return {v: v.replace(",", ", then ") for v in values}


CLIENT = {
    "sni": Choice(
        "Host name (SNI)",
        "The host the client asks for, in its first message. The server picks the certificate by it.",
        {"api.example": "api.example", "shop.example": "shop.example",
         "other.example": "other.example, which the server doesn't have"},
    ),
    "alpn": Choice(
        "Protocols it offers (ALPN)",
        "What the client can speak once the connection is up. hello/1 answers in text, hello/2 in JSON.",
        {**protocols(), "hello/9": "hello/9, which the server doesn't speak"},
    ),
}  # fmt: skip
SERVER = {
    "server_alpn": Choice(
        "Protocols it speaks (ALPN)",
        "The server takes the first of its own that the client offers too: its order decides, not the client's.",
        protocols(),
    ),
}
CERTIFICATES = {
    "names": Choice(
        "Names",
        "The client accepts a certificate only if it names the host that the client asked for.",
        NAMES,
    ),
    "key": Choice(
        "The server's key",
        "The server signs the handshake with it, to prove who it is. RSA keys and signatures are several times larger.",
        KEYS,
    ),
    "intermediates": Choice(
        "Intermediates",
        "CAs between the root, whose key can so be kept offline, and the server. The server sends their certificates.",
        {"1": "one", "0": "none: the root signs the server's certificate", "2": "two"},
    ),
    "ca_key": Choice(
        "The CAs' keys",
        "What the root and the intermediates sign certificates with. It needn't be of the same kind as the server's.",
        KEYS,
    ),
    "broken": Choice(
        "Mistake",
        "With any of these, the handshake should fail. The diagram shows which check failed, if the client got to one.",
        {"": "none", **BROKEN},
    ),
}
BOTH = {
    "tls": Choice(
        "TLS version",
        "TLS 1.3 needs one round trip less than 1.2, and encrypts the certificate.",
        {"1.3": "TLS 1.3", "1.2": "TLS 1.2"},
    ),
}
CHOICES = CLIENT | SERVER | CERTIFICATES | BOTH
DEFAULTS = {name: next(iter(choice.options)) for name, choice in CHOICES.items()}

# Where to start: (title, what to look for, what differs from the defaults).
PRESETS = [
    ("A handshake that works", "Every message, and the client's checks of the certificate.", {}),
    ("Another host, another certificate", "The server picks shop.example's certificate by the SNI.",
     {"sni": "shop.example"}),
    ("A host nobody serves", "The server refuses the name, before it sends any certificate.", {"sni": "other.example"}),
    ("The server's order decides", "The client prefers hello/2, the server hello/1.",
     {"server_alpn": "hello/1,hello/2"}),
    ("No protocol in common", "ALPN fails, and the handshake with it.", {"alpn": "hello/9"}),
    ("A forged certificate", "The signature doesn't verify. The server never learns why the client left.",
     {"broken": "bad-signature"}),
    ("A forgotten intermediate", "An easy mistake to make on a real server: the chain has a gap.",
     {"broken": "missing-intermediate"}),
    ("One certificate for every host", "*.example covers shop.example too, so both hosts get the same certificate.",
     {"sni": "shop.example", "names": "wildcard"}),
    ("A longer chain, in RSA", "Two intermediates to check, and a Certificate message several times larger.",
     {"key": "rsa3072", "ca_key": "rsa3072", "intermediates": "2"}),
    ("The older handshake", "TLS 1.2: more round trips, and the certificate is there for anyone to read.",
     {"tls": "1.2"}),
]  # fmt: skip

RUN = re.compile(r"\d{8}-\d{6}-[0-9a-f]{4}")
MOST_BYTES = 2000  # of a form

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
.presets { display: grid; grid-template-columns: repeat(auto-fill, minmax(235px, 1fr)); gap: 10px; margin-bottom: 28px; }
.presets a { background: var(--panel); border: 1px solid var(--line); border-radius: 6px; padding: 10px 12px;
  color: inherit; text-decoration: none; }
.presets a:hover, .presets a[aria-current] { border-color: var(--accent); background: var(--tint); }
.presets strong { display: block; color: var(--accent); } .presets span { color: var(--muted); font-size: 13px; }
.sides { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; }
fieldset { min-width: 0; margin: 0; background: var(--panel); border: 1px solid var(--line); border-radius: 6px; padding: 16px; }
legend { float: left; width: 100%; font-weight: 600; font-size: 17px; margin-bottom: 8px; } legend + * { clear: both; }
label { display: block; font-weight: 600; margin-top: 12px; }
select { width: 100%; margin: 4px 0; padding: 8px; font: inherit; color: inherit; background: var(--bg);
  border: 1px solid var(--line); border-radius: 4px; }
small { display: block; color: var(--muted); font-size: 13px; }
.both { margin-top: 16px; }
button { margin-top: 20px; padding: 10px 22px; font: inherit; font-weight: 600; color: var(--on-accent);
  background: var(--accent); border: 0; border-radius: 6px; cursor: pointer; }
:focus-visible { outline: 3px solid var(--warn); outline-offset: 2px; }
.keys { margin-top: 28px; padding: 10px 14px; background: var(--warn-tint); border-left: 4px solid var(--warn); }
pre { white-space: pre-wrap; background: var(--panel); border: 1px solid var(--line); padding: 12px; }
.report { display: flex; flex-direction: column; height: 100vh; }
.report nav { display: flex; flex-wrap: wrap; gap: 4px 20px; padding: 10px 20px; background: var(--panel);
  border-bottom: 1px solid var(--line); }
a { color: var(--accent); }
.report iframe { flex: 1; width: 100%; border: 0; }
"""


def query(setup: dict[str, str]) -> str:
    return "?" + urllib.parse.urlencode(setup)


def page(title: str, body: str, kind: str = "") -> str:
    return (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title>'
        '<meta name="viewport" content="width=device-width, initial-scale=1"><link rel="stylesheet" href="/style.css">'
        f'</head><body class="{kind}">{body}</body></html>'
    )


def field(name: str, choice: Choice, chosen: str) -> str:
    options = "".join(
        f'<option value="{html.escape(value)}"{" selected" if value == chosen else ""}>{html.escape(text)}</option>'
        for value, text in choice.options.items()
    )
    return (
        f'<div><label for="{name}">{html.escape(choice.title)}</label>'
        f'<select id="{name}" name="{name}" aria-describedby="{name}-about">{options}</select>'
        f'<small id="{name}-about">{html.escape(choice.about)}</small></div>'
    )


def setup_page(setup: dict[str, str]) -> str:
    presets = ""
    for title, about, changes in PRESETS:
        preset = DEFAULTS | changes
        current = ' aria-current="true"' if preset == setup else ""
        presets += (
            f'<a href="/{html.escape(query(preset))}"{current}><strong>{html.escape(title)}</strong>'
            f"<span>{html.escape(about)}</span></a>"
        )

    def fields(choices: dict[str, Choice]) -> str:
        return "".join(field(name, choice, setup[name]) for name, choice in choices.items())

    return page(
        "TLS handshake lab",
        f"""<main><header><h1>TLS handshake lab</h1>
<p>Set up a client and a server, run a real handshake between them, and read what each step does and why.</p></header>
<h2>Start from a lesson</h2><nav class="presets" aria-label="Lessons">{presets}</nav>
<form method="post" action="/run"><h2>The setup</h2>
<div class="sides"><fieldset><legend>Client</legend>{fields(CLIENT)}</fieldset>
<fieldset><legend>Server</legend>{fields(SERVER)}</fieldset></div>
<fieldset class="both"><legend>Certificates</legend><div class="sides">{fields(CERTIFICATES)}</div></fieldset>
<fieldset class="both"><legend>Both</legend>{fields(BOTH)}</fieldset>
<button>Run the handshake</button> <small>It takes a few seconds: two containers start, talk and are removed.</small></form>
<p class="keys"><strong>The lab shows secrets on purpose.</strong> Every key is made for one run and never used again.
Don't use its certificates or its build of Mbed TLS anywhere else.</p></main>""",
    )


def report_page(ident: str, setup: dict[str, str]) -> str:
    return page(
        "A handshake, explained",
        f"""<nav><a href="/{html.escape(query(setup))}">Change the setup</a><a href="/">Start over</a>
<span>Click a step to read what it does and why.</span>
<a href="/runs/{ident}/handshake.html" target="_blank" rel="noopener">The diagram on its own</a></nav>
<iframe src="/runs/{ident}/handshake.html" title="The sequence diagram of the handshake"
 sandbox="allow-scripts allow-popups allow-popups-to-escape-sandbox"></iframe>""",
        "report",
    )


def error_page(title: str, text: str, detail: str = "", back: str = "") -> str:
    shown = f"<pre>{html.escape(detail)}</pre>" if detail else ""
    return page(
        title,
        f'<main><h1>{html.escape(title)}</h1><p>{html.escape(text)}</p>{shown}<a href="/{html.escape(back)}">Back</a></main>',
    )


def read_setup(text: str) -> dict[str, str]:
    """The choices in a query or a form; those left out are the defaults."""
    setup = dict(DEFAULTS)
    for name, value in urllib.parse.parse_qsl(text, keep_blank_values=True, max_num_fields=len(CHOICES)):
        if name not in CHOICES or value not in CHOICES[name].options:
            raise ValueError(name)
        setup[name] = value
    return setup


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
        self, status: int, body: str, kind: str = "text/html", policy: str = APP_POLICY, location: str = ""
    ) -> None:
        data = body.encode()
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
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
        parts = url.path.strip("/").split("/")
        try:
            setup = read_setup(url.query)
        except ValueError:
            return self.reply(400, error_page("No such choice", "The address holds a choice the lab doesn't have."))
        if url.path == "/":
            return self.reply(200, setup_page(setup))
        if parts[0] == "runs" and len(parts) in (2, 3) and RUN.fullmatch(parts[1]):
            report = ROOT / "runs" / parts[1] / "handshake.html"
            if report.is_file():
                if len(parts) == 2:
                    return self.reply(200, report_page(parts[1], setup))
                if parts[2] == "handshake.html":
                    return self.reply(200, report.read_text(), policy=REPORT_POLICY)
        return self.reply(404, error_page("Not found", "There is no such page or run."))

    def do_POST(self) -> None:
        if not self.ours():
            return
        # A browser always says which site a form was sent from.
        if self.headers.get("Origin") not in {f"http://{name}" for name in self.server.names}:
            return self.reply(403, error_page("Not from here", "A run is started from the lab's own page only."))
        if self.path != "/run":
            return self.reply(404, error_page("Not found", "There is no such page."))
        length = self.headers.get("Content-Length", "")
        if not (length.isascii() and length.isdigit() and int(length) <= MOST_BYTES):
            return self.reply(400, error_page("Not a setup", "The form is too long, or doesn't say its length."))
        try:
            setup = read_setup(self.rfile.read(int(length)).decode("ascii"))
        except ValueError:
            return self.reply(400, error_page("No such choice", "The form holds a choice the lab doesn't have."))
        try:
            certificates = Certificates(
                setup["key"], setup["ca_key"], int(setup["intermediates"]), setup["names"], setup["broken"] or None
            )
        except ValueError as e:  # choices that don't fit together
            return self.reply(400, error_page("This can't be set up", str(e), back=query(setup)))
        try:
            with self.server.one_run:
                directory, timeline = run(setup["sni"], setup["alpn"], setup["server_alpn"], setup["tls"], certificates)
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            self.log_error("the run failed: %r", e)
            return self.reply(500, error_page("The run failed", "The lab couldn't run the handshake.", str(e)))
        if not any("t" in e for e in timeline):  # neither program started, so there is no handshake to show
            said = "\n".join(e["text"] for e in timeline if "text" in e)
            return self.reply(500, error_page("The run failed", "The programs didn't start.", said))
        return self.reply(303, "", location=f"/runs/{directory.name}{query(setup)}")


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
