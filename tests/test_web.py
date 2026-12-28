"""The web application: a setup in, an explained diagram out, and nobody
else can start a run (SEC-1, SEC-3)."""

import html
import http.client
import re
import threading
import urllib.parse

import pytest
import web
from scenario import AUTHORITIES, CERTIFICATES, CLIENT, DEFAULTS, DEVICE, LESSONS, PRESETS, SERVER
from words import ASKED, WORDS

WARNINGS = (
    "host",
    "name",
    "alpn",
    "no-alpn",
    "ciphers",
    "groups",
    "curve",
    "client",
    "issuer",
    "client-curve",
    "key",
    "key-cipher",
    "root-dates",
    "intermediate-dates",
    "ca-usage",
    "key-usage",
    "client-dates",
    "client-key-usage",
)


@pytest.fixture(scope="module")
def lab():
    server = web.Lab(0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def no_runs(monkeypatch):
    """Fails the test if a run is started."""
    started = []
    monkeypatch.setattr(web, "run", lambda *a: started.append(a))
    yield
    assert started == []


def ask(lab, method, path, body=None, **headers):
    connection = http.client.HTTPConnection("127.0.0.1", lab.server_port, timeout=60)
    try:
        connection.request(method, path, body, {k.replace("_", "-"): v for k, v in headers.items()})
        answer = connection.getresponse()
        return answer, answer.read().decode()
    finally:
        connection.close()


def start(lab, setup, **headers):
    """Asks for a run, as a page that has shown every warning does."""
    return submit(lab, {"warned": ",".join(WARNINGS)} | setup, **headers)


def submit(lab, setup, **headers):
    headers = {"Origin": f"http://127.0.0.1:{lab.server_port}", **headers}
    return ask(lab, "POST", "/run", urllib.parse.urlencode(setup), **headers)


def on_the_page(text):
    """The setup that the form shows, and would send."""
    found = {}
    for name in web.CHOICES:
        shown = re.search(rf'<select id="{name}".*?</select>', text)
        chosen = re.findall(r'<option value="([^"]*)" selected>', shown[0]) if shown else []
        written = re.findall(rf'<input type="(?:text|date)" id="{name}(?:-own)?"[^>]* value="([^"]*)"', text)
        found[name] = "".join(filter(None, written)) or "".join(chosen)
    return found


def test_the_page_offers_each_choice_with_its_explanation(lab):
    answer, text = ask(lab, "GET", "/")
    assert answer.status == 200
    for name, choice in web.CHOICES.items():
        assert f'name="{name}"' in text and choice.about.split("'")[0] in text
    assert "shows secrets on purpose" in text  # SEC-2
    assert "script" not in text


def test_the_two_sides_have_their_choices_in_the_same_order(lab):
    """Each beside its counterpart, with an empty place where the other side has none."""
    for column, choices in enumerate((CLIENT, SERVER)):
        assert sorted(filter(None, (pair[column] for pair in web.FACING))) == sorted(choices)
    _, text = ask(lab, "GET", "/")
    client, server = (
        re.findall(r'<div>(?:<label for="(\w+)">)?', side)
        for side in re.findall(r'<div class="side".*?</h3>(.*?)(?=<div class="side"|<fieldset)', text, re.DOTALL)
    )
    assert list(zip(client, server, strict=True)) == list(web.FACING)
    assert ("alpn", "server_alpn") in web.FACING and ("tls", "server_tls") in web.FACING
    assert f"grid-row: span {len(web.FACING) + 1};" in web.STYLE  # the headings, and a row for each pair


def test_the_root_s_choices_are_beside_the_intermediates(lab):
    pairs = [name for pair in web.ROOT_FACING for name in pair]
    assert sorted([*web.ALL_CAS, *pairs]) == sorted(AUTHORITIES)  # each once
    assert all(own == root.replace("root", "intermediate") for root, own in web.ROOT_FACING)
    _, text = ask(lab, "GET", "/")
    paired = re.search(r'<div class="paired">(.*?)</fieldset>', text, re.DOTALL)[1]
    # One side after the other, so that a narrow page keeps each together: the style puts them in two columns.
    assert re.findall(r'<label for="(\w+)">', paired) == [pair[side] for side in (0, 1) for pair in web.ROOT_FACING]
    assert f"grid-template: repeat({len(web.ROOT_FACING)}, auto) / 1fr 1fr" in web.STYLE


def test_a_certificate_s_two_dates_are_on_one_row(lab):
    _, text = ask(lab, "GET", "/")
    panels = [
        re.findall(r'<label for="(\w+)">', panel)
        for panel in re.findall(r'<div class="sides two">(.*?)</fieldset>', text, re.DOTALL)
    ]
    assert panels == [list(CERTIFICATES), list(DEVICE)]
    for names, first in zip(panels, ("valid_from", "client_from"), strict=True):
        place = names.index(first)
        assert place % 2 == 0 and names[place + 1] == first.replace("from", "until")
    assert ".two { grid-template-columns: 1fr 1fr; }" in web.STYLE


def test_the_words_of_a_choice_are_explained_beside_it(lab):
    _, text = ask(lab, "GET", "/")
    _, words = ask(lab, "GET", "/words")
    beside = {
        name: html.unescape(rest)
        for name, rest in re.findall(r'<small id="(\w+)-about">(.*?)(?=<label|</fieldset>)', text, re.DOTALL)
    }
    assert set(beside) == set(web.CHOICES)
    for word, (question, names) in ASKED.items():
        assert f'<dt id="{web.word_id(word)}">' in words
        for name in names:
            told = f"<summary>{question}</summary><p>{WORDS[word]} "
            assert told in beside[name] and f'href="/words#{web.word_id(word)}" target="_blank"' in beside[name]
    assert text.count("<details>") == sum(len(names) for _, names in ASKED.values())
    # A choice whose title has one of the short words explains it.
    for name, choice in web.CHOICES.items():
        for short in ("SNI", "ALPN"):
            assert short not in choice.title or f"What is {short}?" in beside[name]


def test_the_lessons_are_in_their_groups(lab):
    _, text = ask(lab, "GET", "/")
    nav = re.search(r'<nav class="lessons".*?</nav>', text, re.DOTALL)[0]
    groups = [
        (
            html.unescape(title),
            html.unescape(about),
            [html.unescape(t) for t in re.findall(r"<strong>(.*?)</strong>", rest)],
        )
        for title, about, rest in re.findall(r"<h3>(.*?)</h3><p>(.*?)</p>(.*?)(?=<h3>|</nav>)", nav, re.DOTALL)
    ]
    assert groups == [(title, about, [lesson[0] for lesson in lessons]) for title, about, lessons in web.LESSONS]
    assert groups[0][2][0] == "A handshake that works"


@pytest.mark.parametrize("preset", PRESETS, ids=lambda p: p[0])
def test_a_lesson_fills_the_form(lab, preset):
    setup = web.DEFAULTS | preset[2]
    assert web.read_setup(web.query(setup)[1:]) == setup
    _, text = ask(lab, "GET", "/" + web.query(setup))
    assert on_the_page(text) == setup
    assert text.count("aria-current") == 1
    # The lesson's link goes to the setup, where the page says which lesson it is.
    where = web.lesson_id(preset[0])
    assert f'<a href="/{html.escape(web.query(setup))}#setup" aria-current="true" id="{where}">' in text
    assert text.count(f'id="{where}"') == 1
    form = text.partition('<h2 id="setup">')[2]
    box = html.unescape(re.search(r'<section class="lesson".*?<button>Run this lesson</button>', form, re.DOTALL)[0])
    assert preset[0] in box and preset[1] in box
    assert warned(box) == warned(text) and text.count('id="warned"') <= 1


@pytest.mark.parametrize("number", range(len(PRESETS)), ids=lambda n: PRESETS[n][0])
def test_the_page_of_a_lesson_s_run_says_which_it_was_and_goes_on_to_the_next(number):
    title, about, changes = PRESETS[number]
    shown = html.unescape(web.report_page("20260101-000000-00000000", DEFAULTS | changes))
    assert f"<h1>{title}</h1><p>{about}</p>" in shown
    assert f'#{web.lesson_id(title)}">All lessons</a>' in shown
    following = re.findall(r'<a href="/(\?[^"]*)#setup">Next lesson: (.*?)</a>', shown)
    expected = [(web.query(DEFAULTS | its), name) for name, _, its in PRESETS[number + 1 : number + 2]]
    assert following == expected and len(expected) == (number + 1 < len(PRESETS))


def test_a_run_of_no_lesson_does_not_claim_to_be_one():
    shown = web.report_page("20260101-000000-00000000", DEFAULTS | {"broken": "expired"})
    assert 'class="lesson"' not in shown and "Next lesson" not in shown


def test_the_words_that_the_lessons_use_are_explained(lab):
    answer, text = ask(lab, "GET", "/words")
    assert answer.status == 200 and "script" not in text
    told = html.unescape(text)
    assert all(f'<dt id="{web.word_id(word)}">{word}</dt><dd>{means}</dd>' in told for word, means in WORDS.items())
    assert 'href="/words"' in ask(lab, "GET", "/")[1]
    assert 'href="/words"' in web.report_page("20260101-000000-00000000", DEFAULTS)
    lessons = " ".join(part for group in LESSONS for part in (*group[:2], *(p for one in group[2] for p in one[:2])))
    known = " ".join(WORDS) + " " + " ".join(WORDS.values())
    # TLS is what it is all about, and JSON and ID are nothing of its own.
    short = set(re.findall(r"\b(?:0-)?[A-Z]{2,}\b", lessons)) - {"TLS", "JSON", "ID"}
    assert {"CA", "SNI", "ALPN"} <= short and all(word in known for word in short)
    for word in ("Root", "Intermediate", "Round trip", "Revoked", "Ticket", "Pre-shared key"):
        assert word.lower() in lessons.lower() and any(w.startswith(word) for w in WORDS)


def test_a_setup_that_is_no_lesson_does_not_claim_to_be_one(lab):
    _, text = ask(lab, "GET", "/" + web.query(web.DEFAULTS | {"broken": "expired"}))
    assert "aria-current" not in text and 'class="lesson"' not in text and "Run the handshake" in text


def test_a_warning_for_both_versions_stays_by_the_button_for_both(lab):
    setup = web.DEFAULTS | {"ciphers": "aes128", "server_ciphers": "chacha20"}
    _, text = ask(lab, "GET", "/" + web.query(setup, both=True))
    end = text.partition('<section class="lesson"')[2].partition("</form>")[0]
    assert warned(text)[0] and end.index("Run this lesson") < end.index('id="warned"') < end.index('name="both"')


@pytest.mark.parametrize("sni, ending", [("shop.example", "connected"), ("other.example", "not connected")])
def test_a_setup_runs_and_shows_its_diagram(lab, sni, ending):
    answer, _ = start(lab, {"sni": sni, "tls": "1.2"})
    assert answer.status == 303
    where = answer.headers["Location"]
    answer, text = ask(lab, "GET", where)
    assert answer.status == 200 and f"sni={sni}" in text  # the way back keeps the setup
    assert re.search(rf'<a href="/\?[^"]*sni={sni}[^"]*#setup">Change the setup</a>', text)  # and goes there
    diagram = re.search(r'<iframe src="([^"]+)"', text)[1]
    answer, text = ask(lab, "GET", diagram)
    assert answer.status == 200 and f"Asking for {sni}" in text and re.search(rf'"outcome": ?"{ending}"', text)
    policy = answer.headers["Content-Security-Policy"]
    assert policy.startswith("sandbox ") and "allow-same-origin" not in policy


def test_it_listens_on_this_computer_only(lab):
    assert lab.server_address[0] == "127.0.0.1"


@pytest.mark.parametrize("origin", ["https://evil.example", "null", "http://localhost:1", ""])
def test_another_site_cannot_start_a_run(lab, no_runs, origin):
    assert start(lab, {}, Origin=origin)[0].status == 403


def test_a_run_without_an_origin_is_refused(lab, no_runs):
    assert ask(lab, "POST", "/run", "")[0].status == 403


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_another_name_for_this_address_is_refused(lab, no_runs, method):
    """DNS rebinding: a site's own name, pointed at 127.0.0.1."""
    name = f"evil.example:{lab.server_port}"
    assert ask(lab, method, "/run", "", Host=name, Origin=f"http://{name}")[0].status == 403


@pytest.mark.parametrize(
    "form",
    [
        {"sni": "--privileged"},
        {"broken": "<script>"},
        {"tls": "1.1"},
        {"volume": "/"},
        {"alpn": "hello/2\n"},
        {"sni": ""},
        {"sni-own": "<script>"},
        {"hosts-own": "shop.example,--privileged"},
        {"key-own": "p256"},  # a choice without a value of one's own
        {"valid_from": "tomorrow"},
    ],
    ids=str,
)
def test_only_the_choices_offered_are_accepted(lab, no_runs, form):
    assert start(lab, form)[0].status == 400
    answer, text = ask(lab, "GET", "/" + web.query(form))
    assert answer.status == 400 and "<script>" not in text


@pytest.mark.parametrize("length", ["", "-1", "x", "1000000"])
def test_a_form_of_no_or_too_much_length_is_refused(lab, no_runs, length):
    assert start(lab, {}, Content_Length=length)[0].status == 400


@pytest.mark.parametrize(
    "path",
    ["/runs/../README.md", "/runs/..%2f..%2fREADME.md/handshake.html", "/runs/20260101-000000-00000000", "/README.md",
     "/runs/20260101-000000-00000000/certs/ca.crt", "/runs/", "//evil.example/"],
)  # fmt: skip
def test_nothing_but_diagrams_is_served(lab, path):
    assert ask(lab, "GET", path)[0].status == 404


def test_a_runs_keys_and_logs_are_not_served(lab):
    where = urllib.parse.urlsplit(start(lab, {})[0].headers["Location"]).path
    assert ask(lab, "GET", where)[0].status == 200
    for file in ("events.jsonl", "keys.log", "certs", "certs/api.example.key", "run.db"):
        assert (web.RUNS / where.split("/")[2] / file).exists()
        assert ask(lab, "GET", f"{where}/{file}")[0].status == 404


def test_a_run_that_fails_to_start_says_why_and_the_lab_goes_on(lab, monkeypatch):
    def broken(*_):
        raise FileNotFoundError("podman <b>")

    monkeypatch.setattr(web, "run", broken)
    answer, text = start(lab, {})
    assert answer.status == 500 and "podman &lt;b&gt;" in text
    monkeypatch.setattr(web, "run", lambda *_: (None, [{"event": "lab.text", "text": "no such image"}]))
    answer, text = start(lab, {})
    assert answer.status == 500 and "no such image" in text
    assert ask(lab, "GET", "/")[0].status == 200


def test_the_certificate_choices_reach_the_run(lab, monkeypatch):
    asked = []
    monkeypatch.setattr(web, "run", lambda *a: asked.append(a) or (None, []))
    start(lab, {"key": "rsa3072", "ca_key": "p384", "intermediates": "2", "names": "both", "broken": "expired"})
    assert asked[0][0] == web.DEFAULTS | {
        "key": "rsa3072", "ca_key": "p384", "intermediates": "2", "names": "both", "broken": "expired"
    }  # fmt: skip


def test_a_value_of_one_s_own_reaches_the_run_and_comes_back_to_the_page(lab, monkeypatch):
    asked = []
    monkeypatch.setattr(web, "run", lambda *a: asked.append(a) or (None, []))
    own = {"hosts": "www.my.example,my.example", "sni": "www.my.example", "names": "*.my.example,my.example",
           "subject": "My Own Server", "valid_from": "2020-01-01", "valid_until": "2099-12-31"}  # fmt: skip
    form = {"sni": "api.example", "sni-own": " www.my.example ", "hosts-own": "www.my.example, my.example",
            "names": "own", "names-own": own["names"], "subject": "My Own Server",
            "valid_from": "2020-01-01", "valid_until": "2099-12-31"}  # fmt: skip
    start(lab, form)
    assert asked[0][0] == web.DEFAULTS | own
    _, text = ask(lab, "GET", "/" + web.query(asked[0][0]))
    assert on_the_page(text) == web.DEFAULTS | own
    assert text.count("selected>your own, below") == 3  # the hosts, the SNI and the names
    # Emptied again, the field leaves what is selected, which is the default.
    start(
        lab, own | {name: web.DEFAULTS[name] for name in ("hosts", "sni", "names")} | {"hosts-own": "", "sni-own": " "}
    )
    assert {asked[1][0][name] == web.DEFAULTS[name] for name in ("hosts", "sni", "names")} == {True}


def test_choices_that_do_not_fit_together_are_explained(lab, no_runs):
    answer, text = start(lab, {"intermediates": "0", "broken": "missing-intermediate"})
    assert answer.status == 400 and "There is no intermediate to forget" in text


def upload(lab, content, name="setup.json", **headers):
    body = (
        b'--XX\r\nContent-Disposition: form-data; name="file"; filename="' + name.encode() + b'"\r\n'
        b"Content-Type: application/json\r\n\r\n" + content + b"\r\n--XX--\r\n"
    )
    headers = {"Origin": f"http://localhost:{lab.server_port}", **headers}
    return ask(lab, "POST", "/open", body, Content_Type="multipart/form-data; boundary=XX", **headers)


def test_a_setup_is_saved_and_opened_again(lab):
    setup = web.DEFAULTS | {"sni": "shop.example", "broken": "expired", "key": "p384"}
    answer, text = ask(lab, "GET", "/setup.json" + web.query(setup))
    assert answer.headers["Content-Disposition"].startswith("attachment")
    assert web.load(text.encode()) == setup
    answer, _ = upload(lab, text.encode())
    assert (answer.status, answer.headers["Location"]) == (303, "/" + web.query(setup))


@pytest.mark.parametrize("content", [b"", b"not JSON", b"<script>", b'{"kind": "x"}', b"x" * 20_000])
def test_a_file_that_is_no_setup_is_refused(lab, content):
    answer, text = upload(lab, content)
    assert answer.status == 400 and "<script>" not in text


def test_another_site_cannot_open_a_file_either(lab):
    assert upload(lab, web.dump(web.DEFAULTS).encode(), Origin="https://evil.example")[0].status == 403


def test_a_setup_runs_in_both_versions_side_by_side(lab):
    answer, _ = start(lab, {"sni": "shop.example", "both": "tls"})
    where = answer.headers["Location"]
    assert answer.status == 303 and where.startswith("/compare/")
    answer, text = ask(lab, "GET", where)
    assert answer.status == 200 and "script" not in answer.headers["Content-Security-Policy"]
    assert "<td>TLS 1.2</td><td>TLS 1.3</td>" in text and "Host name" not in text  # only what differs
    diagrams = re.findall(r'<iframe src="([^"]+)"', text)
    assert [path.split("/")[2] for path in diagrams] == where.split("/")[2:]
    for path, version in zip(diagrams, ("TLS 1.2", "TLS 1.3"), strict=True):
        assert f'"{version}"' in ask(lab, "GET", path)[1]


def test_the_next_run_is_shown_beside_the_one_before(lab):
    first = start(lab, {"tls": "1.2"})[0].headers["Location"]
    ident = first.split("/")[2]
    _, text = ask(lab, "GET", first)
    link = html.unescape(re.search(r'href="([^"]+)">Compare with another setup', text)[1])
    _, text = ask(lab, "GET", link)
    assert f'name="against" value="{ident}"' in text and 'value="1.2" selected' in text
    lessons = re.findall(r'<a href="/([^"]+)"[^>]*><strong>', text)
    assert len(lessons) == len(PRESETS) and all(f"against={ident}" in lesson for lesson in lessons)
    second = start(lab, {"tls": "1.2", "broken": "expired", "against": ident})[0].headers["Location"]
    assert re.fullmatch(rf"/compare/{ident}/{web.RUN.pattern}", second)
    assert "the server&#x27;s certificate has expired" in ask(lab, "GET", second)[1]


@pytest.mark.parametrize("wrong", [
    {"against": "20260101-000000-00000000"}, {"against": "../../etc"}, {"against": '"><script>'}, {"both": "x"},
], ids=str)  # fmt: skip
def test_only_a_run_of_the_lab_can_be_compared_with(lab, no_runs, wrong):
    assert start(lab, wrong)[0].status == 400
    answer, text = ask(lab, "GET", "/?" + urllib.parse.urlencode(wrong))
    assert answer.status == 400 and "<script>" not in text
    ident = urllib.parse.quote(wrong.get("against", "x"), safe="")
    assert ask(lab, "GET", f"/compare/{ident}/{ident}")[0].status == 404


def test_a_run_of_another_version_of_the_lab_is_explained(lab, tmp_path, monkeypatch):
    ident = "20260101-000000-00000000"
    (tmp_path / ident).mkdir(parents=True)
    (tmp_path / ident / "events.jsonl").write_text("")
    (tmp_path / ident / "handshake.html").write_text("")
    (tmp_path / ident / "setup.json").write_text(web.dump(web.DEFAULTS).replace('"version": 1', '"version": 9'))
    monkeypatch.setattr(web, "RUNS", tmp_path)
    for path in (f"/runs/{ident}", f"/compare/{ident}/{ident}"):
        answer, text = ask(lab, "GET", path)
        assert answer.status == 400 and "another version" in text


@pytest.mark.parametrize("version, status", [("", 200), ('"format": 1, ', 200), ('"format": 2, ', 400)])
def test_a_run_with_events_of_another_format_is_explained(lab, tmp_path, monkeypatch, version, status):
    ident = "20260101-000000-00000000"
    (tmp_path / ident).mkdir(parents=True)
    started = f'{{"program": "server", {version}"event": "lab.started", "t": 1.0}}\n' if version else ""
    (tmp_path / ident / "events.jsonl").write_text(started)
    (tmp_path / ident / "handshake.html").write_text("")
    (tmp_path / ident / "setup.json").write_text(web.dump(web.DEFAULTS))
    monkeypatch.setattr(web, "RUNS", tmp_path)
    answer, text = ask(lab, "GET", f"/compare/{ident}/{ident}")
    assert answer.status == status and ("events are of format 2" in text) == (status == 400)


def test_a_run_s_capture_can_be_saved(lab):
    where = urllib.parse.urlsplit(start(lab, {})[0].headers["Location"]).path
    link = re.search(r'href="([^"]+)">Open in Wireshark', ask(lab, "GET", where)[1])[1]
    connection = http.client.HTTPConnection("127.0.0.1", lab.server_port, timeout=60)
    connection.request("GET", link)
    answer = connection.getresponse()
    kept = web.RUNS / where.split("/")[2] / "capture.pcapng"
    assert answer.status == 200 and answer.read() == kept.read_bytes()
    assert answer.headers["Content-Disposition"].startswith("attachment")
    connection.close()
    kept.unlink()  # as in a run of an older version of the lab
    assert ask(lab, "GET", link)[0].status == 404 and "Wireshark" not in ask(lab, "GET", where)[1]


def warned(text):
    """The warnings on a page, and what its form then says it has shown."""
    box = re.search(r'<section class="warned".*?</section>', text, re.DOTALL)
    if box is None:
        return [], None
    reasons = [html.unescape(why) for why in re.findall(r"<li>(.*?)</li>", box[0])]
    return reasons, re.search(r'name="warned" value="([^"]*)"', box[0])[1]


def test_a_setup_that_cannot_work_is_run_once_the_page_has_said_so(lab, monkeypatch):
    asked = []
    monkeypatch.setattr(web, "run", lambda *a: asked.append(a) or (None, []))
    setup = web.DEFAULTS | {"ciphers": "aes128", "server_ciphers": "chacha20"}
    answer, _ = submit(lab, setup)
    where, _, fragment = answer.headers["Location"].partition("#")
    assert answer.status == 303 and not asked
    _, text = ask(lab, "GET", where)
    assert on_the_page(text) == setup
    (reason,), shown = warned(text)
    assert f'id="{fragment}"' in text and "No cipher in common" in reason and "AES-128-GCM" in reason
    submit(lab, setup | {"warned": shown})
    assert [a[0] for a in asked] == [setup]
    # Another change since, which the page hasn't warned about.
    answer, _ = submit(lab, setup | {"alpn": "hello/9", "warned": shown})
    assert len(warned(ask(lab, "GET", answer.headers["Location"].partition("#")[0])[1])[0]) == 2 and len(asked) == 1


def test_a_setup_that_works_runs_without_a_warning(lab, monkeypatch):
    asked = []
    monkeypatch.setattr(web, "run", lambda *a: asked.append(a) or (None, []))
    assert warned(ask(lab, "GET", "/")[1]) == ([], None)
    submit(lab, web.DEFAULTS)
    submit(lab, web.DEFAULTS | {"broken": "expired"})  # the choice itself says that it fails
    assert len(asked) == 2


def test_side_by_side_warns_of_what_fails_in_either_version(lab, monkeypatch):
    """The setup is in TLS 1.3, where it works, and it fails in 1.2."""
    asked = []
    monkeypatch.setattr(web, "run", lambda *a: asked.append(a) or (None, []))
    ident = start_fake_run(monkeypatch)
    setup = web.DEFAULTS | {"key": "p384", "groups": "secp256r1"}
    assert warned(ask(lab, "GET", "/" + web.query(setup))[1])[0] == []
    answer, _ = submit(lab, setup | {"both": "tls"})
    (reason,), shown = warned(ask(lab, "GET", answer.headers["Location"].partition("#")[0])[1])
    assert "In TLS 1.2" in reason and not asked
    submit(lab, setup | {"both": "tls", "warned": shown})
    assert [a[0]["tls"] for a in asked] == ["1.2", "1.3"]
    # A server that takes one version only would fail in the other.
    submit(lab, web.DEFAULTS | {"server_tls": "1.2", "both": "tls"})
    assert [a[0]["server_tls"] for a in asked[2:]] == ["1.3,1.2"] * 2
    # The run to compare with is still there after a warning.
    answer, _ = submit(lab, setup | {"tls": "1.2", "against": ident})
    assert f"against={ident}" in answer.headers["Location"]


def start_fake_run(monkeypatch):
    monkeypatch.setattr(web, "has_run", lambda ident: True)
    return "20260101-000000-00000000"
