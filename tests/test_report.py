"""The sequence diagram of a run (VIS-1): what was sent, once each, in the
order it happened."""

import json
import re
from html.parser import HTMLParser

import pytest
from certificates import BROKEN, CLIENT
from conftest import BOTH, each_version, run
from messages import messages
from report import WORDS, for_the_lab, sequence, write_report


def arrows(directory):
    model = sequence.build(directory / "run.db", "TLS", None, directory)
    return model, [s for s in model["steps"] if s["kind"] == "arrow"]


@each_version
@pytest.mark.parametrize("choices", [
    {}, {"broken": "bad-signature"}, {"server_groups": "secp256r1"},
    {"client_auth": "required", "client_cert": "good"}, {"client_auth": "required", "client_cert": "expired"},
    {"client_auth": "required"}, {"resume": "yes"},
], ids=str)  # fmt: skip
def test_every_message_sent_is_one_arrow_in_order(tls, choices):
    directory, timeline = run(tls=tls, **choices)
    model, drawn = arrows(directory)
    sent = sorted(
        (m for p in ("client", "server") for m in messages(timeline, p) if m["way"] == "sent"), key=lambda m: m["t"]
    )
    assert [(s["source"], s["label"]) for s in drawn] == [(m["program"], m["message"]) for m in sent]
    # The diagram's times are the events' own, not those of writing the report.
    for step, message in zip(drawn, sent, strict=True):
        assert step["t"] - drawn[0]["t"] == pytest.approx(message["t"] - sent[0]["t"], abs=1e-5)
    assert [p["id"] for p in model["participants"]] == ["client", "server"]
    page = (directory / "handshake.html").read_text()
    assert "ClientHello" in page and "<script src" not in page and "<link" not in page  # one file, on its own (VIS-4)


@each_version
@pytest.mark.parametrize("choices", [
    {}, {"server_groups": "secp256r1"}, {"broken": "expired"}, {"sni": "other.example"}, {"resume": "yes", "early": "replayed"},
    {"stolen": "between"}, {"psk": "same", "fresh": "none", "leak": "posing"},
], ids=str)  # fmt: skip
def test_what_is_in_the_clear_looks_different_from_what_is_encrypted(tls, choices):
    """By the line, and not only by its colour. A fatal alert is red in either case."""
    directory, _ = run(tls=tls, **choices)
    drawn = [s for s in for_the_lab(arrows(directory)[0])["steps"] if s["kind"] == "arrow"]
    encrypted = [bool(s["record"]["attributes"].get("encrypted")) for s in drawn]
    assert [s["reply"] for s in drawn] == [not e for e in encrypted]  # dashed
    for step, hidden in zip(drawn, encrypted, strict=True):
        fatal = step["record"]["attributes"].get("alert_level") == "fatal"
        assert step["style"] == ("rejected" if fatal else "dut" if hidden else "stimulus")
    assert drawn[0]["label"] == "ClientHello" and drawn[0]["reply"]
    if not choices:
        dashed = {s["label"]: s["reply"] for s in drawn}
        assert dashed["Certificate"] == (tls == "1.2") and not dashed["ApplicationData"]
    page = (directory / "handshake.html").read_text()
    assert WORDS["stimulus"] in page and 'class="dash"' in page  # the legend


def test_an_alert_the_server_cannot_read_says_so():
    directory, _ = run("api.example", BOTH, BOTH, "1.3", broken="bad-signature")
    model, drawn = arrows(directory)
    alerts = [(s["source"], s["label"], s["style"]) for s in drawn if s["label"].startswith("Alert")]
    assert alerts == [
        ("client", "Alert unknown_ca", "rejected"),  # the cause first
        ("server", "Alert bad_record_mac", "rejected"),
    ]
    assert "read_by_server=False" in next(s["detail"] for s in drawn if s["label"] == "Alert unknown_ca")
    assert model["test"]["outcome"] == "failed"


def test_the_client_hello_shows_what_it_asks_for():
    directory, _ = run("shop.example", "hello/1", BOTH)
    _, drawn = arrows(directory)
    assert drawn[0]["detail"] == "sni=shop.example, alpn=hello/1, versions=TLS 1.3, key_share=x25519"
    details = drawn[0]["record"]["attributes"]["details"]
    assert "TLS_AES_128_GCM_SHA256" in details["cipher_suites"]
    assert details["bytes"].startswith("0100")


def test_a_client_hello_is_told_in_plain_words_and_keeps_its_fields():
    """For the curious in the diagram, and for a programmer a click away."""
    directory, _ = run("shop.example", "hello/1", BOTH)
    first = next(s for s in for_the_lab(arrows(directory)[0])["steps"] if s["kind"] == "arrow")
    assert first["detail"] == "for shop.example \u00b7 hello/1 \u00b7 TLS 1.3 \u00b7 a key of x25519"
    fields = first["record"]["attributes"]
    assert (fields["sni"], fields["alpn"], fields["key_share"]) == ("shop.example", "hello/1", "x25519")


def test_a_run_that_said_nothing_still_has_a_report(tmp_path):
    page = write_report(
        [{"program": "server", "event": "lab.text", "text": "no such image"}], "TLS::nothing", tmp_path, "1.3"
    )
    assert page.exists()
    assert json.dumps("not connected") in page.read_text()


STORY = (
    "cert.check",
    "cert.issuer",
    "cert.checked",
    "cert.unfit",
    "cert.unchecked",
    "tls.sni",
    "tls.choice",
    "tls.no_alpn",
    "tls.psk",
    "lab.psk",
    "lab.reconnect",
    "lab.ticket_key",
    "lab.forgot",
    "tls.session",
    "tls.connected",
    "app.request",
    "app.answer",
    "lab.failed",
)


def runs():
    for client, server in (("1.3,1.2", "1.3,1.2"), ("1.3,1.2", "1.2"), ("1.3", "1.2"), ("1.2", "1.3")):
        yield pytest.param({"tls": client, "server_tls": server}, id=f"{client}-to-{server}")
    for tls in ("1.3", "1.2"):
        yield pytest.param({"tls": tls}, id=tls)
        yield pytest.param({"tls": tls, "sni": "other.example"}, id=f"{tls}-unknown-name")
        yield pytest.param({"tls": tls, "alpn": "hello/9"}, id=f"{tls}-no-protocol")
        yield pytest.param({"tls": tls, "alpn": "none"}, id=f"{tls}-no-alpn")
        yield pytest.param({"tls": tls, "alpn": "none", "no_alpn": "refuse"}, id=f"{tls}-no-alpn-refused")
        yield pytest.param({"tls": tls, "server_groups": "secp256r1"}, id=f"{tls}-other-group")
        yield pytest.param({"tls": tls, "ciphers": "aes128", "server_ciphers": "chacha20"}, id=f"{tls}-no-cipher")
        yield pytest.param({"tls": tls, "groups": "secp256r1", "server_groups": "secp384r1"}, id=f"{tls}-no-group")
        for resume in ("yes", "lost", "id", "id-lost"):
            choices = {"tls": tls, "resume": resume, "client_auth": "required", "client_cert": "good"}
            yield pytest.param(choices, id=f"{tls}-ticket-{resume}")
        yield pytest.param({"tls": tls, "sni": "none"}, id=f"{tls}-no-sni")
        for psk in ("same", "other-key", "unknown"):
            yield pytest.param({"tls": tls, "psk": psk}, id=f"{tls}-key-{psk}")
        for resume in ("yes", "lost", "id", "id-lost"):
            yield pytest.param({"tls": tls, "psk": "same", "resume": resume}, id=f"{tls}-key-ticket-{resume}")
        for early in ("yes", "refused", "replayed", "once", "late"):
            yield pytest.param({"tls": tls, "resume": "yes", "early": early}, id=f"{tls}-early-{early}")
        yield pytest.param({"tls": tls, "resume": "lost", "early": "yes"}, id=f"{tls}-early-lost")
        yield pytest.param({"tls": tls, "trusts": "intermediate"}, id=f"{tls}-trusts-intermediate")
        for checks in ("no-name", "nothing"):
            yield pytest.param({"tls": tls, "checks": checks, "broken": "wrong-name"}, id=f"{tls}-checks-{checks}")
        for auth in ("optional", "required"):
            for own in ("", *CLIENT):
                choices = {"tls": tls, "client_auth": auth, "client_cert": own}
                yield pytest.param(choices, id=f"{tls}-{auth}-{own or 'none'}")
        yield pytest.param({"tls": tls, "key": "p384", "groups": "secp256r1"}, id=f"{tls}-other-curve")
        for choices in (
            {"ca_usage": "other"},
            {"key_usage": "encipher"},
            {"broken": "revoked", "lists": "new"},
            {"lists": "old"},
            {"lists": "new"},
            {"usage": "any", "key_usage": "both"},
            {"usage": "none", "root_until": "2020-01-01"},
            {"client_auth": "required", "client_cert": "good", "client_key_usage": "encipher"},
        ):
            yield pytest.param({"tls": tls} | choices, id=f"{tls}-{'-'.join(choices.values())}")
        for names in ("both", "wildcard"):
            yield pytest.param({"tls": tls, "key": "rsa2048", "names": names}, id=f"{tls}-{names}")
        for broken in BROKEN:
            yield pytest.param({"tls": tls, "broken": broken}, id=f"{tls}-{broken}")


@pytest.mark.parametrize("choices", list(runs()))
def test_every_step_of_the_story_is_explained(choices):
    """VIS-2: each message, decision and check says what it does, and why."""
    directory, _ = run(**choices)
    model, drawn = arrows(directory)
    notes = [s for s in model["steps"] if s["kind"] == "note" and s["record"]["attributes"].get("event") in STORY]
    assert drawn and notes
    plain = [s for s in for_the_lab(model)["steps"] if "message" in s["record"]["attributes"]]
    assert plain and not [s["detail"] for s in plain if re.search(r"=|_by_|True|False|None|\\{|CN", s["detail"])]
    for step in drawn + notes:
        about = step["about"]
        assert about and about["text"], step["label"]
        text = " ".join(about["text"])
        assert "None" not in text and "One side tells the other" not in text, text
        for link in about["links"]:
            assert link["url"].startswith("https://www.rfc-editor.org/rfc/rfc")
    if choices["tls"] == "1.2":
        linked = {link["title"] for step in drawn for link in step["about"]["links"]}
        # Only TLS 1.3's RFC says what its servers do with a client that is older.
        older = {"RFC 8446, 4.1.3: Server Hello", "RFC 8446, D.2: Negotiating with an Older Client"}
        assert not any(title.startswith("RFC 8446") for title in linked - older), linked


MUTUAL = {"client_auth": "required", "client_cert": "good"}


@pytest.mark.parametrize(
    "choices, label, says, link",
    [
        ({"key": "p384", "groups": "secp256r1"}, "certificate's curve not taken", "the server's certificate is on a curve",
         "RFC 8422, 5.3"),
        (MUTUAL | {"server_groups": "secp384r1"}, "certificate's curve not taken", "the client's certificate is on a curve",
         "RFC 8422, 5.6"),
        ({"broken": "wrong-usage-sent"}, "certificate not fit for this", "in its extended key usage", "RFC 5280, 4.2.1.12"),
    ],
    ids=["server-curve", "client-curve", "usage"],
)  # fmt: skip
def test_a_certificate_refused_after_the_rest_is_explained_by_its_own_reason(choices, label, says, link):
    model = for_the_lab(arrows(run(tls="1.2", **choices)[0])[0])
    (step,) = [s for s in model["steps"] if s["record"]["attributes"].get("event") == "cert.unfit"]
    text = " ".join(step["about"]["text"])
    assert step["label"] == label and says in text
    assert ("curve" in text) != ("extended key usage" in text)
    assert [found["title"].partition(":")[0] for found in step["about"]["links"]] == [link]


def test_the_checks_are_shown_from_the_start():
    """VIS-3: the check that failed is in the diagram, before its alert."""
    directory, _ = run("api.example", BOTH, BOTH, "1.3", broken="bad-signature")
    page = (directory / "handshake.html").read_text()
    model = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))
    shown = [(s["label"], s["detail"], s["style"]) for s in model["steps"] if s["group"] == ""]
    labels = [label for label, _, _ in shown]
    failed = ("who issued api.example?", "Lab Intermediate (sent): bad signature", "rejected")
    assert failed in shown
    assert labels.index("api.example refused") < labels.index("Alert unknown_ca")
    assert "who issued api.example?" in page
    assert [p["role"] for p in model["participants"]] == ["TLS client", "TLS server"]
    assert "This page shows secrets on purpose" in page  # SEC-2


def test_a_missing_intermediate_is_not_called_a_bad_signature():
    directory, _ = run(broken="missing-intermediate")
    model = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))
    (refused,) = [s for s in model["steps"] if s["label"] == "api.example refused"]
    assert refused["detail"] == "It isn't linked to a root that is trusted" and refused["style"] == "rejected"
    assert "correctly signed" not in " ".join(str(s["detail"]) for s in model["steps"])


@pytest.mark.parametrize("fresh", ["", "none"])
def test_what_is_in_the_clear_after_the_hellos_is_not_said_to_be_encrypted(fresh):
    directory, _ = run(psk="same", fresh=fresh)
    _, drawn = arrows(directory)
    said = {s["label"]: " ".join(s["about"]["text"]) for s in drawn if s.get("about")}
    assert "rest of the handshake is encrypted" in said["ServerHello"]
    assert "it isn't encrypted" in said["ChangeCipherSpec"]
    in_the_clear = [s["label"] for s in drawn if "encrypted=True" not in str(s["detail"])]
    assert set(in_the_clear) == {"ClientHello", "ServerHello", "ChangeCipherSpec"}


def test_an_alert_the_client_cannot_read_says_so():
    directory, _ = run(client_auth="required", client_cert="expired")
    _, drawn = arrows(directory)
    refused = next(s for s in drawn if s["label"] == "Alert certificate_expired")
    assert refused["source"] == "server" and "read_by_client=False" in refused["detail"]
    assert "The client never learns this" in " ".join(refused["about"]["text"])


@pytest.mark.parametrize("checks, said, not_said", [
    ("", "It also names api.example", "nobody has checked"),
    ("no-name", "Whether it names the right host, nobody has checked", "It also names"),
])  # fmt: skip
def test_the_name_is_said_to_be_checked_only_if_it_was(checks, said, not_said):
    directory, _ = run(checks=checks)
    model, _ = arrows(directory)
    text = " ".join(" ".join(s["about"]["text"]) for s in model["steps"] if s.get("about"))
    assert said in text and not_said not in text


@each_version
@pytest.mark.parametrize("checks, label", [("no-name", "name not checked"), ("nothing", "certificate not checked")])
def test_a_check_left_out_shows_whose_certificate_it_was(tls, checks, label):
    directory, _ = run(tls=tls, checks=checks, broken="wrong-name", client_auth="required", client_cert="good")
    model = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))
    assert (label, "it is for wrong.example", "rejected") in [
        (s["label"], s["detail"], s["style"]) for s in model["steps"]
    ]


@each_version
def test_a_server_that_forgets_the_client_is_explained(tls):
    directory, _ = run(tls=tls, resume="yes", client_auth="required", client_cert="good")
    model, _ = arrows(directory)
    done = [
        s
        for s in model["steps"]
        if s["record"]["attributes"].get("event") == "tls.connected" and s["source"] == "server"
    ]
    said = ["no longer knows which client" in " ".join(s["about"]["text"]) for s in done]
    assert said == [False, tls == "1.3"]
    shown = [s["label"] for s in for_the_lab(model)["steps"] if s["group"] == ""]
    assert shown.count("connects again") == 1


@each_version
def test_the_answer_is_told_as_sent_by_the_server_and_read_by_the_client(tls):
    directory, _ = run(tls=tls)
    model = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))
    told = {s["source"]: " ".join(s["about"]["text"]) for s in model["steps"] if s["label"] == "answer"}
    assert set(told) == {"client", "server"}
    assert told["server"].startswith("The server has sent its answer")
    assert told["client"].startswith("The client has decrypted the answer")


class Loads(HTMLParser):
    """Collects what a page would fetch: all but links, which wait for a click."""

    def __init__(self):
        super().__init__()
        self.found = []

    def handle_starttag(self, tag, attrs):
        loading = {"src", "srcset", "data", "poster", "background"} | ({"href"} if tag != "a" else set())
        self.found += [(tag, value) for name, value in attrs if name in loading and not value.startswith("#")]


def test_the_page_is_one_file_that_loads_nothing():
    """VIS-4: it can be sent to someone, and opens without the lab or a network."""
    directory, _ = run()
    page = (directory / "handshake.html").read_text()
    loads = Loads()
    loads.feed(page)
    assert loads.found == []
    style = "".join(re.findall(r"<style>(.*?)</style>", page, re.DOTALL))
    script = "".join(re.findall(r"<script>(.*?)</script>", page, re.DOTALL))
    assert style and script
    assert "@import" not in style and "url(" not in style
    assert not re.search(r"\b(fetch|import|XMLHttpRequest|WebSocket|EventSource|sendBeacon|Image)\s*\(", script)
