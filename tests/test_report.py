"""The sequence diagram of a run (VIS-1): what was sent, once each, in the
order it happened."""

import json

import pytest
from conftest import BOTH, each_version
from messages import messages
from report import sequence, write_report
from run import run


def arrows(directory):
    model = sequence.build(directory / "run.db", "TLS", None, directory)
    return model, [s for s in model["steps"] if s["kind"] == "arrow"]


@each_version
@pytest.mark.parametrize("broken", [None, "bad-signature"])
def test_every_message_sent_is_one_arrow_in_order(tls, broken):
    directory, timeline = run("api.example", BOTH, BOTH, tls, broken)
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
    assert "ClientHello" in page and "<script src" not in page  # one file, on its own (VIS-4)


def test_an_alert_the_server_cannot_read_says_so():
    directory, _ = run("api.example", BOTH, BOTH, "1.3", "bad-signature")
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


def test_a_run_that_said_nothing_still_has_a_report(tmp_path):
    page = write_report([{"program": "server", "event": "lab.text", "text": "no such image"}], "TLS::nothing", tmp_path)
    assert page.exists()
    assert json.dumps("failed") in page.read_text()
