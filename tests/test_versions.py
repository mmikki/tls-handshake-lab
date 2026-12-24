"""How the two sides agree on a version of TLS, or don't (CFG-4, CFG-5)."""

import pytest
from conftest import find, run
from messages import messages
from report import for_the_lab, sequence
from scenario import CHOICES, agreed, checked, load

EITHER = "1.3,1.2"


def told(directory):
    """Each step's label, and its detail and explanation."""
    steps = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["steps"]
    return [(s["label"], s["detail"], " ".join((s.get("about") or {"text": ""})["text"])) for s in steps]


def explained(directory, label):
    return next(text for name, _, text in told(directory) if name == label)


def hello(timeline, name):
    return next(m["fields"] for m in messages(timeline, "client") if m["message"] == name)


@pytest.mark.parametrize("server", CHOICES["server_tls"].options)
@pytest.mark.parametrize("client", CHOICES["tls"].options)
def test_they_speak_the_newest_version_that_both_have(client, server):
    _, timeline = run(tls=client, server_tls=server)
    expected = agreed(checked({"tls": client, "server_tls": server}))
    assert expected == (
        "1.3" if "1.3" in client and "1.3" in server else "1.2" if "1.2" in client and "1.2" in server else None
    )
    assert hello(timeline, "ClientHello")["versions"] == ", ".join(f"TLS {v}" for v in client.split(","))
    spoken = {e["version"] for side in ("client", "server") for e in find(timeline, "tls.connected", side)}
    assert spoken == ({f"TLSv{expected}"} if expected else set())


@pytest.mark.parametrize(
    "client, server, marked",
    [("1.2", EITHER, True), ("1.2", "1.2", False), (EITHER, "1.2", False), (EITHER, EITHER, False)],
)
def test_a_server_marks_that_it_could_do_better(client, server, marked):
    """RFC 8446, 4.1.3. The mark is there only if the client didn't offer TLS 1.3, so the client never minds it."""
    directory, timeline = run(tls=client, server_tls=server)
    answer = hello(timeline, "ServerHello")
    assert answer.get("downgrade") == ("DOWNGRD, 1" if marked else None)
    assert answer["random"].endswith(b"DOWNGRD\x01".hex()) == marked
    text = explained(directory, "ServerHello")
    assert ("This server has TLS 1.3 too" in text) == marked
    assert ("would rather have spoken TLS 1.3" in text) == ((client, server) == (EITHER, "1.2"))


@pytest.mark.parametrize(
    "client, says", [("1.3", "only TLS 1.3"), ("1.2", "only TLS 1.2"), (EITHER, "TLS 1.3 and TLS 1.2")]
)
@pytest.mark.parametrize("server", ["1.3", "1.2"])
def test_the_client_hello_says_what_the_client_offers_whatever_comes_of_it(client, server, says):
    directory, timeline = run(tls=client, server_tls=server)
    text = explained(directory, "ClientHello")
    assert says in text
    assert ("is a guess" in text) == ("key_share" in hello(timeline, "ClientHello"))


@pytest.mark.parametrize(
    "client, server, alert, says",
    [
        ("1.2", "1.3", "protocol_version", "no version of TLS"),
        ("1.3", "1.2", "handshake_failure", "Here it is the version of TLS"),
    ],
)
def test_no_version_in_common_is_told_as_that(client, server, alert, says):
    directory, _ = run(tls=client, server_tls=server)
    assert says in explained(directory, f"Alert {alert}")


def test_a_failure_for_another_reason_isn_t_put_down_to_the_version():
    directory, _ = run(ciphers="aes128", server_ciphers="chacha20")
    assert "the version of TLS" not in explained(directory, "Alert handshake_failure")


@pytest.mark.parametrize("resume", ["yes", "id"])
def test_the_next_connection_offers_only_the_version_of_the_session(resume):
    """Mbed TLS's client does so, and RFC 8446 (D.1) says that it should."""
    _, timeline = run(tls=EITHER, server_tls="1.2", resume=resume)
    found = [m["fields"] for m in messages(timeline, "client")]
    assert [f["versions"] for f in found if "versions" in f] == ["TLS 1.3, TLS 1.2", "TLS 1.2"]
    assert [f["resumed"] for f in found if "resumed" in f] == [True]


def test_an_id_that_the_client_made_up_isn_t_told_as_a_lost_session():
    directory, _ = run(tls=EITHER, server_tls="1.2", resume="id-lost")
    asked = [
        (detail, "there was no session before" in text)
        for label, detail, text in told(directory)
        if label == "a session by this ID?"
    ]
    assert asked == [("none: the client made it up", True), ("it knows none", False)]


def test_a_file_from_before_the_server_had_its_own_versions_means_the_same():
    for version in ("1.3", "1.2"):
        old = f'{{"kind": "tls-handshake-lab setup", "version": 1, "setup": {{"tls": "{version}"}}}}'
        assert agreed(load(old.encode())) == version
