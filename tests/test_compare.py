"""What two runs are compared by (VIS-6)."""

import pytest
from compare import NOT_REACHED, differences, facts, read
from conftest import run

TRIPS, READABLE = "Round trips before the client's request", "What anyone on the path can read"


@pytest.mark.parametrize(
    "choices, trips",
    [({}, "1"), ({"tls": "1.2"}, "2"), ({"server_groups": "secp256r1"}, "2"),
     ({"client_auth": "required", "client_cert": "good"}, "1"), ({"alpn": "hello/9"}, NOT_REACHED),
     ({"broken": "expired"}, NOT_REACHED)],
    ids=str,
)  # fmt: skip
def test_the_round_trips_are_counted(choices, trips):
    assert facts(run(**choices)[1])[TRIPS] == trips


def test_tls_1_2_beside_1_3():
    older, newer = run(tls="1.2")[0], run()[0]
    chosen, came = differences(older, newer)
    assert chosen == [("TLS versions it offers", "TLS 1.2 only", "TLS 1.3 only")]
    rows = {name: (a, b) for name, a, b in came}
    assert rows["The outcome"] == ("the client got its answer",) * 2
    assert rows["The alerts that ended it"] == ("none", "none")
    assert "Certificate" in rows[READABLE][0].split(", ")
    assert rows[READABLE][1] == "ClientHello, ServerHello, ChangeCipherSpec"
    assert rows["Application protocol"] == ("hello/2", "hello/2")


def test_a_failure_beside_a_success():
    good, bad = run(tls="1.2")[0], run(tls="1.2", broken="expired")[0]
    chosen, came = differences(good, bad)
    assert chosen == [("Mistake", "none", "the server's certificate has expired")]
    rows = {name: b for name, _, b in came}
    assert rows["The outcome"].startswith("it failed: ")
    assert rows["The alerts that ended it"] == "certificate_expired, from the client"
    assert rows["Application protocol"] == NOT_REACHED


def test_a_run_is_read_as_it_was_kept():
    directory, timeline = run("shop.example")
    setup, came = read(directory)
    assert setup["sni"] == "shop.example" and came == facts(timeline)
    assert differences(directory, directory)[0] == []


def test_the_handshake_bytes_are_those_sent():
    _, timeline = run(key="rsa3072", ca_key="rsa3072")
    _, small = run()
    sizes = [int(facts(t)["Bytes of handshake messages"].split()[4]) for t in (timeline, small)]
    assert sizes[0] > sizes[1] + 1000  # RSA keys and signatures are larger
