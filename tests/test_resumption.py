"""A second connection with the ticket of the first (CFG-9, LES-7)."""

import pytest
from compare import facts
from conftest import each_version, find, run
from messages import messages

CERTIFICATES = {"Certificate", "CertificateVerify", "ServerKeyExchange", "CertificateRequest", "ClientKeyExchange"}


def connection(timeline, number, way="sent"):
    """The messages of one connection, by who sent them."""
    return {p: [m for m in messages(timeline, p) if m["connection"] == number and m["way"] == way]
            for p in ("client", "server")}  # fmt: skip


def names(told):
    return {m["message"] for side in told.values() for m in side}


def fields(told, program, message):
    return next(m["fields"] for m in told[program] if m["message"] == message)


def masters(timeline):
    return [e["secret"] for e in find(timeline, "tls.secret", "client") if e["name"] == "CLIENT_RANDOM"]


@each_version
def test_a_ticket_spares_the_certificates(tls):
    _, timeline = run(tls=tls, resume="yes")
    first, second = connection(timeline, 1), connection(timeline, 2)
    assert "Certificate" in names(first) and not CERTIFICATES & names(second)
    assert "ticket" not in fields(first, "client", "ClientHello")
    assert "resumed" not in fields(first, "server", "ServerHello")
    given = fields(first, "server", "NewSessionTicket")
    assert given["lifetime"] == "3600 s"
    assert fields(second, "client", "ClientHello")["ticket"] == given["ticket"]
    assert fields(second, "server", "ServerHello")["resumed"] is True
    assert len(find(timeline, "app.answer", "client")) == 2 and len(find(timeline, "lab.done", "client")) == 1
    assert len(find(timeline, "cert.checked", "client")) == 3  # the first connection's
    # The other side read all of it, on both connections.
    for number in (1, 2):
        sent, got = connection(timeline, number), connection(timeline, number, "received")
        assert [m["bytes"] for m in got["client"]] == [m["bytes"] for m in sent["server"]][: len(got["client"])]
        assert [m["bytes"] for m in got["server"]] == [m["bytes"] for m in sent["client"]][: len(got["server"])]


@each_version
def test_a_ticket_that_cannot_be_opened_costs_only_time(tls):
    _, timeline = run(tls=tls, resume="lost")
    second = connection(timeline, 2)
    assert fields(second, "client", "ClientHello")["ticket"]
    assert fields(second, "server", "ServerHello")["resumed"] is False
    assert "Certificate" in names(second)
    assert len(find(timeline, "cert.checked", "client")) == 6
    assert len(find(timeline, "app.answer", "client")) == 2


@each_version
def test_without_the_choice_there_is_one_connection_and_no_ticket(tls):
    _, timeline = run(tls=tls)
    assert not find(timeline, "lab.reconnect", "client")
    assert "NewSessionTicket" not in names(connection(timeline, 1))


def test_only_tls_1_3_exchanges_fresh_keys_when_it_resumes():
    """What the explanations say of forward secrecy."""
    _, old = run(tls="1.2", resume="yes")
    assert len(masters(old)) == 2 and len(set(masters(old))) == 1
    _, new = run(resume="yes")
    second = connection(new, 2)
    assert fields(second, "server", "ServerHello")["key_share"] == "x25519"


def test_only_tls_1_3_hides_the_ticket_it_gives():
    for tls, hidden in (("1.2", False), ("1.3", True)):
        _, timeline = run(tls=tls, resume="yes")
        given = next(m for m in connection(timeline, 1)["server"] if m["message"] == "NewSessionTicket")
        assert given["encrypted"] == hidden


@each_version
def test_what_the_server_knows_of_the_client_after_a_ticket(tls):
    """Mbed TLS 4.1.2 leaves the client's certificate out of a TLS 1.3 ticket.
    If this fails after an update, docs/what-mbedtls-shows.md needs one too."""
    _, timeline = run(tls=tls, resume="yes", client_auth="required", client_cert="good")
    known = ["CN=device-1" in e["text"] for e in find(timeline, "app.answer", "client")]
    assert known == [True, tls == "1.2"]


@each_version
def test_a_check_left_out_is_not_made_up_for(tls):
    _, timeline = run(tls=tls, resume="yes", broken="wrong-name", checks="no-name")
    assert len(find(timeline, "app.answer", "client")) == 2
    assert len(find(timeline, "cert.unchecked", "client")) == 1  # said once, and the ticket carries it on


@each_version
def test_a_failed_handshake_is_not_tried_again(tls):
    _, timeline = run(tls=tls, resume="yes", broken="expired")
    assert not find(timeline, "lab.reconnect", "client") and not find(timeline, "lab.reconnect", "server")


@each_version
@pytest.mark.parametrize("resume, checked", [("", "3"), ("yes", "0"), ("lost", "3")])
def test_the_comparison_counts_the_second_connection(tls, resume, checked):
    timeline = run(tls=tls, resume=resume)[1]
    came = facts(timeline)
    told = connection(timeline, 2 if resume else 1)
    size = {
        p: sum(len(m["bytes"]) for m in told[p] if m["message"].split()[0] not in ("ApplicationData", "Alert"))
        for p in told
    }
    assert came["Bytes of handshake messages"] == f"{size['client']} from the client, {size['server']} from the server"
    assert came["Certificates the client checked"] == checked
    assert came["The outcome"] == "the client got its answer"
    trips = {"1.3": "1", "1.2": "1" if resume == "yes" else "2"}[tls]
    assert came["Round trips before the client's request"] == trips


def test_a_retry_with_a_ticket_still_resumes():
    _, timeline = run(resume="yes", server_groups="secp256r1")
    second = connection(timeline, 2)
    assert "HelloRetryRequest" in names(second)
    assert fields(second, "server", "ServerHello")["resumed"] is True
    assert "Certificate" not in names(second)
