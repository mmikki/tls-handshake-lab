"""Revoked certificates (LES-11): the client notices one only with its CA's
list, and what it is told is what the list says, as another library reads it."""

import re
from itertools import pairwise

import pytest
from causes import causes
from conftest import each_version, find, run
from cryptography import x509
from messages import messages
from report import for_the_lab, sequence

LEAF, MIDDLE, UPPER = "CN=api.example", "CN=Lab Intermediate", "CN=Lab Upper Intermediate"


def checks(timeline):
    return [(e["subject"], e["result"]) for e in find(timeline, "cert.check", "client") if e["check"] == "revocation"]


def alert(timeline):
    return next(m for m in messages(timeline, "client") if m["way"] == "sent" and m["message"].startswith("Alert"))


def lists(directory):
    """The CAs' lists that the client was given, by the CA's name."""
    parts = re.findall(rb"-----BEGIN.*?END X509 CRL-----\n", (directory / "certs" / "ca.crl").read_bytes(), re.DOTALL)
    return {crl.issuer.rfc4514_string(): crl for crl in map(x509.load_pem_x509_crl, parts)}


def chain(directory):
    found = x509.load_pem_x509_certificates((directory / "certs" / "api.example.crt").read_bytes())
    return found + x509.load_pem_x509_certificates((directory / "certs" / "ca.crt").read_bytes())


def steps(directory):
    return for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["steps"]


@each_version
def test_a_client_with_the_list_refuses_a_revoked_certificate(tls):
    _, timeline = run(tls=tls, broken="revoked", lists="new")
    assert checks(timeline) == [(MIDDLE, "good"), (LEAF, "revoked")]
    assert [e["flags"] for e in find(timeline, "cert.checked", "client")] == [0, 0, 0x02]
    # Nothing else is wrong with it.
    assert [e["check"] for e in find(timeline, "cert.check", "client") if e["result"] != "good"] == ["revocation"]
    sent = alert(timeline)
    assert sent["message"] == "Alert certificate_revoked"
    assert causes(timeline)["client", sent["t"]] == "api.example: revoked"
    assert not find(timeline, "tls.connected", "client") and not find(timeline, "cert.unchecked", "client")


@each_version
def test_a_client_without_a_list_does_not_notice_and_the_page_says_so(tls):
    directory, timeline = run(tls=tls, broken="revoked")
    assert not checks(timeline) and not (directory / "certs" / "ca.crl").exists()
    assert [e["flags"] for e in find(timeline, "cert.checked", "client")] == [0, 0, 0]
    assert find(timeline, "app.answer", "client")
    assert [e["skipped"] for e in find(timeline, "cert.unchecked", "client")] == ["revocation"]
    drawn = steps(directory)
    labels = [s["label"] for s in drawn]
    at = labels.index("a revoked certificate, not noticed")
    assert labels[at - 1] == "api.example accepted" and drawn[at]["style"] == "rejected"
    assert "Only the lab knows" in " ".join(drawn[at]["about"]["text"])


@pytest.mark.parametrize("choices", [
    {"checks": "nothing"}, {"checks": "nothing", "lists": "new"}, {"valid_from": "2019-01-01", "valid_until": "2020-01-01"},
], ids=str)  # fmt: skip
def test_it_is_said_only_of_a_client_that_accepted_the_certificate_after_its_checks(choices):
    _, timeline = run(broken="revoked", **choices)
    assert "revocation" not in {e["skipped"] for e in find(timeline, "cert.unchecked", "client")}


@each_version
def test_a_list_that_has_run_out_makes_the_client_refuse_a_good_certificate(tls):
    directory, timeline = run(tls=tls, lists="old")
    assert checks(timeline) == [(MIDDLE, "list out of date"), (LEAF, "list out of date")]
    assert [e["flags"] for e in find(timeline, "cert.checked", "client")] == [0, 0x20, 0x20]
    sent = alert(timeline)
    assert sent["message"] == "Alert certificate_unknown"
    assert causes(timeline)["client", sent["t"]] == "Lab Intermediate: list out of date"
    text = " ".join(" ".join(s["about"]["text"]) for s in steps(directory) if s.get("about"))
    assert "the list that would say whether it was revoked has run out" in text


@each_version
def test_an_old_list_does_not_know_of_a_revocation_since(tls):
    directory, timeline = run(tls=tls, broken="revoked", lists="old")
    assert not any(len(crl) for crl in lists(directory).values())
    assert (
        checks(timeline)[-1] == (LEAF, "list out of date") and alert(timeline)["message"] == "Alert certificate_unknown"
    )


@each_version
def test_a_good_certificate_passes_with_new_lists(tls):
    _, timeline = run(tls=tls, lists="new")
    assert checks(timeline) == [(MIDDLE, "good"), (LEAF, "good")]
    assert find(timeline, "app.answer", "client")


@pytest.mark.parametrize("choices", [
    {}, {"intermediates": "0"}, {"intermediates": "2", "ca_key": "p384", "ca_usage": "sign"},
    {"ca_key": "rsa2048", "intermediate_subject": "My CA"},
], ids=str)  # fmt: skip
def test_the_lists_are_the_ca_s_own_and_say_what_is_told(choices):
    directory, timeline = run(broken="revoked", lists="new", **choices)
    found, certificates = lists(directory), chain(directory)
    assert len(found) == len(certificates) - 1
    for certificate, issuer in pairwise(certificates):
        crl = found[issuer.subject.rfc4514_string()]
        assert crl.is_signature_valid(issuer.public_key())
        entry = crl.get_revoked_certificate_by_serial_number(certificate.serial_number)
        assert (entry is not None) == (certificate is certificates[0])  # the server's own, and no CA's
        (told,) = [e for e in find(timeline, "cert.check", "client")
                   if (e["check"], e["subject"]) == ("revocation", certificate.subject.rfc4514_string())]  # fmt: skip
        number = told["wanted"].removeprefix("looks for the number ").replace(":", "")
        assert int(number, 16) == certificate.serial_number
        assert told["found"].startswith(f"the list of {issuer.subject.rfc4514_string()}, from ")
        assert told["result"] == ("good" if entry is None else "revoked")


def test_every_host_s_certificate_is_revoked():
    directory, _ = run(broken="revoked", lists="new")
    assert len(lists(directory)[MIDDLE]) == 2


@pytest.mark.parametrize("choices, expected", [
    ({"broken": "missing-intermediate"}, []),  # nobody's list can be asked for
    ({"broken": "untrusted-root"}, [(LEAF, "good")]),
    ({"broken": "bad-signature"}, [(MIDDLE, "good"), (LEAF, "good")]),
    ({"trusts": "intermediate"}, [(LEAF, "good")]),  # what is trusted itself isn't looked up
    ({"checks": "nothing"}, []),
    ({"psk": "same"}, []),
], ids=str)  # fmt: skip
def test_only_a_certificate_whose_issuer_was_found_is_looked_up(choices, expected):
    assert checks(run(lists="new", **choices)[1]) == expected


def test_a_second_connection_with_a_ticket_looks_at_no_list():
    _, timeline = run(lists="new", resume="yes")
    assert len(checks(timeline)) == 2 and len(find(timeline, "app.answer", "client")) == 2
