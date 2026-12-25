"""Someone with the key of a CA (LES-14), who makes a certificate for the server's host and stands in between."""

import json
import subprocess

import pytest
import run as runner
from compare import facts, failures, worked
from conftest import each_version, find, run
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from messages import messages
from report import for_the_lab, sequence
from scenario import checked

MIDDLE, ROOT = {"stolen_ca": "intermediate"}, {"stolen_ca": "root"}
REVOKED = {"broken": "revoked-intermediate", "lists": "new"}
ORDER, GOOD_FOR = "Orders the server did", "What the leaked key was good for"
READ = "reading and changing the request and the answer"
each_ca = pytest.mark.parametrize("choices", [MIDDLE, ROOT], ids=["intermediate", "root"])


def certificates(path):
    return x509.load_pem_x509_certificates(path.read_bytes())


def drawn(directory):
    return for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))


def said(directory, source, label):
    return [" ".join(s["about"]["text"]) for s in drawn(directory)["steps"]
            if (s["source"], s["label"]) == (source, label)]  # fmt: skip


@each_version
@each_ca
@pytest.mark.parametrize("more", [{}, {"key": "rsa2048", "ca_key": "rsa2048"}, {"ca_key": "p384", "intermediates": "2"}], ids=str)  # fmt: skip
def test_the_client_checks_everything_and_the_attacker_reads_and_changes_it(tls, choices, more):
    _, timeline = run(tls=tls, lists="new", **choices, **more)
    assert worked(timeline) and not failures(timeline)
    assert {e["result"] for e in find(timeline, "cert.check", "client")} == {"good"}
    assert facts(timeline)[GOOD_FOR] == READ and facts(timeline)[ORDER] == "1, which the client never gave"
    assert [[e["text"] for e in find(timeline, "app.request", p)] for p in ("client", "server")] == [["hello?"], ["order!"]]  # fmt: skip


@each_ca
@pytest.mark.parametrize("more", [{}, {"names": "both"}, {"key": "rsa2048"}, {"names": "subject"}], ids=str)
def test_the_certificate_says_the_same_and_has_another_key_number_and_signature(choices, more):
    directory, timeline = run(**choices, **more)
    made, *above = certificates(directory / "leaked" / "made.crt")
    real, *chain = certificates(directory / "certs" / "api.example.crt")
    issuer = certificates(directory / "certs" / "stolen-ca.crt")[0]
    for what in ("subject", "extensions", "not_valid_before_utc", "not_valid_after_utc"):
        assert list(getattr(made, what)) == list(getattr(real, what)) if what == "extensions" else getattr(made, what) == getattr(real, what)  # fmt: skip
    made.verify_directly_issued_by(issuer)
    assert made.public_key() != real.public_key() and made.serial_number != real.serial_number
    assert type(made.public_key()) is type(real.public_key())
    assert above == (chain if choices is MIDDLE else [])
    key = load_pem_private_key((directory / "leaked" / "made.key").read_bytes(), None)
    assert key.public_key() == made.public_key()
    # The numbers that it tells are the certificates' own.
    (told,) = find(timeline, "lab.forged", "attacker")
    assert [int(told[n].replace(":", ""), 16) for n in ("number", "real")] == [made.serial_number, real.serial_number]


@each_ca
def test_the_attacker_is_given_the_ca_s_key_and_nothing_of_the_server_s(monkeypatch, choices):
    calls = []

    def noted(real):
        def note(command, *args, **kwargs):
            calls.append((command, kwargs.get("input")))
            return real(command, *args, **kwargs)

        return note

    for name in ("run", "Popen"):
        monkeypatch.setattr(runner.subprocess, name, noted(getattr(subprocess, name)))
    directory, _ = run(**choices)
    ((forger, given),) = [c for c in calls if "/lab/forger.py" in c[0] and c[1]]
    assert forger[: len(runner.closed("none"))] == runner.closed("none") and "--volume" not in forger
    given, certs = json.loads(given), directory / "certs"
    assert set(given) == {"issuers", "key", "shown"} and "PRIVATE" not in given["issuers"] + given["shown"]
    signer = load_pem_private_key(given["key"].encode(), None).public_key()
    names = {"intermediate": "CN=Lab Intermediate", "root": "CN=Lab Root"}
    ca = x509.load_pem_x509_certificate(given["issuers"].encode())
    assert signer == ca.public_key() and ca.subject.rfc4514_string() == names[choices["stolen_ca"]]
    (between,) = {tuple(command) for command, _ in calls if "lab-between" in command}
    volumes = [between[i + 1] for i, part in enumerate(between) if part == "--volume"]
    assert volumes == [f"{directory / 'leaked'}:/certs:ro,Z"]
    assert {p.name for p in (directory / "leaked").iterdir()} == {"made.crt", "made.key"}
    server_s = (certs / "api.example.key").read_text()
    assert server_s != (directory / "leaked" / "made.key").read_text() and server_s != given["key"]


@pytest.mark.parametrize("lists", ["", "new"])
def test_to_revoke_the_server_s_certificate_does_not_help(lists):
    _, timeline = run(broken="revoked", lists=lists, **MIDDLE)
    assert worked(timeline) and facts(timeline)[GOOD_FOR] == READ
    # Nobody overlooked a revoked certificate: the client was shown another one.
    assert not find(timeline, "cert.unchecked", "client")


@each_version
@pytest.mark.parametrize("choices", [{}, MIDDLE], ids=["the real server", "the attacker"])
def test_a_client_with_the_root_s_list_refuses_all_under_the_intermediate(tls, choices):
    directory, timeline = run(tls=tls, **REVOKED, **choices)
    assert not worked(timeline)
    assert facts(timeline)["The alerts that ended it"].startswith("certificate_revoked, from the client")
    assert facts(timeline)["What caused them"].startswith("Lab Intermediate: revoked")
    found = [(e["subject"], e["result"]) for e in find(timeline, "cert.check", "client") if e["check"] == "revocation"]
    assert ("CN=Lab Intermediate", "revoked") in found and ("CN=api.example", "good") in found
    if choices:
        assert facts(timeline)[GOOD_FOR] == "nothing" and not messages(timeline, "server")
    by_root, by_middle = x509.load_pem_x509_crl((directory / "certs" / "ca.crl").read_bytes()), certificates(
        directory / "certs" / "api.example.crt")[1]  # fmt: skip
    assert by_root.issuer.rfc4514_string() == "CN=Lab Root"
    assert [entry.serial_number for entry in by_root] == [by_middle.serial_number]


@pytest.mark.parametrize("intermediates", ["1", "2"])
def test_without_the_list_nobody_notices_that_the_intermediate_is_revoked(intermediates):
    directory, timeline = run(broken="revoked-intermediate", intermediates=intermediates)
    (missed,) = find(timeline, "cert.unchecked", "client")
    assert worked(timeline) and (missed["skipped"], missed["subject"]) == ("revocation", "CN=Lab Intermediate")
    assert "CN=Lab Intermediate was revoked" in said(directory, "client", "a revoked certificate, not noticed")[0]


def test_what_the_root_signs_needs_no_intermediate():
    _, timeline = run(broken="revoked-intermediate", **ROOT)
    assert worked(timeline) and not find(timeline, "cert.unchecked", "client")


@each_version
def test_a_client_that_no_longer_trusts_the_root_refuses_them(tls):
    _, timeline = run(tls=tls, broken="untrusted-root", **ROOT)
    assert not worked(timeline) and facts(timeline)[GOOD_FOR] == "nothing"
    assert facts(timeline)["The alerts that ended it"].startswith("unknown_ca, from the client")


@each_version
@each_ca
def test_the_diagram_says_whose_key_they_have_and_what_helps(tls, choices):
    directory, _ = run(tls=tls, **choices)
    model, whose = drawn(directory), choices["stolen_ca"]
    assert [p["id"] for p in model["participants"]] == ["client", "attacker", "server"]
    assert model["participants"][1]["role"] == "in between, with a CA's key"
    texts = " ".join(" ".join(s["about"]["text"]) for s in model["steps"] if s.get("about"))
    for wrong in ("device-1", "pre-shared", "None", "the stolen key. What", "have the same one"):
        assert wrong not in texts
    assert "The server has lost nothing" in said(directory, "attacker", f"gets the {whose}'s key")[0]
    assert (
        "another one" in (client := said(directory, "client", "handshake done")[0]) and "it is the attacker" in client
    )
    assert ("revoke the intermediate" in client, "stop trusting this root" in client) == (choices is MIDDLE, choices is ROOT)  # fmt: skip
    assert "a second certificate in its name" in said(directory, "server", "handshake done")[0]


@pytest.mark.parametrize("choices, why", [
    (MIDDLE | {"intermediates": "0"}, "no intermediate whose key"),
    ({"broken": "revoked-intermediate", "intermediates": "0"}, "no intermediate to revoke"),
    ({"broken": "revoked-intermediate", "trusts": "intermediate"}, "trusts the intermediate itself"),
    *((ROOT | other, "a CA's stolen key") for other in (
        {"psk": "same"}, {"resume": "yes"}, {"tls": "1.3,1.2", "path": "older"}, {"stolen": "between"}, {"stolen": "later"},
        {"client_auth": "required", "client_cert": "good", "stolen_client": "posing"})),
], ids=str)  # fmt: skip
def test_what_does_not_go_together_is_refused_with_a_reason(choices, why):
    with pytest.raises(ValueError, match=why):
        checked(choices)
