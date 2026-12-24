"""Each check of each certificate (TLS-6), against the certificates as another
library reads them."""

import pytest
from conftest import each_version, find, run
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from report import for_the_lab, sequence

LEAF, MIDDLE, ROOT, DEVICE = "CN=api.example", "CN=Lab Intermediate", "CN=Lab Root", "CN=device-1"
USES = {ExtendedKeyUsageOID.SERVER_AUTH: "servers", ExtendedKeyUsageOID.CLIENT_AUTH: "clients"}


def checks(timeline, program="client"):
    return [(e["subject"], e["check"], e["result"]) for e in find(timeline, "cert.check", program)]


def failed(timeline, program="client"):
    return [c for c in checks(timeline, program) if c[2] != "good"]


def steps(directory):
    return for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["steps"]


def of_a_check(step):
    return step["record"]["attributes"].get("event") == "cert.check"


@each_version
def test_every_certificate_is_checked_from_the_root_down(tls):
    _, timeline = run(tls=tls)
    late = [(LEAF, "curve")] if tls == "1.2" else []
    assert checks(timeline) == [
        (subject, check, "good")
        for subject, check in [
            (ROOT, "dates"),
            (MIDDLE, "dates"), (MIDDLE, "strength"),
            (LEAF, "dates"), (LEAF, "strength"), (LEAF, "name"), *late, (LEAF, "use"),
        ]
    ]  # fmt: skip
    assert not find(timeline, "cert.check", "server")


@each_version
@pytest.mark.parametrize(
    "broken, wrong",
    [
        ("expired", [(LEAF, "dates", "expired")]),
        ("not-yet-valid", [(LEAF, "dates", "not valid yet")]),
        ("wrong-name", [(LEAF, "name", "another name")]),
        ("wrong-usage-sent", [(LEAF, "use", "another use")]),
        # These are wrong in their signatures, which cert.issuer tells.
        ("bad-signature", []),
        ("missing-intermediate", []),
        ("untrusted-root", []),
    ],
)
def test_a_mistake_fails_its_own_check_and_no_other(tls, broken, wrong):
    _, timeline = run(tls=tls, broken=broken)
    assert failed(timeline) == wrong
    # The reason comes before the alert that it causes.
    alert = min(e["t"] for e in find(timeline, "lab.failed", "client"))
    assert all(e["t"] < alert for e in find(timeline, "cert.check", "client"))


@pytest.mark.parametrize(
    "choices",
    [{}, {"broken": "expired"}, {"broken": "wrong-name"}, {"names": "both"}, {"names": "wildcard"},
     {"broken": "wrong-usage-sent"}, {"key": "rsa3072", "ca_key": "p384"}],
    ids=str,
)  # fmt: skip
def test_what_was_found_is_what_the_certificate_says(choices):
    directory, timeline = run(**choices)
    issued = x509.load_pem_x509_certificate((directory / "certs" / "api.example.crt").read_bytes())
    found = {e["check"]: e["found"] for e in find(timeline, "cert.check", "client") if e["depth"] == 0}
    minute = "%Y-%m-%d %H:%M"
    # In UTC either way: the names without it are the only ones before cryptography 42, and deprecated since.
    start, end = (
        getattr(issued, f"{name}_utc" if hasattr(issued, f"{name}_utc") else name)
        for name in ("not_valid_before", "not_valid_after")
    )
    assert found["dates"] == f"{start:{minute}} to {end:{minute}}"
    names = issued.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert found["name"] == ", ".join(names.get_values_for_type(x509.DNSName))
    usage = issued.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert found["use"] == ", ".join(USES[oid] for oid in usage)
    kind = "RSA" if "rsa" in issued.signature_algorithm_oid._name.lower() else "ECDSA"
    digest = issued.signature_hash_algorithm.name.upper().replace("SHA", "SHA-")
    assert found["strength"] == f"signed with {kind} and {digest}, for a key of {issued.public_key().key_size} bits"


@pytest.mark.parametrize("checked, skipped", [("no-name", {"name"}), ("nothing", {"dates", "strength", "name", "use"})])
def test_a_check_that_the_client_leaves_out_isn_t_reported(checked, skipped):
    _, timeline = run(checks=checked, broken="wrong-name")
    assert {check for _, check, _ in checks(timeline)} == {"dates", "strength", "name", "use"} - skipped


@each_version
@pytest.mark.parametrize(
    "own, wrong",
    [("good", []), ("expired", [(DEVICE, "dates", "expired")]), ("wrong-usage", [(DEVICE, "use", "another use")])],
)
def test_the_server_checks_the_client_s_certificate_too(tls, own, wrong):
    _, timeline = run(tls=tls, client_auth="optional", client_cert=own)
    assert failed(timeline, "server") == wrong
    device = [e for e in find(timeline, "cert.check", "server") if e["subject"] == DEVICE]
    assert {e["check"] for e in device} == {"dates", "strength", "use"} | ({"curve"} if tls == "1.2" else set())
    assert [e["wanted"] for e in device if e["check"] == "use"] == ["clients"]


@pytest.mark.parametrize(
    "side, choices",
    [("client", {"key": "p384", "groups": "secp256r1"}),
     ("server", {"client_auth": "required", "client_cert": "good", "server_groups": "secp384r1"})],
)  # fmt: skip
def test_a_curve_is_checked_in_tls_1_2_only(side, choices):
    subject, curve = (LEAF, "secp384r1") if side == "client" else (DEVICE, "secp256r1")
    _, timeline = run(tls="1.2", **choices)
    assert failed(timeline, side) == [(subject, "curve", "not among them")]
    assert [e["found"] for e in find(timeline, "cert.check", side) if e["check"] == "curve"] == [curve]
    assert not failed(run(**choices)[1], side)


def test_a_second_connection_with_a_ticket_checks_nothing():
    count = len(checks(run()[1]))
    assert len(checks(run(resume="yes")[1])) == count
    assert len(checks(run(resume="lost")[1])) == 2 * count


@each_version
def test_the_diagram_shows_the_checks_that_tell_something(tls):
    """The routine ones, of strength and curve, are there on request."""
    drawn = [s for s in steps(run(tls=tls)[0]) if of_a_check(s)]
    shown = [s["label"] for s in drawn if s["group"] == ""]
    assert shown == [
        "Lab Root: valid now?", "Lab Intermediate: valid now?", "api.example: valid now?",
        "api.example: for api.example?", "api.example: meant for servers?",
    ]  # fmt: skip
    hidden = [s["label"] for s in drawn if s["group"] != ""]
    curve = ["api.example: its curve taken?"] if tls == "1.2" else []
    assert hidden == ["Lab Intermediate: strong enough?", "api.example: strong enough?", *curve]
    assert all(s["about"]["text"] and s["about"]["links"] for s in drawn)


@pytest.mark.parametrize(
    "broken, label, detail, says",
    [
        ("expired", "api.example: valid now?", "expired: ", "its time is over"),
        ("not-yet-valid", "api.example: valid now?", "not valid yet: ", "still to come"),
        ("wrong-name", "api.example: for api.example?", "another name: wrong.example", "belongs to someone else"),
        ("wrong-usage-sent", "api.example: meant for servers?", "another use: clients", "So it doesn't fit"),
    ],
)
def test_the_check_that_failed_is_red_and_says_why(broken, label, detail, says):
    bad = [s for s in steps(run(broken=broken)[0]) if of_a_check(s) and s["style"] == "rejected"]
    assert [(s["label"], s["detail"].startswith(detail)) for s in bad] == [(label, True)]
    assert says in " ".join(bad[0]["about"]["text"])
