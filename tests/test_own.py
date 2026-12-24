"""Hosts and certificates of the learner's own (CFG-2, CFG-4)."""

import datetime

import pytest
from certificates import Certificates
from conftest import each_version, find, run
from cryptography import x509
from messages import messages
from report import for_the_lab, sequence
from run import make_certificates

UTC = datetime.UTC


def read(path):
    return x509.load_pem_x509_certificates(path.read_bytes())[0]


def names(certificate):
    return certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
        x509.DNSName
    )


def dates(certificate):
    """Older versions of cryptography, such as Ubuntu's, give them without a time zone."""
    try:
        return certificate.not_valid_before_utc, certificate.not_valid_after_utc
    except AttributeError:
        return certificate.not_valid_before.replace(tzinfo=UTC), certificate.not_valid_after.replace(tzinfo=UTC)


def name_checks(timeline):
    return [e for e in find(timeline, "cert.check", "client") if e["check"] == "name"]


def texts(directory, event):
    drawn = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["steps"]
    return [" ".join(s["about"]["text"]) for s in drawn
            if event in (s["record"]["attributes"].get("event"), s["record"]["attributes"].get("message"))]  # fmt: skip


@each_version
def test_a_host_of_one_s_own_answers_with_its_own_certificate(tls):
    directory, timeline = run("www.my.example", tls=tls, hosts="my.example,www.my.example,x.example")
    (chosen,) = find(timeline, "tls.sni", "server")
    assert (chosen["hosts"], chosen["chosen"]) == ("my.example, www.my.example, x.example", "www.my.example")
    assert find(timeline, "lab.listening", "server")[0]["hosts"] == chosen["hosts"]
    assert '"host":"www.my.example"' in find(timeline, "app.answer", "client")[0]["text"]
    assert [(e["found"], e["result"]) for e in name_checks(timeline)] == [("www.my.example", "good")]
    assert sorted(p.name for p in (directory / "certs").glob("*my.example.crt")) == [
        "my.example.crt",
        "www.my.example.crt",
    ]


@each_version
def test_the_certificate_says_what_the_learner_wrote(tls):
    directory, timeline = run(
        tls=tls,
        names="api.example,*.my.example",
        subject="My Own Server",
        valid_from="2020-02-29",
        valid_until="2099-12-31",
    )
    made = read(directory / "certs" / "api.example.crt")
    assert made.subject.rfc4514_string() == "CN=My Own Server"
    assert names(made) == ["api.example", "*.my.example"]
    assert dates(made) == (
        datetime.datetime(2020, 2, 29, tzinfo=UTC),
        datetime.datetime(2099, 12, 31, 23, 59, 59, tzinfo=UTC),
    )
    assert (directory / "certs" / "shop.example.crt").read_bytes() == (
        directory / "certs" / "api.example.crt"
    ).read_bytes()
    (check,) = [e for e in find(timeline, "cert.check", "client") if e["check"] == "dates" and "My Own" in e["subject"]]
    assert "2020-02-29 00:00 to 2099-12-31 23:59" in check["found"]
    assert len([e for e in timeline if e["event"] == "lab.done"]) == 2


@pytest.mark.parametrize("day, works", [(-1, False), (0, True)], ids=["yesterday", "today"])
def test_the_last_day_counts_in_full(day, works):
    for _ in range(2):  # once more if the day ended during the run
        today = datetime.datetime.now(UTC).date()
        _, timeline = run(valid_from="2020-01-01", valid_until=(today + datetime.timedelta(days=day)).isoformat())
        if datetime.datetime.now(UTC).date() == today:
            break
    assert (len([e for e in timeline if e["event"] == "lab.done"]) == 2) == works


def test_only_the_dates_given_replace_the_lab_s(tmp_path):
    make_certificates(tmp_path, Certificates(valid_from="2020-01-01"))
    first, last = dates(read(tmp_path / "api.example.crt"))
    assert first.year == 2020 and datetime.timedelta(hours=23) < last - datetime.datetime.now(
        UTC
    ) <= datetime.timedelta(days=1)
    assert dates(read(tmp_path / "ca.crt"))[0].year != 2020  # it is the server's certificate only


@pytest.mark.parametrize("given", [{"valid_from": "2099-01-01"}, {"valid_until": "2001-01-01"}], ids=str)
def test_one_date_leaves_a_time_to_the_other(tmp_path, given):
    make_certificates(tmp_path, Certificates(**given))
    first, last = dates(read(tmp_path / "api.example.crt"))
    assert first < last and (first.year == 2099 or last.year == 2001)


@each_version
def test_a_name_in_the_subject_only_is_explained(tls):
    directory, timeline = run(tls=tls, names="subject")
    with pytest.raises(x509.ExtensionNotFound):
        names(read(directory / "certs" / "api.example.crt"))
    assert [(e["found"], e["result"]) for e in name_checks(timeline)] == [("CN=api.example", "good")]
    (check,) = [t for t in texts(directory, "cert.check") if "no list of names" in t]
    assert "Mbed TLS takes it" in check and "browsers don't" in check
    assert any("It has no list of the hosts it is for" in t for t in texts(directory, "Certificate"))


def test_a_name_in_the_subject_only_is_told_where_nobody_checks_it():
    directory, _ = run(names="subject", checks="no-name")
    drawn = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["steps"]
    assert ("name not checked", "it is for CN=api.example") in [(s["label"], s["detail"]) for s in drawn]


@pytest.mark.parametrize("choices, says", [
    ({"hosts": "my.example"}, "This one has only my.example."),
    ({"hosts": "my.example,your.example", "names": "both"}, "Here, that is my.example's."),
    ({"hosts": "my.example,your.example", "psk": "same"}, "Here, that is my.example."),
], ids=str)  # fmt: skip
def test_the_default_host_is_named(choices, says):
    directory, _ = run("none", **choices)
    assert says in texts(directory, "ClientHello")[0]


def test_the_wildcard_is_explained_with_its_own_name():
    directory, timeline = run("www.my.example", hosts="www.my.example", names="my.example,*.my.example")
    assert "*.my.example covers shop.my.example but not www.shop.my.example" in texts(directory, "Certificate")[0]
    assert "Its only host is www.my.example." in texts(directory, "tls.sni")[0]
    shown = next(m for m in messages(timeline, "client") if m["message"] == "Certificate")
    assert shown["fields"]["names"] == "my.example, *.my.example"


def test_as_many_and_as_long_names_as_the_lab_takes():
    """Each buffer of the programs holds the most that a setup can say."""
    hosts = [letter * 52 + ".example" for letter in "abcd"]
    listed = [letter * 52 + ".example" for letter in "dcbaefgh"]
    _, timeline = run(hosts[3], hosts=",".join(hosts), names=",".join(listed), subject="S" * 60)
    assert find(timeline, "tls.sni", "server")[0]["hosts"] == ", ".join(hosts)
    assert name_checks(timeline)[0]["found"] == ", ".join(listed)
    assert find(timeline, "cert.checked", "client")[-1]["subject"] == "CN=" + "S" * 60


USAGES = x509.oid.ExtendedKeyUsageOID


def limits(certificate):
    """What it says of its use: the roles, and what its key may do."""
    roles, may = None, None
    for extension in certificate.extensions:
        if isinstance(extension.value, x509.ExtendedKeyUsage):
            roles = list(extension.value)
        if isinstance(extension.value, x509.KeyUsage):
            may = [what for what in ("digital_signature", "key_encipherment", "key_cert_sign", "crl_sign")
                   if getattr(extension.value, what)]  # fmt: skip
    return roles, may


def of_a_chain(directory):
    """The root's, the intermediates' and the server's certificate, and the client's."""
    chain = x509.load_pem_x509_certificates((directory / "api.example.crt").read_bytes())
    device = [read(directory / "device.crt")] if (directory / "device.crt").exists() else []
    return [read(directory / "ca.crt"), *reversed(chain), *device]


def test_each_certificate_has_its_own_subject_and_dates(tmp_path):
    make_certificates(tmp_path, Certificates(
        intermediates=2, client="good", root_subject="My Root", intermediate_subject="My CA", client_subject="My Phone",
        root_from="2001-01-01", root_until="2091-01-01", intermediate_from="2002-01-01", intermediate_until="2092-01-01",
        client_from="2003-01-01", client_until="2093-01-01", client_names="a.example,*.b.example", client_key="rsa2048",
    ))  # fmt: skip
    root, upper, lower, server, device = of_a_chain(tmp_path)
    assert [c.subject.rfc4514_string() for c in (root, upper, lower, server, device)] == [
        "CN=My Root", "CN=Lab Upper Intermediate", "CN=My CA", "CN=api.example", "CN=My Phone"]  # fmt: skip
    years = [tuple(d.year for d in dates(c)) for c in (root, upper, lower, device)]
    assert years == [(2001, 2091), (2002, 2092), (2002, 2092), (2003, 2093)]
    assert dates(server)[0].year > 2003
    assert names(device) == ["a.example", "*.b.example"] and device.public_key().key_size == 2048


@pytest.mark.parametrize("usage, roles", [
    ("", None), ("both", [USAGES.SERVER_AUTH, USAGES.CLIENT_AUTH]), ("any", [USAGES.ANY_EXTENDED_KEY_USAGE]), ("none", []),
])  # fmt: skip
@pytest.mark.parametrize("key_usage, may", [
    ("", None), ("sign", ["digital_signature"]), ("both", ["digital_signature", "key_encipherment"]),
    ("encipher", ["key_encipherment"]),
])  # fmt: skip
def test_a_certificate_says_what_it_is_for(tmp_path, usage, roles, key_usage, may):
    make_certificates(tmp_path, Certificates(client="good", usage=usage, client_usage=usage, key_usage=key_usage,
                                             client_key_usage=key_usage))  # fmt: skip
    root, middle, server, device = of_a_chain(tmp_path)
    assert limits(root) == limits(middle) == (None, None)
    assert limits(server) == ([USAGES.SERVER_AUTH] if roles is None else roles or None, may)
    assert limits(device) == ([USAGES.CLIENT_AUTH] if roles is None else roles or None, may)


@pytest.mark.parametrize("ca_usage, may", [("sign", ["key_cert_sign", "crl_sign"]), ("other", ["digital_signature"])])
def test_a_ca_says_what_its_key_may_do(tmp_path, ca_usage, may):
    make_certificates(tmp_path, Certificates(ca_usage=ca_usage))
    root, middle, server = of_a_chain(tmp_path)
    assert limits(root) == limits(middle) == (None, may) and limits(server)[1] is None


def use_checks(timeline, program):
    return [(e["check"], e["found"], e["result"]) for e in find(timeline, "cert.check", program) if "use" in e["check"]]


@each_version
@pytest.mark.parametrize(
    "usage, says", [("", "servers"), ("both", "servers, clients"), ("any", "any use"), ("none", "anything")]
)
def test_the_client_tells_whom_the_certificate_is_for(tls, usage, says):
    _, timeline = run(tls=tls, usage=usage)
    assert use_checks(timeline, "client") == [("use", says, "good")]


@each_version
@pytest.mark.parametrize("key_usage, says, result", [
    ("sign", "signatures", "good"), ("both", "signatures, encrypting keys", "good"), ("encipher", "encrypting keys", "another use"),
])  # fmt: skip
def test_the_server_tells_what_the_client_s_key_may_do(tls, key_usage, says, result):
    directory, timeline = run(tls=tls, client_auth="required", client_cert="good", client_key_usage=key_usage)
    assert use_checks(timeline, "server") == [("key use", says, result), ("use", "clients", "good")]
    (check, _) = [t for t in texts(directory, "cert.check") if "extended key usage" in t or "in its key usage" in t][
        -2:
    ]
    assert ("So its key may sign." if result == "good" else "So its key may not sign") in check


@each_version
def test_the_client_is_known_by_the_name_it_was_given(tls):
    _, timeline = run(tls=tls, client_auth="required", client_cert="good", client_subject="My Phone")
    assert '"client":"CN=My Phone"' in find(timeline, "app.answer", "client")[0]["text"]
