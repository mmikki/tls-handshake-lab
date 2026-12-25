"""The warnings about a setup that can't work (CFG-8), held against real runs:
each setup that they warn of fails, and its neighbour, which they don't warn
of, works."""

import pytest
from compare import worked
from conftest import run
from forecast import conflicts
from scenario import CHOICES, checked

LOST = {"resume": "lost", "early": "yes"}

ONLY = {"client_auth": "required"}
MUTUAL = ONLY | {"client_cert": "good"}
OVER_ROOT, OVER_MIDDLE, OVER_CLIENT = ({f"{whose}_from": "2019-01-01", f"{whose}_until": "2020-01-01"}
                                       for whose in ("root", "intermediate", "client"))  # fmt: skip


@pytest.mark.parametrize("server", CHOICES["server_tls"].options)
@pytest.mark.parametrize("client", CHOICES["tls"].options)
def test_the_page_warns_if_no_version_is_in_common(client, server):
    found = conflicts(checked({"tls": client, "server_tls": server}))
    assert list(found) == (["versions"] if {client, server} == {"1.3", "1.2"} else [])
    _, timeline = run(tls=client, server_tls=server)
    assert (sum(e["event"] == "lab.done" for e in timeline) == 2) == (not found)


@pytest.mark.parametrize(
    "server, expected, choices",
    [
        ("1.2", "curve", {"groups": "secp256r1", "key": "p384"}),
        ("1.3,1.2", "", {"groups": "secp256r1", "key": "p384"}),
        ("1.2", "client-curve", MUTUAL | {"server_groups": "secp384r1"}),
        ("1.2", "key-cipher", {"psk": "same", "ciphers": "aes128"}),
        ("1.3,1.2", "", {"psk": "same", "ciphers": "aes128"}),
        ("1.3,1.2", "key-cipher", {"psk": "same", "ciphers": "aes256"}),
    ],
    ids=str,
)
def test_the_version_they_agree_on_decides_not_the_ones_offered(server, expected, choices):
    choices = choices | {"tls": "1.3,1.2", "server_tls": server}
    assert list(conflicts(checked(choices))) == expected.split()
    _, timeline = run(**choices)
    assert (sum(e["event"] == "lab.done" for e in timeline) == 2) == (not expected)


@pytest.mark.parametrize(
    "expected, choices",
    [
        ("host", {"sni": "other.example"}),
        ("early 1.3", LOST),
        ("early 1.3", LOST | {"psk": "same"}),
        ("early 1.3", LOST | {"server_groups": "secp256r1"}),
        ("", {"resume": "yes", "early": "yes", "server_groups": "secp256r1"}),
        ("", {"resume": "yes", "early": "yes"}),
        ("name", {"sni": "none"}),
        ("", {"sni": "none", "checks": "no-name"}),
        ("", {"sni": "none", "names": "wildcard"}),
        ("", {"sni": "none", "hosts": "my.example"}),  # its only host is the one that the client wants
        ("name", {"sni": "none", "hosts": "my.example,your.example"}),
        ("", {"sni": "none", "hosts": "my.example,your.example", "names": "both"}),
        ("", {"sni": "other.example", "hosts": "other.example"}),
        ("host", {"hosts": "my.example"}),
        ("name", {"names": "my.example,*.api.example"}),
        ("", {"names": "my.example,api.example"}),
        ("", {"names": "my.example", "checks": "no-name"}),
        ("name", {"hosts": "www.my.example", "sni": "www.my.example", "names": "wildcard"}),
        ("name", {"hosts": "my.example", "sni": "my.example", "names": "*.my.example"}),
        ("", {"hosts": "www.my.example", "sni": "www.my.example", "names": "*.my.example"}),
        ("", {"subject": "Another Name"}),  # the list of names counts
        ("name", {"names": "subject", "subject": "Another Name"}),
        ("", {"names": "subject", "subject": "API.example"}),
        ("", {"names": "subject", "subject": "*.example"}),
        ("dates", {"valid_from": "2099-01-01"}),
        ("dates", {"valid_until": "2020-01-01", "valid_from": "2019-01-01"}),
        ("", {"valid_from": "2020-01-01", "valid_until": "2099-01-01"}),
        ("", {"valid_until": "2020-01-01", "valid_from": "2019-01-01", "checks": "nothing"}),
        ("root-dates", {"root_from": "2099-01-01"}),
        ("root-dates", OVER_ROOT),
        ("root-dates", OVER_ROOT | {"checks": "no-name"}),
        ("", OVER_ROOT | {"trusts": "intermediate"}),
        ("", OVER_ROOT | {"checks": "nothing"}),
        ("intermediate-dates", OVER_MIDDLE),
        ("intermediate-dates", OVER_MIDDLE | {"trusts": "intermediate"}),
        ("intermediate-dates", {"intermediate_from": "2099-01-01", "intermediates": "2"}),
        ("", OVER_MIDDLE | {"intermediates": "0"}),
        ("root-dates intermediate-dates", OVER_ROOT | OVER_MIDDLE),
        ("lists", {"lists": "old"}),
        ("lists", {"lists": "old", "trusts": "intermediate"}),
        ("lists", {"lists": "old", "checks": "no-name", "intermediates": "0"}),
        ("", {"lists": "old", "checks": "nothing"}),
        ("", {"lists": "old", "psk": "same"}),
        *(("", {"lists": "new", "ca_usage": usage}) for usage in ("", "sign")),
        ("ca-usage", {"ca_usage": "other"}),
        ("ca-usage", {"ca_usage": "other", "trusts": "intermediate"}),
        ("ca-usage", {"ca_usage": "other", "intermediates": "0"}),
        ("", {"ca_usage": "other", "checks": "nothing"}),
        ("", {"ca_usage": "sign", "intermediates": "2"}),
        *(("", {"usage": usage}) for usage in ("both", "any", "none")),
        *(("", {"key_usage": usage, "key": "rsa2048"}) for usage in ("sign", "both")),
        ("key-usage", {"key_usage": "encipher"}),
        ("key-usage", {"key_usage": "encipher", "key": "rsa2048", "checks": "nothing"}),
        ("", {"key_usage": "encipher", "ca_usage": "other", "psk": "same"} | OVER_ROOT),
        # The names of CAs are how a certificate's issuer is found.
        ("", {"root_subject": "My Root", "intermediate_subject": "My CA", "intermediates": "2"}),
        ("", {"root_subject": "Another Root", "trusts": "both"}),
        ("", {"subject": "Lab Root"}),
        ("", {"subject": "Lab Intermediate"}),
        ("", {"subject": "Lab Root", "intermediates": "0"}),
        ("client-dates", MUTUAL | {"client_from": "2099-01-01"}),
        ("client-dates", MUTUAL | OVER_CLIENT),
        ("client", ONLY | OVER_CLIENT),
        ("", {"client_auth": "optional", "client_cert": "good"} | OVER_CLIENT),
        ("client-key-usage", MUTUAL | {"client_key_usage": "encipher"}),
        ("", {"client_auth": "optional", "client_cert": "good", "client_key_usage": "encipher"}),
        *(("", MUTUAL | {"client_usage": usage}) for usage in ("both", "any", "none")),
        *(("", MUTUAL | {"client_key_usage": usage}) for usage in ("sign", "both")),
        *(("", MUTUAL | {"client_key": key}) for key in ("p384", "rsa2048", "rsa3072")),
        ("client-curve 1.2", MUTUAL | {"client_key": "p384", "server_groups": "x25519,secp256r1"}),
        ("", MUTUAL | {"client_key": "rsa2048", "server_groups": "secp384r1"}),
        ("", MUTUAL | {"client_subject": "Lab Devices Root", "client_names": "a.example,*.b.example"}),
        ("alpn", {"alpn": "hello/2", "server_alpn": "hello/1"}),
        ("", {"alpn": "none", "server_alpn": "hello/2"}),
        ("no-alpn", {"alpn": "none", "no_alpn": "refuse"}),
        ("", {"alpn": "hello/1", "no_alpn": "refuse"}),
        ("alpn", {"alpn": "hello/9", "no_alpn": "refuse"}),
        ("ciphers", {"ciphers": "aes256", "server_ciphers": "aes128"}),
        ("", {"ciphers": "aes256"}),
        ("", {"server_ciphers": "chacha20"}),
        ("groups", {"groups": "secp256r1", "server_groups": "secp384r1"}),
        ("groups", {"groups": "secp384r1", "server_groups": "x25519,secp256r1", "key": "p384"}),
        ("", {"groups": "x25519,secp256r1", "server_groups": "secp256r1"}),
        # In TLS 1.2, the groups are for the certificates' keys too.
        ("curve 1.2", {"groups": "secp256r1", "key": "p384"}),
        ("", {"groups": "secp256r1", "key": "p384", "checks": "nothing"}),
        ("", {"groups": "secp256r1", "key": "p256", "ca_key": "p384"}),
        ("", {"groups": "secp384r1", "key": "rsa2048"}),
        ("", {"server_groups": "secp256r1", "key": "p384"}),  # the reader's groups count, not the owner's
        ("client-curve 1.2", MUTUAL | {"server_groups": "secp384r1"}),
        ("", {"client_auth": "optional", "client_cert": "good", "server_groups": "secp384r1"}),
        ("client", ONLY),
        ("client", ONLY | {"client_cert": "expired"}),
        ("client", ONLY | {"client_cert": "wrong-usage"}),
        ("issuer", ONLY | {"client_cert": "untrusted"}),
        ("issuer", MUTUAL | {"server_trusts": "another"}),
        ("", ONLY | {"client_cert": "untrusted", "server_trusts": "another"}),
        ("", ONLY | {"client_cert": "untrusted", "server_trusts": "both"}),
        ("", {"client_auth": "optional", "client_cert": "expired"}),
        ("", {"psk": "same"}),
        ("key", {"psk": "other-key"}),
        ("key", {"psk": "unknown"}),
        ("key-cipher", {"psk": "same", "ciphers": "aes256"}),
        ("key-cipher", {"psk": "same", "server_ciphers": "aes256"}),
        ("key-cipher 1.2", {"psk": "same", "ciphers": "aes128"}),
        ("", {"psk": "same", "ciphers": "chacha20"}),
        ("", {"psk": "same", "sni": "none", "key": "p384", "groups": "secp256r1"}),  # nobody looks at a certificate
        ("", {"psk": "same", "fresh": "none", "ciphers": "aes128"}),
        ("", {"psk": "same", "fresh": "none", "groups": "secp256r1", "server_groups": "secp384r1"}),
        ("key-cipher 1.3", {"psk": "same", "fresh": "none", "ciphers": "aes256"}),
        ("key", {"psk": "unknown", "fresh": "none"}),
        ("stolen", MUTUAL | {"stolen": "between"}),
        ("stolen", ONLY | {"stolen": "between"}),
        ("", {"client_auth": "optional", "client_cert": "good", "stolen": "between"}),
        ("client", ONLY | {"stolen": "later"}),
        *(("", MUTUAL | {"stolen_client": how}) for how in ("posing", "revoked")),
        ("client", ONLY | {"client_cert": "expired", "stolen_client": "revoked"}),
        *(
            ("", {"stolen_ca": whose, **more})
            for whose in ("intermediate", "root")
            for more in ({}, {"lists": "new"}, {"trusts": "both"})
        ),
        ("stolen", MUTUAL | {"stolen_ca": "root"}),
        ("lists", {"stolen_ca": "root", "lists": "old"}),
        ("ca-usage", {"stolen_ca": "root", "ca_usage": "other"}),
        ("", {"stolen_ca": "intermediate", "trusts": "intermediate"}),
        ("stolen-ca", {"stolen_ca": "root", "trusts": "intermediate"}),
        ("", {"stolen_ca": "root", "trusts": "intermediate", "checks": "nothing"}),
        ("intermediate-dates", {"stolen_ca": "intermediate", "intermediate_until": "2020-01-01"}),
        ("", {"stolen_ca": "root", "intermediate_until": "2020-01-01"}),
        ("dates", {"stolen_ca": "root", "valid_until": "2020-01-01"}),
        ("host", {"sni": "other.example", "stolen_ca": "root"}),
        ("host", {"sni": "other.example", "stolen": "between"}),
        ("", {"sni": "none", "checks": "no-name", "stolen": "between"}),
        ("host ciphers", {"sni": "other.example", "ciphers": "aes128", "server_ciphers": "aes256"}),
    ],
    ids=str,
)
@pytest.mark.parametrize("tls", ["1.3", "1.2"])
def test_a_setup_fails_if_the_page_warns_of_it_and_only_then(tls, expected, choices):
    setup = checked(choices | {"tls": tls})
    if expected.endswith((" 1.2", " 1.3")):  # in one version only
        expected = expected[:-4] if expected.endswith(tls) else ""
    assert list(conflicts(setup)) == expected.split()
    _, timeline = run(**{"alpn": setup["alpn"], "server_alpn": setup["server_alpn"], **choices, "tls": tls})
    assert worked(timeline) == (not expected)
