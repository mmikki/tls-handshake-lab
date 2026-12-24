"""What each side chose and from what (TLS-5): the rules in lab/choices.py,
against real runs."""

import pytest
import run as runner
from choices import KEY_SENT, choices, settings
from conftest import each_version, find, run
from messages import messages
from report import CHOICES, for_the_lab, sequence
from scenario import GROUPS

MUTUAL = {"client_auth": "required", "client_cert": "good"}
SETUPS = [
    {}, {"server_groups": "secp256r1"}, {"groups": "secp256r1,x25519"}, {"key": "rsa2048"}, {"key": "p384"},
    {"ciphers": "aes256"}, {"server_ciphers": "aes128"}, {"server_alpn": "hello/1,hello/2"}, {"alpn": "none"},
    MUTUAL, MUTUAL | {"ciphers": "aes256"}, {"psk": "same"}, {"psk": "same", "fresh": "none"}, {"resume": "yes"}, {"resume": "lost"},
]  # fmt: skip


def made(timeline, connection=1, program="server"):
    return {e["what"]: e for e in choices(timeline) if (e["connection"], e["program"]) == (connection, program)}


def told(directory):
    steps = for_the_lab(sequence.build(directory / "run.db", "TLS", None, directory))["steps"]
    return [s for s in steps if s["record"]["attributes"].get("event") == "tls.choice"]


@pytest.mark.parametrize("tls", ["1.3", "1.2", "1.3,1.2"])
@pytest.mark.parametrize("setup", SETUPS, ids=str)
def test_each_choice_is_the_one_that_its_rule_gives(tls, setup):
    _, timeline = run(tls=tls, **setup)
    found = choices(timeline)
    assert len(found) >= 3
    for e in found:
        both = e["details"]["in_common"]
        if e["rule"] == KEY_SENT:
            hello = next(m["fields"] for m in messages(timeline, "client") if m["message"] == "ClientHello")
            assert e["chosen"] == hello["key_share"] and e["chosen"] in both
        else:
            assert e["chosen"] == both[0], e
        assert set(both) <= set(e["details"]["offered"]) & set(e["details"]["taken"])


@each_version
def test_every_kind_of_choice_is_told_once(tls):
    _, timeline = run(tls=tls, **MUTUAL)
    assert set(made(timeline)) == {"version", "cipher suite", "group", "protocol", "signature"}
    assert set(made(timeline, program="client")) == {"signature"}
    assert len(choices(timeline)) == 6


def test_a_retry_tells_the_choices_once():
    _, timeline = run(server_groups="secp256r1", tls="1.3")
    assert [e["what"] for e in choices(timeline)] == ["version", "cipher suite", "group", "protocol", "signature"]
    assert made(timeline)["group"]["chosen"] == "secp256r1"


OPPOSITE = {  # suites that both versions' runs can use, and groups that the client sends no key for
    "server": ("4867,4865,52393,49195", "24,23"),
    "client": ("4865,4867,49195,52393", "29,23,24"),
}


@each_version
def test_whose_order_decides(monkeypatch, tls):
    """No setup of the lab gives the two sides opposite orders, so this does."""
    sides = iter(("server", "client"))  # as run() starts them
    monkeypatch.setattr(runner, "numbers", lambda *_: OPPOSITE[next(sides)])
    _, timeline = run(tls=tls)
    assert find(timeline, "app.answer", "client")
    found = made(timeline)
    chosen = found["cipher suite"]["chosen"], found["group"]["chosen"]
    if tls == "1.3":  # the client's first, for both
        assert chosen == ("TLS_AES_128_GCM_SHA256", "secp256r1")
    else:  # the server's
        assert chosen == ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "secp384r1")
    assert [e["details"]["in_common"][0] for e in (found["cipher suite"], found["group"])] == list(chosen)


def test_a_pre_shared_key_leaves_only_the_suites_with_its_hash(monkeypatch):
    """The client likes AES-256 best, which goes with SHA-384, and the key goes with SHA-256."""
    monkeypatch.setattr(runner, "numbers", lambda *_: ("4866,4865", "-"))
    _, timeline = run(tls="1.3", psk="same")
    e = made(timeline)["cipher suite"]
    assert e["details"]["offered"] == ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"]
    assert e["details"]["in_common"] == [e["chosen"]] == ["TLS_AES_128_GCM_SHA256"]


def test_the_settings_are_those_of_the_setup():
    _, timeline = run(tls="1.3,1.2", server_tls="1.2", server_groups="x25519,secp256r1", server_ciphers="aes128",
                      server_alpn="hello/1,hello/2")  # fmt: skip
    client, server = (settings(timeline, p) for p in ("client", "server"))
    assert client["versions"] == ["TLS 1.3", "TLS 1.2"] and server["versions"] == ["TLS 1.2"]
    assert server["groups"] == ["x25519", "secp256r1"] and set(GROUPS) <= set(client["groups"])
    assert all("AES_128_GCM" in s for s in server["cipher_suites"]) and server["alpn"] == ["hello/1", "hello/2"]
    hello = next(m["fields"] for m in messages(timeline, "client") if m["message"] == "ClientHello")
    assert [g for g in client["groups"] if g in hello["groups"]] == hello["groups"]


@each_version
def test_a_resumed_connection_chooses_no_suite_or_signature(tls):
    _, timeline = run(tls=tls, resume="yes")
    assert not {"cipher suite", "signature"} & set(made(timeline, 2))
    assert "protocol" in made(timeline, 2)


@each_version
@pytest.mark.parametrize(
    "setup, what",
    [({"ciphers": "aes128", "server_ciphers": "chacha20"}, "cipher suite"), ({"alpn": "hello/9"}, "protocol"),
     ({"groups": "secp256r1", "server_groups": "secp384r1"}, "group")],
    ids=["suite", "protocol", "group"],
)  # fmt: skip
def test_nothing_in_common_is_named_and_red(tls, setup, what):
    directory, timeline = run(tls=tls, **setup)
    failed = [e for e in choices(timeline) if not e["chosen"]]
    assert [(e["what"], e["details"]["in_common"]) for e in failed] == [(what, [])]
    assert failed[0]["t"] < find(timeline, "lab.failed", "server")[0]["t"]
    (step,) = [s for s in told(directory) if s["style"] == "rejected"]
    text = " ".join(step["about"]["text"])
    assert (step["label"], step["detail"], step["group"]) == (f"no {what} to choose", "none in common", "")
    assert "in common that would do" in text


def test_a_client_that_names_no_protocol_leaves_nothing_to_choose():
    """So the server's refusal isn't told as a choice with none in common."""
    assert not choices(run(alpn="none", no_alpn="refuse")[1])


@pytest.mark.parametrize("client, server, what", [("1.2", "1.3", "version"), ("1.3", "1.2", "cipher suite")])
def test_no_version_in_common_fails_where_the_server_notices(client, server, what):
    failed = [e["what"] for e in choices(run(tls=client, server_tls=server)[1]) if not e["chosen"]]
    assert failed == [what]


@pytest.mark.parametrize("setup", [{"sni": "other.example"}, {"broken": "wrong-usage"}, {"broken": "expired"}], ids=str)
def test_another_failure_isn_t_put_down_to_a_choice(setup):
    assert all(e["chosen"] for e in choices(run(**setup)[1]))


@each_version
def test_every_choice_is_there_on_request_and_explained(tls):
    """Also one with nothing left to choose, which says so."""
    steps = told(run(tls=tls)[0])
    assert sorted(s["label"] for s in steps) == [
        "chooses the cipher suite", "chooses the group", "chooses the protocol", "chooses the signature",
        "chooses the version",
    ]  # fmt: skip
    assert {s["group"] for s in steps} == {CHOICES}
    alone = [s["label"] for s in steps if "nothing to choose" in " ".join(s["about"]["text"])]
    assert sorted(alone) == (["chooses the signature"] if tls == "1.3" else []) + ["chooses the version"]
    assert all(s["about"]["text"] and s["about"]["links"] for s in steps)


def test_a_name_in_tls_1_2_leaves_the_curve_open():
    directory, _ = run(tls="1.2", key="p384")
    (step,) = [s for s in told(directory) if s["label"] == "chooses the signature"]
    assert step["detail"] == "ecdsa_secp256r1_sha256" and "a key on another curve" in " ".join(step["about"]["text"])


def test_the_sni_step_names_the_hosts_there_were():
    for sni in ("api.example", "other.example"):
        assert find(run(sni)[1], "tls.sni", "server")[0]["hosts"] == "shop.example, api.example"
