"""The lab's runs, and what Mbed TLS shows of them, in TLS 1.3 and 1.2."""

import secrets
import subprocess
import sys
import time
from pathlib import Path

import pytest
import run as runner
from certificates import KEYS, Certificates
from compare import facts
from conftest import BOTH, each_version, find, run
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from messages import messages

FLIGHTS = {  # what each side sends up to its Finished
    "1.3": (
        ["ClientHello", "ChangeCipherSpec", "Finished"],
        ["ServerHello", "ChangeCipherSpec", "EncryptedExtensions", "Certificate", "CertificateVerify", "Finished"],
    ),
    "1.2": (
        ["ClientHello", "ClientKeyExchange", "ChangeCipherSpec", "Finished"],
        ["ServerHello", "Certificate", "ServerKeyExchange", "ServerHelloDone", "ChangeCipherSpec", "Finished"],
    ),
}
IN_THE_CLEAR = {
    "1.3": {"ClientHello", "ServerHello", "ChangeCipherSpec"},
    "1.2": {*FLIGHTS["1.2"][0], *FLIGHTS["1.2"][1]} - {"Finished"},
}


def seen(timeline, program, way):
    return [(m["message"], m["encrypted"], m["bytes"]) for m in messages(timeline, program) if m["way"] == way]


def sent_and_received(timeline, sender, receiver):
    """What one side sent, checked byte for byte against what the other got."""
    sent, got = seen(timeline, sender, "sent"), seen(timeline, receiver, "received")
    assert got == sent[: len(got)]  # a side that has its answer needn't read the last alert
    assert all(name == "Alert close_notify" for name, _, _ in sent[len(got) :])
    return [name for name, _, _ in sent]


@each_version
@pytest.mark.parametrize(
    "sni, alpn, chosen, answer",
    [
        ("api.example", BOTH, "hello/2", '{"hello":"world","host":"api.example"}'),
        ("shop.example", "hello/1", "hello/1", "hello world from shop.example"),
    ],
)
def test_sni_picks_the_certificate_and_alpn_the_protocol(tls, sni, alpn, chosen, answer):
    _, timeline = run(sni, alpn, BOTH, tls)
    assert not [e for e in timeline if e["event"] in ("lab.failed", "lab.text")]
    from_client = sent_and_received(timeline, "client", "server")
    from_server = sent_and_received(timeline, "server", "client")
    client_flight, server_flight = FLIGHTS[tls]
    assert from_client[: len(client_flight) + 1] == [*client_flight, "ApplicationData"]
    assert from_server[: len(server_flight)] == server_flight
    for program in ("client", "server"):
        assert {name for name, encrypted, _ in seen(timeline, program, "sent") if not encrypted} <= IN_THE_CLEAR[tls]
        connected = find(timeline, "tls.connected", program)[0]
        assert (connected["version"], connected["alpn"]) == (f"TLSv{tls}", chosen)
        assert find(timeline, "app.answer", program)[0]["text"] == answer
    assert find(timeline, "tls.sni", "server")[0]["chosen"] == sni
    checks = [(e["subject"], e["flags"]) for e in find(timeline, "cert.checked", "client")]
    assert checks == [("CN=Lab Root", 0), ("CN=Lab Intermediate", 0), (f"CN={sni}", 0)]
    secrets = [{e["name"]: e["secret"] for e in find(timeline, "tls.secret", p)} for p in ("client", "server")]
    assert secrets[0] == secrets[1]
    assert len(secrets[0]) == {"1.3": 4, "1.2": 1}[tls]


@each_version
@pytest.mark.parametrize(
    "sni, alpn, alert",
    [
        ("other.example", BOTH, "Alert unrecognized_name"),
        ("api.example", "hello/9", "Alert no_application_protocol"),
    ],
)
def test_nothing_in_common_ends_in_the_right_alert(tls, sni, alpn, alert):
    _, timeline = run(sni, alpn, BOTH, tls)
    assert sent_and_received(timeline, "client", "server") == ["ClientHello"]
    assert sent_and_received(timeline, "server", "client") == [alert]
    assert find(timeline, "lab.failed", "client") and find(timeline, "lab.failed", "server")
    assert not find(timeline, "tls.connected", "client")


@each_version
def test_without_alpn_the_server_falls_back_to_hello_1(tls):
    _, timeline = run(alpn="none", tls=tls)
    hello = next(m for m in messages(timeline, "client") if m["message"] == "ClientHello")
    assert "alpn" not in hello["fields"]
    assert [find(timeline, "tls.connected", p)[0]["alpn"] for p in ("client", "server")] == ["", ""]
    assert find(timeline, "app.answer", "client")[0]["text"] == "hello world from api.example"


@each_version
@pytest.mark.parametrize("psk", ["", "same"])
@pytest.mark.parametrize("alpn", ["none", "hello/1", "hello/9"])
def test_a_server_can_refuse_a_client_without_alpn(tls, alpn, psk):
    """RUN-2: only one that names none; the others go as they would."""
    _, timeline = run(alpn=alpn, no_alpn="refuse", tls=tls, psk=psk)
    assert len(find(timeline, "tls.no_alpn", "server")) == (alpn == "none")
    if alpn == "hello/1":
        assert find(timeline, "app.answer", "client")[0]["text"].endswith("from api.example")
        return
    assert sent_and_received(timeline, "client", "server") == ["ClientHello"]
    assert sent_and_received(timeline, "server", "client") == ["Alert no_application_protocol"]
    assert find(timeline, "lab.failed", "client") and find(timeline, "lab.failed", "server")


def test_the_two_have_no_route_outside(monkeypatch):
    """RUN-1: each is in a container of its own, and all they share is a loopback."""
    container, asked = runner.container, {}

    def looks(name, network, certs, *command):
        asked[command[0]] = (name, network)
        look = "exec >&2; ls /sys/class/net; tail -n +2 /proc/net/route; grep -v ' lo$' /proc/net/ipv6_route"
        return container(name, network, certs, *(("sh", "-c", look) if command[0] == "lab-client" else command))

    monkeypatch.setattr(runner, "container", looks)
    monkeypatch.setattr(runner, "TIMEOUT", 3)
    _, timeline = run()
    (server, alone), (client, joined) = asked["lab-server"], asked["lab-client"]
    assert client != server and (alone, joined) == ("none", f"container:{server}")
    assert [e["text"] for e in find(timeline, "lab.text", "client")] == ["lo"]


def test_the_containers_have_no_privileges(monkeypatch):
    """SEC-4: what the kernel says of a program in each, and what it can write."""
    container = runner.container

    def looks(name, network, certs, *command):
        look = (
            "exec >&2; grep -E '^(Uid|Cap...|NoNewPrivs):' /proc/self/status; "
            "for m in / /certs; do awk -v m=$m '$2 == m { print m \":\" substr($4, 1, 2) }' /proc/mounts; done; "
            "echo 'lab.listening:\"lab.listening\"'; exec sleep 2"  # so that the client can join the server's network
        )
        return container(name, network, certs, "sh", "-c", look)

    monkeypatch.setattr(runner, "container", looks)
    _, timeline = run()
    for program in ("client", "server"):
        lines = (e["text"].partition(":") for e in find(timeline, "lab.text", program))
        told = {key: value.split() for key, _, value in lines}
        assert "0" not in told["Uid"] and told["NoNewPrivs"] == ["1"]
        capabilities = [value for key, value in told.items() if key.startswith("Cap")]
        assert len(capabilities) == 5 and {int(value[0], 16) for value in capabilities} == {0}
        assert told["/"] == told["/certs"] == ["ro"]
    rootless = ["podman", "info", "--format", "{{.Host.Security.Rootless}}"]
    assert subprocess.run(rootless, capture_output=True, text=True, check=True).stdout.strip() == "true"


def test_the_certificates_are_made_in_a_container_of_their_own(tmp_path, monkeypatch):
    """RUN-6: as closed as the other two, and with nowhere to write."""
    asked = []

    def runs(command, **more):
        asked.append(command)
        return subprocess.CompletedProcess(command, 0, '{"ca.crt": "made there"}', "")

    monkeypatch.setattr(runner.subprocess, "run", runs)
    runner.make_certificates(tmp_path, Certificates())
    (command,) = asked
    closed = runner.closed("none")
    assert command[: len(closed)] == closed and "--volume" not in command
    assert [p.name for p in tmp_path.iterdir()] == ["ca.crt"] and (tmp_path / "ca.crt").read_text() == "made there"


def test_podman_keeps_no_log_of_what_the_programs_print(monkeypatch):
    """SEC-2: its log can be the system's, where the run's secrets would stay."""
    real, drivers = subprocess.run, []

    def looks(command, *args, **more):
        if command[:2] == ["podman", "rm"]:  # the last moment that they are there
            names = [command[-1], command[-1].removesuffix("server") + "client"]
            form = ["podman", "inspect", "--format", "{{.HostConfig.LogConfig.Type}}", *names]
            drivers.extend(real(form, capture_output=True, text=True, check=True).stdout.split())
        return real(command, *args, **more)

    monkeypatch.setattr(runner.subprocess, "run", looks)
    _, timeline = run()
    assert drivers == ["none", "none"] and find(timeline, "tls.secret", "client")  # the lab has them


def test_certificates_that_cannot_be_made_are_explained(monkeypatch):
    monkeypatch.setattr(runner, "IMAGE", "localhost/no-such-image-of-the-lab")
    with pytest.raises(OSError, match=r"certificates couldn't be made.*no-such-image-of-the-lab"):
        run()


def test_the_host_needs_no_library():
    """QUA-1: the web application and a run, on a host with only Python and Podman."""
    lab = Path(runner.__file__).parent
    code = "import sys; sys.modules['cryptography'] = None; import web, run; run.run({'client_cert': 'good', 'client_auth': 'required'})"
    done = subprocess.run([sys.executable, "-c", code], cwd=lab, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr


def test_a_run_needs_no_network():
    """QUA-2: the whole lab, Podman too, where the computer has only an
    unconnected loopback, as if every cable and radio were off."""
    # Not /sys/class/net: it still lists the interfaces of the computer.
    script = "tail -n +3 /proc/net/dev; tail -n +2 /proc/net/route; echo; exec python3 -B lab/run.py"
    offline = ["podman", "unshare", "unshare", "--net", "sh", "-c", script]
    done = subprocess.run(offline, cwd=runner.ROOT, capture_output=True, text=True, check=False, timeout=60)
    assert done.returncode == 0, done.stderr
    network, _, told = done.stdout.partition("\n\n")
    assert [line.split(":")[0].strip() for line in network.splitlines()] == ["lo"]  # no other interface, and no route
    assert told.count("lab.done") == 2


@pytest.mark.parametrize("stuck", ["lab-client", "lab-server"])
def test_a_program_that_hangs_is_stopped(monkeypatch, stuck):
    """RUN-3: a run ends by itself, says why, and leaves no container behind."""
    container = runner.container

    def hangs(name, network, certs, *command):
        return container(name, network, certs, *(("sleep", "60") if command[0] == stuck else command))

    monkeypatch.setattr(runner, "container", hangs)
    monkeypatch.setattr(runner, "TIMEOUT", 3)
    began = time.monotonic()
    directory, timeline = run()
    assert time.monotonic() - began < 30
    assert not [e for e in timeline if e["event"] == "lab.done"]
    program = stuck.removeprefix("lab-")
    (late,) = find(timeline, "lab.timeout", program)
    assert late["seconds"] == 3 and began + 3 - runner.EARLY < late["t"] < time.monotonic()
    assert f"{program}: stopped after 3 seconds" in facts(timeline)["The outcome"]
    page = (directory / "handshake.html").read_text()
    assert (
        '"outcome":"not connected"' in page
        and f"{program}: stopped after 3 seconds" in page
        and "stopped: out of time" in page
        and "the lab stopped it" in page
    )
    left = subprocess.run(["podman", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True, check=True)
    assert directory.name not in left.stdout


@pytest.mark.parametrize(
    "choices",
    [{"psk": "same", "fresh": "none", "leak": "later"}, {"psk": "same", "leak": "posing"}, {"psk": "same", "leak": "between"},
     {"tls": "1.3,1.2", "path": "older"}],
    ids=str,
)  # fmt: skip
def test_no_container_of_an_attacker_is_left(own_run, choices):
    """RUN-3: of the client, the server and the attacker."""
    directory, timeline = run(**choices)
    assert find(timeline, "lab.done", "attacker")
    listed = subprocess.run(
        ["podman", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True, check=True
    )
    assert directory.name not in listed.stdout


@pytest.mark.parametrize("took, counts", [(2.0, False), (2.6, False), (2.75, True), (3.0, True), (8.0, True)])
def test_a_limit_that_ends_a_little_early_still_counts(monkeypatch, took, counts):
    """Podman's timer can be up to a quarter of a second early."""
    asked = time.monotonic()
    ended = time.time() + took
    done = subprocess.CompletedProcess([], 0, stdout=f"{ended * 1000:.0f}\n")
    monkeypatch.setattr(runner.subprocess, "run", lambda *_, **__: done)
    monkeypatch.setattr(runner, "TIMEOUT", 3)
    late = runner.stopped("a container", asked)
    assert (late is not None) == counts
    assert not counts or late == pytest.approx(asked + took, abs=0.05)


def test_only_the_program_that_hangs_was_stopped(monkeypatch):
    """The client quits without a word, and the server waits for it in vain."""
    container = runner.container

    def quits(name, network, certs, *command):
        return container(name, network, certs, *(("false",) if command[0] == "lab-client" else command))

    monkeypatch.setattr(runner, "container", quits)
    monkeypatch.setattr(runner, "TIMEOUT", 3)
    assert [e["program"] for e in run()[1] if e["event"] == "lab.timeout"] == ["server"]


LEAF, MIDDLE, ROOT, ANOTHER = "CN=api.example", "CN=Lab Intermediate", "CN=Lab Root", "CN=Another Root"
GOOD_CHAIN = [
    (LEAF, ROOT, "trusted", "other name"),
    (LEAF, MIDDLE, "sent", "issuer"),
    (MIDDLE, ROOT, "trusted", "issuer"),
]


@each_version
@pytest.mark.parametrize(
    "broken, refused, flag, alert, issuers",
    [
        ("expired", LEAF, 0x01, "certificate_expired", GOOD_CHAIN),
        ("not-yet-valid", LEAF, 0x200, "certificate_unknown", GOOD_CHAIN),
        ("wrong-name", LEAF, 0x04, "bad_certificate", GOOD_CHAIN),
        # The next three have the same flag and alert: only the issuers tried
        # tell them apart (patches/0001).
        ("bad-signature", LEAF, 0x08, "unknown_ca",
         [GOOD_CHAIN[0], (LEAF, MIDDLE, "sent", "bad signature"), GOOD_CHAIN[2]]),
        ("missing-intermediate", LEAF, 0x08, "unknown_ca", [GOOD_CHAIN[0], (LEAF, "", "", "no issuer found")]),
        ("untrusted-root", MIDDLE, 0x08, "unknown_ca",
         [(LEAF, ANOTHER, "trusted", "other name"), GOOD_CHAIN[1],
          (MIDDLE, ANOTHER, "trusted", "other name"), (MIDDLE, "", "", "no issuer found")]),
    ],
)  # fmt: skip
def test_a_broken_certificate_is_refused_for_its_own_reason(tls, broken, refused, flag, alert, issuers):
    _, timeline = run("api.example", BOTH, BOTH, tls, broken=broken or "")
    tried = [(e["subject"], e["candidate"], e["source"], e["result"]) for e in find(timeline, "cert.issuer", "client")]
    assert tried == issuers
    problems = {e["subject"]: e["flags"] for e in find(timeline, "cert.checked", "client") if e["flags"]}
    assert problems == {refused: flag}
    assert [(name, enc) for name, enc, _ in seen(timeline, "client", "sent")][1:] == [(f"Alert {alert}", False)]
    assert not find(timeline, "tls.connected", "client")
    # TLS 1.3's server already expects encrypted records, so it can't read an
    # alert in the clear, and never learns the reason.
    last = seen(timeline, "server", "received")[-1][0]
    assert last == ("unreadable record" if tls == "1.3" else f"Alert {alert}")


@each_version
@pytest.mark.parametrize("checks", ["", "no-name"])
def test_a_certificate_for_clients_is_refused_by_the_client(tls, checks):
    """The server sends it as it was issued, and only its use is wrong."""
    directory, timeline = run(tls=tls, broken="wrong-usage-sent", checks=checks)
    issued = x509.load_pem_x509_certificate((directory / "certs" / "api.example.crt").read_bytes())
    sent = next(m["bytes"] for m in messages(timeline, "client") if m["message"] == "Certificate")
    assert issued.public_bytes(serialization.Encoding.DER) in sent
    assert [e["flags"] for e in find(timeline, "cert.checked", "client")] == [0, 0, 0]
    (unfit,) = find(timeline, "cert.unfit", "client")
    alert = next(m for m in messages(timeline, "client") if m["way"] == "sent" and m["message"].startswith("Alert"))
    assert unfit["flags"] == 0x1000 and alert["message"] == "Alert unsupported_certificate"
    assert find(timeline, "cert.checked", "client")[-1]["t"] < unfit["t"] < alert["t"]  # the cause first
    assert not find(timeline, "tls.connected", "client")


@each_version
def test_a_client_that_checks_nothing_takes_a_certificate_for_clients(tls):
    _, timeline = run(tls=tls, broken="wrong-usage-sent", checks="nothing")
    assert find(timeline, "app.answer", "client") and not find(timeline, "cert.unfit", "client")


@each_version
def test_a_certificate_for_clients_is_never_sent(tls):
    _, timeline = run("api.example", BOTH, BOTH, tls, broken="wrong-usage")
    assert sent_and_received(timeline, "client", "server") == ["ClientHello"]
    assert "Alert handshake_failure" in sent_and_received(timeline, "server", "client")
    assert not find(timeline, "cert.checked", "client")


@each_version
@pytest.mark.parametrize(
    "key, ca_key", [("p384", "p384"), ("rsa2048", "p256"), ("p256", "rsa2048"), ("rsa3072", "rsa3072")]
)
def test_each_kind_of_key_works_and_signs_as_its_kind(tls, key, ca_key):
    _, timeline = run("api.example", BOTH, BOTH, tls, key=key, ca_key=ca_key)
    assert not [e for e in timeline if e["event"] in ("lab.failed", "lab.text")]
    sent = {m["message"]: m["fields"] for m in messages(timeline, "server") if m["way"] == "sent"}
    curves = {"ECDSA P-256": "ECDSA secp256r1", "ECDSA P-384": "ECDSA secp384r1"}
    shown = [curves.get(KEYS[k], KEYS[k]) for k in (key, ca_key)]
    assert sent["Certificate"]["keys"] == ", ".join(shown)
    signed = sent["CertificateVerify" if tls == "1.3" else "ServerKeyExchange"]["signature_algorithm"]
    assert signed.startswith("rsa_" if key.startswith("rsa") else "ecdsa_")
    if tls == "1.2":
        assert ("ECDHE_RSA" if key.startswith("rsa") else "ECDHE_ECDSA") in sent["ServerHello"]["cipher_suite"]


@each_version
@pytest.mark.parametrize("count, between", [(0, []), (2, ["CN=Lab Upper Intermediate", "CN=Lab Intermediate"])])
def test_the_chain_is_checked_from_the_root_down(tls, count, between):
    _, timeline = run("api.example", BOTH, BOTH, tls, intermediates=str(count))
    checks = [(e["subject"], e["flags"]) for e in find(timeline, "cert.checked", "client")]
    assert checks == [(name, 0) for name in (ROOT, *between, LEAF)]
    sent = next(m for m in messages(timeline, "server") if m["message"] == "Certificate")
    assert sent["fields"]["subjects"] == ", ".join([LEAF, *reversed(between)])


@each_version
@pytest.mark.parametrize("names, shown", [("both", "shop.example, api.example"), ("wildcard", "*.example")])
def test_one_certificate_serves_both_hosts(tls, names, shown):
    for sni in ("api.example", "shop.example"):
        _, timeline = run(sni, BOTH, BOTH, tls, names=names)
        assert find(timeline, "tls.connected", "client")
        assert [e["flags"] for e in find(timeline, "cert.checked", "client")] == [0, 0, 0]
        sent = next(m for m in messages(timeline, "server") if m["message"] == "Certificate")
        assert sent["fields"]["names"] == shown


@pytest.mark.parametrize(
    "wrong",
    [{"key": "rsa512"}, {"ca_key": "x"}, {"names": "all"}, {"intermediates": "3"}, {"broken": "x"},
     {"intermediates": "0", "broken": "missing-intermediate"}],
    ids=str,
)  # fmt: skip
def test_certificates_that_cannot_be_made_are_refused(wrong):
    with pytest.raises(ValueError):
        run(**wrong)


@pytest.mark.parametrize("groups, server_groups, first, then", [
    ("", "secp256r1", "x25519", "secp256r1"),
    ("secp256r1,x25519", "", "secp256r1", None),
    ("x25519,secp256r1", "x25519,secp256r1", "x25519", None),
])  # fmt: skip
def test_a_wrong_key_share_costs_a_retry(groups, server_groups, first, then):
    _, timeline = run(groups=groups, server_groups=server_groups)
    from_client = sent_and_received(timeline, "client", "server")
    from_server = sent_and_received(timeline, "server", "client")
    hellos = [m["fields"] for m in messages(timeline, "client") if m["message"] == "ClientHello"]
    assert [h["key_share"] for h in hellos] == ([first, then] if then else [first])
    assert from_client.count("ClientHello") == len(hellos)
    assert from_server.count("HelloRetryRequest") == len(hellos) - 1
    assert find(timeline, "tls.connected", "client") and find(timeline, "tls.connected", "server")
    chosen = next(m["fields"] for m in messages(timeline, "server") if m["message"] == "ServerHello")
    assert chosen["key_share"] == (then or first)


@each_version
@pytest.mark.parametrize("key", ["p256", "rsa2048"])
@pytest.mark.parametrize("cipher, name", [("aes128", "AES_128_GCM_SHA256"), ("aes256", "AES_256_GCM_SHA384"),
                                          ("chacha20", "CHACHA20_POLY1305_SHA256")])  # fmt: skip
def test_one_side_can_fix_the_cipher(tls, key, cipher, name):
    side = "ciphers" if key == "p256" else "server_ciphers"
    _, timeline = run(tls=tls, key=key, **{side: cipher})
    assert find(timeline, "tls.connected", "client")
    chosen = next(m["fields"] for m in messages(timeline, "server") if m["message"] == "ServerHello")
    assert chosen["cipher_suite"].endswith(name)


@each_version
def test_no_cipher_in_common_is_a_handshake_failure(tls):
    _, timeline = run(tls=tls, ciphers="aes128", server_ciphers="chacha20")
    assert sent_and_received(timeline, "server", "client") == ["Alert handshake_failure"]
    assert not find(timeline, "tls.connected", "client")


@each_version
def test_no_group_in_common_ends_without_an_alert(tls):
    """RFC 8446 (4.1.1) demands one, but Mbed TLS 4.1.2 sends none. If this
    fails after an update, docs/what-mbedtls-shows.md needs one too."""
    _, timeline = run(tls=tls, groups="secp256r1", server_groups="secp384r1")
    assert not [m for m in messages(timeline, "server") if m["message"].startswith("Alert")]
    assert find(timeline, "lab.failed", "server")[0]["code"] == "-0x6E00"
    assert find(timeline, "lab.failed", "client")[0]["code"] == "-0x7280"  # the connection just ended


def test_whose_order_decides_the_cipher():
    """The page says: the client's in TLS 1.3, the server's in 1.2."""
    _, timeline = run()
    hello = next(m["fields"] for m in messages(timeline, "client") if m["message"] == "ClientHello")
    chosen = next(m["fields"] for m in messages(timeline, "client") if m["message"] == "ServerHello")
    assert chosen["cipher_suite"] == next(
        s for s in hello["cipher_suites"] if s.startswith("TLS_") and "_WITH_" not in s
    )


def client_checks(timeline):
    return [(e["subject"], e["flags"]) for e in find(timeline, "cert.checked", "client")]


@each_version
def test_without_sni_the_server_sends_its_default_certificate(tls):
    _, timeline = run("none", tls=tls)
    hello = next(m["fields"] for m in messages(timeline, "server") if m["message"] == "ClientHello")
    assert "sni" not in hello and not find(timeline, "tls.sni", "server")
    assert client_checks(timeline)[-1] == ("CN=shop.example", 0x04)
    assert find(timeline, "cert.checked", "client")[-1]["expected"] == "api.example"
    assert names(timeline, "client")[-1] == "Alert bad_certificate"
    assert not find(timeline, "tls.connected", "client")


@each_version
def test_without_sni_a_certificate_for_every_host_still_fits(tls):
    _, timeline = run("none", tls=tls, names="both")
    assert client_checks(timeline)[-1][1] == 0 and find(timeline, "app.answer", "client")
    assert not find(timeline, "cert.unchecked", "client")


def test_a_retry_says_no_more_than_the_first_hello():
    """The name to check is set after the hellos, so a second one can't leak it."""
    _, timeline = run("none", server_groups="secp256r1", names="both")
    hellos = [m for m in messages(timeline, "client") if m["message"] == "ClientHello"]
    assert len(hellos) == 2 and not any(b"api.example" in m["bytes"] for m in hellos)
    assert find(timeline, "tls.connected", "client")


@each_version
@pytest.mark.parametrize("checks, broken, skipped", [
    ("no-name", "wrong-name", "name"),
    ("nothing", "wrong-name", "everything"), ("nothing", "untrusted-root", "everything"),
    ("nothing", "expired", "everything"), ("nothing", "bad-signature", "everything"),
])  # fmt: skip
def test_a_client_that_does_not_check_is_fooled(tls, checks, broken, skipped):
    _, timeline = run(tls=tls, checks=checks, broken=broken)
    assert find(timeline, "app.answer", "client") and find(timeline, "lab.done", "client")
    assert [e["skipped"] for e in find(timeline, "cert.unchecked", "client")] == [skipped]
    assert bool(client_checks(timeline)) == (checks == "no-name")
    hello = next(m["fields"] for m in messages(timeline, "client") if m["message"] == "ClientHello")
    assert hello["sni"] == "api.example"  # it says which host it wants all the same


@each_version
@pytest.mark.parametrize("broken, flag", [("expired", 0x01), ("untrusted-root", 0x08), ("bad-signature", 0x08)])
def test_leaving_out_the_name_leaves_the_other_checks(tls, broken, flag):
    _, timeline = run(tls=tls, checks="no-name", broken=broken)
    assert flag in [flags for _, flags in client_checks(timeline)]
    assert not find(timeline, "tls.connected", "client") and not find(timeline, "cert.unchecked", "client")


@each_version
@pytest.mark.parametrize("trusts, broken, checked", [
    ("both", "", [ROOT, MIDDLE, LEAF]),
    ("intermediate", "", [MIDDLE, LEAF]),
    ("intermediate", "missing-intermediate", [MIDDLE, LEAF]),  # the client has the one that the server forgot
])  # fmt: skip
def test_the_client_trusts_what_it_is_told_to(tls, trusts, broken, checked):
    _, timeline = run(tls=tls, trusts=trusts, broken=broken)
    assert client_checks(timeline) == [(name, 0) for name in checked]
    assert find(timeline, "app.answer", "client")


@pytest.mark.parametrize("wrong", [
    {"trusts": "intermediate", "intermediates": "0"}, {"trusts": "both", "broken": "untrusted-root"},
    {"trusts": "intermediate", "broken": "untrusted-root"},
], ids=str)  # fmt: skip
def test_trust_that_contradicts_the_rest_is_refused(wrong):
    with pytest.raises(ValueError, match="trust"):
        run(**wrong)


DEVICE, DEVICES_ROOT = "CN=device-1", "CN=Lab Devices Root"


def names(timeline, program, way="sent"):
    return [m["message"] for m in messages(timeline, program) if m["way"] == way]


@each_version
@pytest.mark.parametrize("auth", ["optional", "required"])
def test_a_client_with_a_good_certificate_is_known_to_the_server(tls, auth):
    _, timeline = run(tls=tls, client_auth=auth, client_cert="good")
    from_client = sent_and_received(timeline, "client", "server")
    sent_and_received(timeline, "server", "client")
    assert from_client.index("Certificate") < from_client.index("CertificateVerify") < from_client.index("Finished")
    checks = [(e["subject"], e["flags"]) for e in find(timeline, "cert.checked", "server")]
    assert checks == [(DEVICES_ROOT, 0), (DEVICE, 0)]
    answer = '{"hello":"world","host":"api.example","client":"CN=device-1"}'
    assert find(timeline, "app.answer", "client")[0]["text"] == answer
    own = next(m for m in messages(timeline, "client") if m["message"] == "Certificate" and m["way"] == "sent")
    assert own["encrypted"] == (tls == "1.3")  # in 1.2, anyone can see which device it is
    asked = next(m["fields"] for m in messages(timeline, "client") if m["message"] == "CertificateRequest")
    assert asked["signature_algorithms"]
    if tls == "1.2":
        assert asked["authorities"] == "Lab Devices Root"


@each_version
def test_a_server_that_does_not_ask_gets_no_certificate(tls):
    _, timeline = run(tls=tls, client_cert="good")
    assert not {"Certificate", "CertificateVerify"} & set(names(timeline, "client"))
    assert "client" not in find(timeline, "app.answer", "client")[0]["text"]


@each_version
@pytest.mark.parametrize("own", ["", "expired", "untrusted", "wrong-usage"])
def test_a_server_that_only_asks_goes_on_but_does_not_know_the_client(tls, own):
    _, timeline = run(tls=tls, client_auth="optional", client_cert=own)
    assert find(timeline, "app.answer", "client")[0]["text"] == '{"hello":"world","host":"api.example"}'


@each_version
@pytest.mark.parametrize(
    "own, flags, alert",
    [
        ("", None, {"1.3": "Alert no_certificate", "1.2": None}),
        ("expired", 0x01, "Alert certificate_expired"),
        ("untrusted", 0x08, "Alert unknown_ca"),
        ("wrong-usage", 0, "Alert unsupported_certificate"),
    ],
)
def test_a_server_that_demands_a_certificate_refuses_the_rest(tls, own, flags, alert):
    _, timeline = run(tls=tls, client_auth="required", client_cert=own)
    assert not find(timeline, "tls.connected", "server") and not find(timeline, "app.request", "server")
    assert not find(timeline, "app.answer", "client")
    checked = [e["flags"] for e in find(timeline, "cert.checked", "server") if e["subject"] == DEVICE]
    assert checked == ([] if flags is None else [flags])
    assert [e["flags"] for e in find(timeline, "cert.unfit", "server")] == ([0x1000] if own == "wrong-usage" else [])
    alert = alert[tls] if isinstance(alert, dict) else alert
    assert [m for m in names(timeline, "server") if m.startswith("Alert")] == ([alert] if alert else [])
    # In TLS 1.3 the client is done before the server has checked, and Mbed
    # TLS's server sends the alert with keys that the client has left behind.
    assert bool(find(timeline, "tls.connected", "client")) == (tls == "1.3")
    last = names(timeline, "client", "received")[-1]
    assert last == ("unreadable record" if tls == "1.3" else alert or "ServerHelloDone")


@each_version
@pytest.mark.parametrize("server_trusts, own, known", [
    ("both", "good", True), ("both", "untrusted", True), ("another", "untrusted", True), ("another", "good", False),
])  # fmt: skip
def test_the_server_knows_only_the_clients_of_the_cas_it_trusts(tls, server_trusts, own, known):
    _, timeline = run(tls=tls, client_auth="required", client_cert=own, server_trusts=server_trusts)
    assert ("CN=device-1" in "".join(e["text"] for e in find(timeline, "app.answer", "client"))) == known
    assert bool(find(timeline, "tls.connected", "server")) == known
    if tls == "1.2":
        asked = next(m["fields"] for m in messages(timeline, "client") if m["message"] == "CertificateRequest")
        both = "Lab Devices Root, Another Devices Root"
        assert asked["authorities"] == (both if server_trusts == "both" else "Another Devices Root")


def test_what_a_killed_run_left_is_removed_by_a_later_one(monkeypatch):
    """Only the lab's own, only if stopped, and only if older than a run gets."""
    label = f"lab-test-{secrets.token_hex(4)}"  # so that the other tests' containers are out of it

    def made(*options):
        command = ["podman", "create", "--pull", "never", *options, runner.IMAGE, "sleep", "30"]
        return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()

    def there(ident):
        return subprocess.run(["podman", "container", "exists", ident], check=False).returncode == 0

    monkeypatch.setattr(runner, "LABEL", label)
    monkeypatch.setitem(runner.CLEARED, "next", 0.0)
    server, another, running = (made("--network", "none", *own) for own in (("--label", label), (), ("--label", label)))
    client = made("--network", f"container:{server}", "--label", label)  # Podman removes a server only after it
    try:
        subprocess.run(["podman", "start", running, client], check=True, capture_output=True)
        subprocess.run(["podman", "stop", "--time", "0", client, server], check=True, capture_output=True)
        runner.clear_left_over()
        assert there(server) and there(client)  # it may be of a run that is going on
        time.sleep(2.1)  # Podman rounds the limit to whole seconds
        monkeypatch.setattr(runner, "LEFT_OVER", "1s")
        run()
        assert there(server) and there(client)  # it has just looked
        monkeypatch.setitem(runner.CLEARED, "next", 0.0)
        run()
        assert [there(c) for c in (server, client, another, running)] == [False, False, True, True]
    finally:
        subprocess.run(["podman", "rm", "--force", "--time", "0", "--ignore", client, server, another, running], check=False, capture_output=True)  # fmt: skip
