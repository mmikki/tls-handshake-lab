"""A setup: everything the learner chooses for a run (CFG-1 to CFG-7). The
web application, the command line and the setup files all use the choices
below, and nothing else is accepted: a file from someone else is data, and
can't ask for anything that the page doesn't offer (SEC-3)."""

from __future__ import annotations

import json
from dataclasses import dataclass

from certificates import BROKEN, KEYS, NAMES, SERVER_TRUSTS, TRUSTS
from certificates import CLIENT as CLIENT_CERTIFICATES


@dataclass(frozen=True)
class Choice:
    title: str
    about: str
    options: dict[str, str]  # value: what the page calls it; the first is the default


def protocols(*others: str) -> dict[str, str]:
    values = ("hello/2,hello/1", "hello/1,hello/2", "hello/2", "hello/1", *others)
    return {v: v.replace(",", ", then ") for v in values}


# Each kind of cipher, as the numbers of its suites: TLS 1.3's, then 1.2's with
# ECDSA and with RSA.
SUITES = {"aes128": (0x1301, 0xC02B, 0xC02F), "aes256": (0x1302, 0xC02C, 0xC030), "chacha20": (0x1303, 0xCCA9, 0xCCA8)}
# The same with a pre-shared key and a fresh key exchange. In TLS 1.2 Mbed TLS
# has one with ChaCha20, and none with AES-GCM.
PSK_SUITES = {"aes128": (0x1301,), "aes256": (0x1302,), "chacha20": (0x1303, 0xCCAC)}
CIPHERS = {
    "": "all that Mbed TLS has",
    "aes128": "AES-128-GCM only",
    "aes256": "AES-256-GCM only",
    "chacha20": "ChaCha20-Poly1305 only",
}
GROUPS = {"x25519": 0x001D, "secp256r1": 0x0017, "secp384r1": 0x0018}


def groups(*values: str) -> dict[str, str]:
    return {"": "all that Mbed TLS has, x25519 first", **{v: v.replace(",", ", then ") for v in values}}


# A client that sends no SNI still wants a host.
NO_SNI, UNSAID = "none", "api.example"
NO_ALPN = "none"

VERSIONS = {"1.3": "TLS 1.3 only", "1.2": "TLS 1.2 only", "1.3,1.2": "TLS 1.3, or 1.2"}

CLIENT = {
    "tls": Choice(
        "TLS versions it offers",
        "TLS 1.3 needs one round trip less than 1.2, and encrypts the certificate. Most clients offer both, for servers "
        "that have only the older one.",
        VERSIONS,
    ),
    "sni": Choice(
        "Host name (SNI)",
        "The host the client asks for, in its first message. The server picks the certificate by it.",
        {"api.example": "api.example", "shop.example": "shop.example",
         "other.example": "other.example, which the server doesn't have",
         NO_SNI: f"none: it wants {UNSAID}, but doesn't say so"},
    ),
    "alpn": Choice(
        "Protocols it offers (ALPN)",
        "What the client can speak once the connection is up. hello/1 answers in text, hello/2 in JSON.",
        {**protocols(), "hello/9": "hello/9, which the server doesn't speak",
         NO_ALPN: "none: the server falls back to hello/1"},
    ),
    "ciphers": Choice(
        "Ciphers it offers",
        "What encrypts the connection once the keys are agreed. In TLS 1.3 this server takes the client's favourite, "
        "in 1.2 its own.",
        CIPHERS,
    ),
    "groups": Choice(
        "Groups it offers",
        "The kinds of key exchange, the favourite first. In TLS 1.3 the client sends a key of the first one at once, "
        "as a guess at what the server takes.",
        groups("x25519,secp256r1", "secp256r1,x25519", "secp256r1", "secp384r1"),
    ),
    "client_cert": Choice(
        "Its own certificate",
        "What the client shows if the server asks who it is. Devices often prove themselves so, instead of with a "
        "password.",
        {"": "none", **CLIENT_CERTIFICATES},
    ),
    "checks": Choice(
        "What it checks",
        "A client must check both: who vouches for the certificate, and that it names the host. Code that leaves one out "
        "works just as well, until someone attacks.",
        {
            "": "who issued the certificate, and its name",
            "no-name": "who issued it, but not its name",
            "nothing": "nothing: it takes any certificate",
        },
    ),
    "trusts": Choice(
        "Whom it trusts",
        "Any CA in the client's list can vouch for any host, so a shorter list leaves fewer to rely on.",
        TRUSTS,
    ),
}  # fmt: skip
SERVER = {
    "server_tls": Choice(
        "TLS versions it takes",
        "It takes the newest that the client offers too. With none in common, the handshake fails.",
        {v: VERSIONS[v] for v in ("1.3,1.2", "1.3", "1.2")},
    ),
    "server_alpn": Choice(
        "Protocols it speaks (ALPN)",
        "The server takes the first of its own that the client offers too: its order decides, not the client's.",
        protocols(),
    ),
    "client_auth": Choice(
        "The client's certificate",
        "With one, the server knows who the client is before it reads a request: mutual TLS.",
        {
            "": "doesn't ask for one",
            "optional": "asks, and goes on without a good one",
            "required": "demands a good one",
        },
    ),
    "server_trusts": Choice(
        "Whom it trusts, for clients",
        "Matters only if it asks for a certificate. The CAs for clients needn't be those for servers, and here they "
        "aren't.",
        SERVER_TRUSTS,
    ),
    "server_ciphers": Choice("Ciphers it takes", "With none in common, the handshake fails.", CIPHERS),
    "server_groups": Choice(
        "Groups it takes",
        "If the client's guess isn't one of them, a TLS 1.3 server asks it to try again with another.",
        groups("x25519,secp256r1", "secp256r1", "secp384r1"),
    ),
}
CERTIFICATES = {
    "names": Choice(
        "Names",
        "The client accepts a certificate only if it names the host that the client asked for.",
        NAMES,
    ),
    "key": Choice(
        "The server's key",
        "The server signs the handshake with it, to prove who it is. RSA keys and signatures are several times larger.",
        KEYS,
    ),
    "intermediates": Choice(
        "Intermediates",
        "CAs between the root, whose key can so be kept offline, and the server. The server sends their certificates.",
        {"1": "one", "0": "none: the root signs the server's certificate", "2": "two"},
    ),
    "ca_key": Choice(
        "The CAs' keys",
        "What the root and the intermediates sign certificates with. It needn't be of the same kind as the server's.",
        KEYS,
    ),
    "broken": Choice(
        "Mistake",
        "With any of these, the handshake should fail, unless the client doesn't check for it. The diagram shows which "
        "check failed, if the client got to one.",
        {"": "none", **BROKEN},
    ),
}
BOTH = {
    "psk": Choice(
        "Pre-shared key",
        "A key that both sides were given beforehand, as small devices often are. It proves who each one is, so nobody "
        "shows a certificate, and what the setup says of certificates doesn't matter.",
        {
            "": "none: they use certificates",
            "same": "both have the same one",
            "other-key": "both have one for device-1, but not the same",
            "unknown": "the server has none for this client",
        },
    ),
    "resume": Choice(
        "Connect again",
        "The server gives the client a ticket, or remembers the session itself. So the next connection can go on from "
        "this one, without certificates or signatures: less to send, and less to compute.",
        {
            "": "no, one connection only",
            "yes": "a second time, with the ticket from the first",
            "lost": "the same, but the server has lost the key to its tickets",
            "id": "a second time, with the session's ID, which the server remembers (TLS 1.2 only)",
            "id-lost": "the same, but the server has forgotten the session",
        },
    ),
}
CHOICES = CLIENT | SERVER | CERTIFICATES | BOTH
DEFAULTS = {name: next(iter(choice.options)) for name, choice in CHOICES.items()}

# Where to start: (title, what to look for, what differs from the defaults).
PRESETS = [
    ("A handshake that works", "Every message, and the client's checks of the certificate.", {}),
    ("Another host, another certificate", "The server picks shop.example's certificate by the SNI.",
     {"sni": "shop.example"}),
    ("A host nobody serves", "The server refuses the name, before it sends any certificate.", {"sni": "other.example"}),
    ("The server's order decides", "The client prefers hello/2, the server hello/1.",
     {"server_alpn": "hello/1,hello/2"}),
    ("The host left unsaid", "Without SNI the server can only guess, and sends another host's certificate.",
     {"sni": NO_SNI}),
    ("No protocol in common", "ALPN fails, and the handshake with it.", {"alpn": "hello/9"}),
    ("A wrong guess", "The client sends an x25519 key, but the server wants secp256r1: one more round trip.",
     {"server_groups": "secp256r1"}),
    ("No cipher in common", "The client offers only AES-128, and the server takes only ChaCha20.",
     {"ciphers": "aes128", "server_ciphers": "chacha20"}),
    ("A forged certificate", "The signature doesn't verify. The server never learns why the client left.",
     {"broken": "bad-signature"}),
    ("A forgotten intermediate", "An easy mistake to make on a real server: the chain has a gap.",
     {"broken": "missing-intermediate"}),
    ("A certificate for something else", "It is good, but for clients. The server sends it anyway, and the client refuses it.",
     {"broken": "wrong-usage-sent"}),
    ("A name nobody checked", "A CA vouches for the certificate, but for another host. The client doesn't notice.",
     {"broken": "wrong-name", "checks": "no-name"}),
    ("A client that checks nothing", "Everything is encrypted, and anyone could be at the other end.",
     {"broken": "untrusted-root", "checks": "nothing"}),
    ("One certificate for every host", "*.example covers shop.example too, so both hosts get the same certificate.",
     {"sni": "shop.example", "names": "wildcard"}),
    ("A longer chain, in RSA", "Two intermediates to check, and a Certificate message several times larger.",
     {"key": "rsa3072", "ca_key": "rsa3072", "intermediates": "2"}),
    ("The client proves itself too", "Mutual TLS: the server asks, and the client shows a certificate and signs.",
     {"client_auth": "required", "client_cert": "good"}),
    ("A client without a certificate", "The server demands one. In TLS 1.3 the client believes it is connected, and then isn't.",
     {"client_auth": "required"}),
    ("Connect again, for less", "The second connection shows a ticket from the first, and skips the certificates.",
     {"resume": "yes"}),
    ("A ticket nobody can open", "The server was started again and has a new key, so they do the whole handshake over.",
     {"resume": "lost"}),
    ("The server remembers", "TLS 1.2 without a ticket: the client shows the session's ID, and the server looks it up.",
     {"tls": "1.2", "resume": "id"}),
    ("Who was that client again?", "Mutual TLS, and a ticket. After it, this server no longer knows the client.",
     {"client_auth": "required", "client_cert": "good", "resume": "yes"}),
    ("A key instead of certificates", "Both have the same key from before. It proves who they are, and nobody signs.",
     {"psk": "same"}),
    ("The right name, the wrong key", "The client says it is device-1, but its key isn't the one the server has for it.",
     {"psk": "other-key"}),
    ("An older server", "The client offers TLS 1.3 and 1.2. The server has only 1.2, so that is what they speak.",
     {"tls": "1.3,1.2", "server_tls": "1.2"}),
    ("No version in common", "The client has only TLS 1.2, and the server no longer takes it: it refuses at once.",
     {"tls": "1.2", "server_tls": "1.3"}),
    ("The older handshake", "TLS 1.2: more round trips, and the certificate is there for anyone to read.",
     {"tls": "1.2"}),
]  # fmt: skip

KIND, VERSION = "tls-handshake-lab setup", 1
MOST_BYTES = 10_000  # of a setup file, or of a form


def checked(given: dict) -> dict[str, str]:
    """A whole setup: what is given, and the defaults for the rest. Raises
    ValueError, with a text for the learner, for anything else."""
    for name, value in given.items():
        if name not in CHOICES:
            raise ValueError(f"The lab has no choice called {name!r}.")
        if not isinstance(value, str) or value not in CHOICES[name].options:
            raise ValueError(f"{value!r} isn't one of the lab's choices for {name!r}.")
    setup = DEFAULTS | given
    if setup["broken"] == "missing-intermediate" and setup["intermediates"] == "0":
        raise ValueError("There is no intermediate to forget: choose one or two, or another mistake.")
    if setup["trusts"] == "intermediate" and setup["intermediates"] == "0":
        raise ValueError("There is no intermediate to trust: choose one or two, or trust the root.")
    if setup["trusts"] and setup["broken"] == "untrusted-root":
        raise ValueError(f"The mistake says that {BROKEN['untrusted-root']}, so leave whom it trusts at Lab Root.")
    if setup["psk"] and (setup["broken"] or setup["client_auth"]):
        what = "make a mistake in" if setup["broken"] else "ask the client for"
        raise ValueError(f"With a pre-shared key there is no certificate to {what}: choose one or the other.")
    return setup


def agreed(setup: dict[str, str]) -> str | None:
    """The version of TLS that the two sides will speak: the newest that both have."""
    return max(set(setup["tls"].split(",")) & set(setup["server_tls"].split(",")), default=None)


def dump(setup: dict[str, str]) -> str:
    """The setup as a file: every choice, so that it means the same later."""
    return json.dumps({"kind": KIND, "version": VERSION, "setup": setup}, indent=2) + "\n"


def load(data: bytes) -> dict[str, str]:
    """The setup in a file. A choice it doesn't name has its default, so that
    a file from before the choice existed still opens."""

    def once(pairs: list[tuple[str, object]]) -> dict:
        if len({key for key, _ in pairs}) < len(pairs):
            raise ValueError("The file names something twice.")
        return dict(pairs)

    if len(data) > MOST_BYTES:
        raise ValueError("The file is too long for a setup.")
    try:
        found = json.loads(data.decode("utf-8"), object_pairs_hook=once)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("The file isn't JSON.") from None
    if not isinstance(found, dict) or found.get("kind") != KIND or not isinstance(found.get("setup"), dict):
        raise ValueError("The file isn't a setup of this lab.")
    if found.get("version") != VERSION or type(found["version"]) is not int:
        raise ValueError(f"The file is of another version than {VERSION}, which this lab reads.")
    if set(found) != {"kind", "version", "setup"}:
        raise ValueError("The file has something besides a setup.")
    return checked(found["setup"])
