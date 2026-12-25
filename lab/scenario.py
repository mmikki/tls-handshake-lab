"""A setup: everything the learner chooses for a run (CFG-1 to CFG-7). The
web application, the command line and the setup files all use the choices
below, and nothing else is accepted: a file from someone else is data, and
can't ask for anything that the page doesn't offer (SEC-3). A few choices take
a value of the learner's own: a host's name, a certificate's subject or a date.
Each has one strict form, which leaves no room for an option of a program, a
path or markup."""

from __future__ import annotations

import datetime
import json
import re
from collections.abc import Callable
from dataclasses import dataclass

from certificates import (
    BROKEN,
    CA_USAGE,
    CLIENT_USAGE,
    INTERMEDIATES,
    KEY_USAGE,
    KEYS,
    LISTS,
    NAMES,
    SERVER_TRUSTS,
    TRUSTS,
    USAGE,
)
from certificates import CLIENT as CLIENT_CERTIFICATES


@dataclass(frozen=True)
class Own:
    """A value of the learner's own, beside a choice's options."""

    about: str  # what to write
    read: Callable[[str], str]  # the value as the lab keeps it, or a ValueError with a text for the learner
    most: int  # characters
    kind: str = "text"  # of the page's field


@dataclass(frozen=True)
class Choice:
    title: str
    about: str
    options: dict[str, str]  # value: what the page calls it; the first is the default
    own: Own | None = None

    def says(self, value: str) -> str:
        """What the page calls a value."""
        return self.options.get(value, value.replace(",", ", "))


LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
HOST = re.compile(rf"(?:{LABEL}\.)+(?=[a-z0-9-]*[a-z]){LABEL}")  # an IP address isn't one
NAME = re.compile(rf"\*\.{LABEL}")
SUBJECT = re.compile(r"[A-Za-z0-9*](?:[A-Za-z0-9 .*_-]*[A-Za-z0-9.])?")
MOST_HOSTS, MOST_NAMES, LONGEST = 4, 8, 60


def host(value: str) -> str:
    if len(value) > LONGEST or not HOST.fullmatch(value):
        raise ValueError(
            f"{value[:LONGEST]!r} isn't a host's name for the lab: small letters, digits and hyphens, in two or more parts "
            f"with dots between, such as www.shop.example, and {LONGEST} characters at most."
        )
    return value


def alternative(value: str) -> str:
    """A name in a certificate: a host's, or *. and what follows, which can be a single part."""
    if value.startswith("*."):
        if len(value) > LONGEST or not NAME.fullmatch(value):
            host(value[2:])
        return value
    return host(value)


def several(read: Callable[[str], str], most: int) -> Callable[[str], str]:
    def each(value: str) -> str:
        found = [read(part.strip(" ")) for part in value.split(",")]
        if len(found) > most or len(set(found)) < len(found):
            raise ValueError(f"Give each name once, and {most} at most.")
        return ",".join(found)

    return each


def subject(value: str) -> str:
    if len(value) > LONGEST or not SUBJECT.fullmatch(value):
        raise ValueError(
            f"{value[:LONGEST]!r} isn't a subject for the lab: letters, digits, spaces, and any of . - _ *, and {LONGEST} "
            "characters at most."
        )
    return value


def date(value: str) -> str:
    if re.fullmatch(r"20[0-9]{2}-[0-9]{2}-[0-9]{2}", value):
        try:
            return datetime.date.fromisoformat(value).isoformat()
        except ValueError:
            pass
    raise ValueError(f"{value[:LONGEST]!r} isn't a date for the lab: write it as 2026-12-24, from 2000 to 2099.")


def protocols(*others: str) -> dict[str, str]:
    values = ("hello/2,hello/1", "hello/1,hello/2", "hello/2", "hello/1", *others)
    return {v: v.replace(",", ", then ") for v in values}


# Each kind of cipher, as the numbers of its suites: TLS 1.3's, then 1.2's with
# ECDSA and with RSA.
SUITES = {"aes128": (0x1301, 0xC02B, 0xC02F), "aes256": (0x1302, 0xC02C, 0xC030), "chacha20": (0x1303, 0xCCA9, 0xCCA8)}
# The same with a pre-shared key and a fresh key exchange. In TLS 1.2 Mbed TLS
# has one with ChaCha20, and none with AES-GCM.
PSK_SUITES = {"aes128": (0x1301,), "aes256": (0x1302,), "chacha20": (0x1303, 0xCCAC)}
# And with the pre-shared key alone.
ALONE_SUITES = {"aes128": (0x1301, 0x00A8), "aes256": (0x1302, 0x00A9), "chacha20": (0x1303, 0xCCAB)}
CIPHERS = {
    "": "all that Mbed TLS has",
    "aes128": "AES-128-GCM only",
    "aes256": "AES-256-GCM only",
    "chacha20": "ChaCha20-Poly1305 only",
}
GROUPS = {"x25519": 0x001D, "secp256r1": 0x0017, "secp384r1": 0x0018}


def groups(*values: str) -> dict[str, str]:
    return {"": "all that Mbed TLS has, x25519 first", **{v: v.replace(",", ", then ") for v in values}}


NO_SNI = "none"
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
         "other.example": "other.example, which the server has only if you give it one",
         NO_SNI: "none: it wants the last of the server's hosts, but doesn't say so"},
        Own("a host's name", host, LONGEST),
    ),
    "alpn": Choice(
        "Protocols it offers (ALPN)",
        "What the client can speak once the connection is up. hello/1 answers in text, hello/2 in JSON.",
        {**protocols(), "hello/9": "hello/9, which the server doesn't speak",
         NO_ALPN: "none"},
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
    "lists": Choice(
        "Lists of revoked certificates",
        "A CA can take back a certificate before its time is over, say because its key was stolen. The certificate itself "
        "doesn't change, so a client can tell only from the CA's list (CRL), and it has to fetch new ones in time.",
        LISTS,
    ),
}  # fmt: skip
SERVER = {
    "hosts": Choice(
        "Hosts it serves",
        "One server can answer for several names, each with a certificate. The first is its default, for a client that "
        "doesn't say which it wants.",
        {"shop.example,api.example": "shop.example and api.example", "api.example": "api.example only"},
        Own(f"names, with commas between, {MOST_HOSTS} at most", several(host, MOST_HOSTS), MOST_HOSTS * (LONGEST + 2)),
    ),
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
    "no_alpn": Choice(
        "A client without ALPN",
        "Such a client may be old, or mean another protocol. A server that guesses can be made to take a message of one "
        "protocol for one of another.",
        {"": "it speaks hello/1 with it", "refuse": "it refuses it"},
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
DATE = Own("a date, as 2026-12-24", date, 10, "date")
WHOM = Own("any name", subject, LONGEST)
SEVERAL = Own(
    f"names for one certificate, such as *.shop.example, {MOST_NAMES} at most",
    several(alternative, MOST_NAMES),
    MOST_NAMES * (LONGEST + 2),
)


def dates(prefix: str, title: str, whose: str) -> dict[str, Choice]:
    """The two days that say when a certificate is valid."""
    return {
        f"{prefix}_from": Choice(
            f"{title} valid from",
            f"The first day of {whose}, in UTC. Left empty, it is an hour ago.",
            {"": "an hour ago"},
            DATE,
        ),
        f"{prefix}_until": Choice(
            f"{title} valid until",
            "The last day, in UTC. Left empty, it is a day from now.",
            {"": "a day from now"},
            DATE,
        ),
    }


CERTIFICATES = {
    "names": Choice(
        "Names",
        "The client accepts a certificate only if it names the host that the client asked for. The names are in a list of "
        "their own in it (subjectAltName), and the subject is only for people to read.",
        NAMES,
        SEVERAL,
    ),
    "subject": Choice(
        "The server's subject",
        "Whom the certificate says it is for, in words (its common name). Left empty, it is the host's name, or Lab Server "
        "if one certificate is for all.",
        {"": "the host's name, or Lab Server"},
        WHOM,
    ),
    "valid_from": Choice(
        "Valid from",
        "The first day of the server's certificate, in UTC. Left empty, it is valid from an hour ago.",
        {"": "an hour ago"},
        DATE,
    ),
    "valid_until": Choice(
        "Valid until",
        "The last day, in UTC. Left empty, it is valid for one more day. A setup that you save keeps its dates, and its "
        "certificate runs out as a real one does.",
        {"": "a day from now"},
        DATE,
    ),
    "key": Choice(
        "The server's key",
        "The server signs the handshake with it, to prove who it is. RSA keys and signatures are several times larger.",
        KEYS,
    ),
    "usage": Choice(
        "Meant for",
        "In which role it may be shown (its extended key usage). A client looks for servers in it.",
        USAGE,
    ),
    "key_usage": Choice(
        "What its key may do",
        "Its key usage. The server signs with the key, so if the certificate says something else only, Mbed TLS's server "
        "doesn't use it.",
        KEY_USAGE,
    ),
    "broken": Choice(
        "Mistake",
        "With any of these, the handshake should fail, unless the client doesn't check for it. The diagram shows which "
        "check failed, if the client got to one.",
        {"": "none", **BROKEN},
    ),
}
AUTHORITIES = {
    "root_subject": Choice(
        "The root's subject",
        "The name of the CA that the client trusts. Each certificate names its issuer, and that is how the client finds the "
        "next one up.",
        {"": "Lab Root"},
        WHOM,
    ),
    **dates("root", "The root is", "the root's certificate"),
    "intermediates": Choice(
        "Intermediates",
        "CAs between the root, whose key can so be kept offline, and the server. The server sends their certificates.",
        {"1": "one", "0": "none: the root signs the server's certificate", "2": "two"},
    ),
    "intermediate_subject": Choice(
        "The intermediate's subject",
        "Of the one that signs the server's certificate. A second one, above it, is always Lab Upper Intermediate.",
        {"": "Lab Intermediate"},
        WHOM,
    ),
    **dates("intermediate", "The intermediates are", "the intermediates' certificates"),
    "ca_key": Choice(
        "The CAs' keys",
        "What the root and the intermediates sign certificates with. It needn't be of the same kind as the server's.",
        KEYS,
    ),
    "ca_usage": Choice(
        "What the CAs' keys may do",
        "The key usage of the root and the intermediates. A CA's should say that it signs certificates. If it says something "
        "else only, what it signed doesn't count.",
        CA_USAGE,
    ),
}
DEVICE = {
    "client_subject": Choice(
        "The client's subject",
        "Whom the certificate is for. The server reads the client's name here.",
        {"": "device-1"},
        WHOM,
    ),
    "client_names": Choice(
        "Names",
        "A client's certificate can have a list of names too, but this server doesn't look at it.",
        {"": "none"},
        SEVERAL,
    ),
    **dates("client", "The client's is", "the client's certificate"),
    "client_key": Choice(
        "The client's key", "The client signs the handshake with it, if the server asks for its certificate.", KEYS
    ),
    "client_usage": Choice(
        "Meant for",
        "In which role it may be shown (its extended key usage). A server looks for clients in it.",
        CLIENT_USAGE,
    ),
    "client_key_usage": Choice(
        "What its key may do",
        "Its key usage. The client signs with the key, so the server wants signatures in it, or nothing said.",
        KEY_USAGE,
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
    "fresh": Choice(
        "Fresh keys besides the pre-shared one",
        "With a pre-shared key, a fresh key exchange can be left out: less to compute, for a small device. But then "
        "everything hangs on that one key, for past connections too.",
        {
            "": "yes: they do a key exchange too",
            "none": "no: every key is made from the pre-shared one alone",
        },
    ),
    "leak": Choice(
        "The pre-shared key leaks",
        "A device may be stolen or taken apart, and its key read from it. Whoever has the key can use it from then on. And "
        "someone on the path may have recorded connections before that, and kept them.",
        {
            "": "no",
            "later": "someone who recorded the connection gets the key afterwards",
            "posing": "someone gets the key, and connects as the client",
            "between": "someone on the path gets the key, and stands between the two",
        },
    ),
    "stolen": Choice(
        "The key of the server's certificate is stolen",
        "The server proves with it that the certificate is its own. Whoever breaks into the server, or finds a backup, can prove "
        "the same. A CA can revoke the certificate then, but the client must have its list.",
        {
            "": "no",
            "later": "someone who recorded the connection gets the key afterwards",
            "between": "someone on the path has the key, and stands between the two",
        },
    ),
    "stolen_ca": Choice(
        "The key of a CA is stolen",
        "Whoever has it can make a certificate for any host, and needs nothing from the server. In the lab they are on the path, and "
        "stand between the two. It has happened: in 2011 someone broke into the CA DigiNotar, and made certificates for Google's hosts.",
        {
            "": "no",
            "intermediate": "that of the intermediate that signed the server's certificate",
            "root": "that of the root (Lab Root)",
        },
    ),
    "stolen_client": Choice(
        "The key of the client's certificate is stolen",
        "A device is easier to get at than a server: it may be stolen, sold or thrown away with its key still in it. The server "
        "must ask the client for a certificate. A CA can revoke that one too, but the server must have its list.",
        {
            "": "no",
            "posing": "someone gets the key, and connects as the client",
            "revoked": "the same, but the CA revokes the certificate first, and the server gets its list",
        },
    ),
    "path": Choice(
        "Someone on the path",
        "Whoever runs a network between the two can change what passes. The first messages are in the clear, so they can try "
        "to make the two speak an older TLS, whose weaknesses they may know. The client must offer both versions.",
        {
            "": "changes nothing",
            "older": "strikes TLS 1.3 out of the client's offer",
            "unmarked": "the same, and wipes out the mark by which the server would tell of it",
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
    "early": Choice(
        "Early data (0-RTT)",
        "With a ticket, a TLS 1.3 client can send its request at once, before the server has answered. That saves a round "
        "trip, but someone on the path can send a copy of it later, and TLS doesn't stop them. If the copy comes seven seconds "
        "later, the run takes that much longer.",
        {
            "": "none: the request waits for the handshake",
            "yes": "the second connection's request is sent at once, and the server takes it",
            "refused": "it is sent at once, but the server doesn't take it so",
            "replayed": "it is sent at once, and someone on the path sends it again",
            "once": "the same, but the server takes each ticket only once",
            "late": "it is sent at once, and someone on the path sends it again seven seconds later",
        },
    ),
}
CHOICES = CLIENT | SERVER | CERTIFICATES | AUTHORITIES | DEVICE | BOTH
DEFAULTS = {name: next(iter(choice.options)) for name, choice in CHOICES.items()}

# Where to start, in an order to learn from: groups of lessons, as (title, what
# they are about, lessons), and each lesson as (title, what to look for, what
# differs from the defaults).
LESSONS = [
    ("Start here", "A client and a server that get along, in TLS 1.3 and in 1.2. The rest changes something in these.", [
        ("A handshake that works", "Every message, from the hello to the answer. Tick \"Checks of the certificates\" above the diagram to see how the client checks who the server is.", {}),
        ("The older handshake", "TLS 1.2: more round trips, and the certificate is there for anyone to read.",
         {"tls": "1.2"}),
    ]),
    ("The host's name", "The client says which host it wants, and checks that the certificate names it.", [
        ("Another host, another certificate", "The server picks shop.example's certificate by the SNI.",
         {"sni": "shop.example"}),
        ("A host nobody serves", "The server refuses the name, before it sends any certificate.", {"sni": "other.example"}),
        ("The host left unsaid", "Without SNI the server can only guess, and sends another host's certificate.",
         {"sni": NO_SNI}),
        ("One certificate for every host", "*.example covers shop.example too, so both hosts get the same certificate.",
         {"sni": "shop.example", "names": "wildcard"}),
        ("One part too many", "The * stands for one part of a name, so *.example doesn't cover www.shop.example.",
         {"hosts": "shop.example,www.shop.example", "sni": "www.shop.example", "names": "wildcard"}),
        ("The name in its old place", "Only the subject names the host. Mbed TLS still takes that, and browsers no longer do.",
         {"names": "subject"}),
    ]),
    ("What the two agree on", "The client offers versions, ciphers, groups and protocols. The server chooses, if it can.", [
        ("A wrong guess", "The client sends an x25519 key, but the server wants secp256r1: one more round trip.",
         {"server_groups": "secp256r1"}),
        ("No cipher in common", "The client offers only AES-128, and the server takes only ChaCha20.",
         {"ciphers": "aes128", "server_ciphers": "chacha20"}),
        ("The server's order decides", "The client prefers hello/2, the server hello/1.",
         {"server_alpn": "hello/1,hello/2"}),
        ("No protocol in common", "ALPN fails, and the handshake with it.", {"alpn": "hello/9"}),
        ("A protocol left unsaid", "The client names none, and this server doesn't guess: it refuses.",
         {"alpn": NO_ALPN, "no_alpn": "refuse"}),
        ("An older server", "The client offers TLS 1.3 and 1.2. The server has only 1.2, so that is what they speak.",
         {"tls": "1.3,1.2", "server_tls": "1.2"}),
        ("No version in common", "The client has only TLS 1.2, and the server no longer takes it: it refuses at once.",
         {"tls": "1.2", "server_tls": "1.3"}),
    ]),
    ("Is the certificate good?", "The client checks each one up to a CA (certificate authority) that it trusts, or should.", [
        ("A longer chain, in RSA", "Two intermediates to check, and a Certificate message several times larger.",
         {"key": "rsa3072", "ca_key": "rsa3072", "intermediates": "2"}),
        ("A forged certificate", "The signature doesn't verify. The server never learns why the client left.",
         {"broken": "bad-signature"}),
        ("A forgotten intermediate", "An easy mistake to make on a real server: the chain has a gap.",
         {"broken": "missing-intermediate"}),
        ("A CA out of date", "The server's own certificate is good, but the one above it has run out. The client refuses all the same.",
         {"intermediate_from": "2023-01-01", "intermediate_until": "2025-12-31"}),
        ("A certificate for something else", "It is good, but for clients. The server sends it anyway, and the client refuses it.",
         {"broken": "wrong-usage-sent"}),
        ("A name nobody checked", "A CA vouches for the certificate, but for another host. The client doesn't notice.",
         {"broken": "wrong-name", "checks": "no-name"}),
        ("A client that checks nothing", "Everything is encrypted, and anyone could be at the other end.",
         {"broken": "untrusted-root", "checks": "nothing"}),
    ]),
    ("Revoked certificates", "A CA can take a certificate back, but the client has to find out.", [
        ("Revoked, and nobody looked", "The CA has taken the certificate back. Nothing in it says so, and the client doesn't notice.",
         {"broken": "revoked"}),
        ("Revoked, and on the list", "The same certificate, but the client has the CA's list, and finds it there.",
         {"broken": "revoked", "lists": "new"}),
        ("A list that has run out", "The certificate is good. But the client's list is too old to tell, so it refuses.",
         {"lists": "old"}),
    ]),
    ("A stolen private key", "The key of the server's certificate shows who the server is. Now someone else has it too.", [
        ("The real certificate, in the wrong hands", "Someone in between has the server's certificate and its key. The client checks everything, and notices nothing.",
         {"stolen": "between"}),
        ("Stolen, revoked, and on the list", "The same attacker. But the CA has revoked the certificate, and the client has its list, so it refuses them.",
         {"stolen": "between", "broken": "revoked", "lists": "new"}),
        ("Stolen too late to read", "Someone recorded the connection and gets the key later. The server only signed with it, so it opens nothing.",
         {"stolen": "later"}),
    ]),
    ("A CA's stolen key", "A CA can vouch for any host. So can whoever has its key, and the server's own key is safe all the while.", [
        ("A certificate made to order", "Someone in between has the intermediate's key, and makes a certificate for the host. The client checks everything, and notices nothing.",
         {"stolen_ca": "intermediate"}),
        ("The CA itself, revoked", "The root has revoked the intermediate, and the client has its list. It refuses the attacker, and would refuse the real server too.",
         {"stolen_ca": "intermediate", "broken": "revoked-intermediate", "lists": "new"}),
        ("The root's own key", "The client has a new list from each CA, and they don't help: nobody is above the root to revoke it.",
         {"stolen_ca": "root", "lists": "new"}),
    ]),
    ("A certificate for the client", "The server can ask who the client is, too.", [
        ("The client proves itself too", "Mutual TLS: the server asks, and the client shows a certificate and signs.",
         {"client_auth": "required", "client_cert": "good"}),
        ("A client without a certificate", "The server demands one. In TLS 1.3 the client believes it is connected, and then isn't.",
         {"client_auth": "required"}),
        ("The device's key, in other hands", "Someone else has the client's certificate and key, and connects after it. The server greets them as the device.",
         {"client_auth": "required", "client_cert": "good", "stolen_client": "posing"}),
        ("The device's key, revoked in time", "The same, but first the CA revokes the certificate, and the server gets its list. It refuses them.",
         {"client_auth": "required", "client_cert": "good", "stolen_client": "revoked"}),
    ]),
    ("Connecting again", "The two have met before, and can leave out part of the handshake.", [
        ("Connect again, for less", "The second connection shows a ticket from the first, and skips the certificates.",
         {"resume": "yes"}),
        ("A ticket nobody can open", "The server was started again and has a new key, so they do the whole handshake over.",
         {"resume": "lost"}),
        ("The server remembers", "TLS 1.2 without a ticket: the client shows the session's ID, and the server looks it up.",
         {"tls": "1.2", "resume": "id"}),
        ("Who was that client again?", "Mutual TLS, and a ticket. After it, this server no longer knows the client.",
         {"client_auth": "required", "client_cert": "good", "resume": "yes"}),
    ]),
    ("Early data", "A request that comes before the handshake is over, and someone who sends a copy of it.", [
        ("A request sent at once", "Early data (0-RTT): the client has a ticket, so it doesn't wait for the server before it asks.",
         {"resume": "yes", "early": "yes"}),
        ("Too early for this server", "It doesn't take early data any more, so the client sends its request again after the handshake.",
         {"resume": "yes", "early": "refused"}),
        ("One order, done twice", "Someone on the path sends the client's first bytes again. They can't read them, and the server obeys.",
         {"resume": "yes", "early": "replayed"}),
        ("Each ticket only once", "The same copy, sent to a server that remembers which tickets were used. It does the order once.",
         {"resume": "yes", "early": "once"}),
        ("A copy that comes too late", "The attacker waits for seven seconds. The ticket's age gives them away, and the server does the order once.",
         {"resume": "yes", "early": "late"}),
    ]),
    ("A pre-shared key", "Both sides were given the same key beforehand. Then it leaks.", [
        ("A key instead of certificates", "Both have the same key from before. It proves who they are, and nobody signs.",
         {"psk": "same"}),
        ("The right name, the wrong key", "The client says it is device-1, but its key isn't the one the server has for it.",
         {"psk": "other-key"}),
        ("The key leaks, and nothing is lost", "Someone recorded the connection and gets the key later. The fresh key exchange keeps it closed.",
         {"psk": "same", "leak": "later"}),
        ("The key leaks, and all is read", "The same, but they left out the key exchange. Now the recording opens.",
         {"psk": "same", "fresh": "none", "leak": "later"}),
        ("The key leaks, and anyone can be device-1", "Someone else connects with the key. The server greets them as the device, and fresh keys don't help.",
         {"psk": "same", "leak": "posing"}),
        ("The key leaks, and someone is in between", "Each side takes them for the other. The client asks for a greeting, and the server does an order.",
         {"psk": "same", "leak": "between"}),
    ]),
    ("Forcing an older TLS", "Someone on the path, without any key, changes what the two say in the clear.", [
        ("TLS 1.3, struck out", "Someone on the path takes it out of the client's offer. The server marks its answer, and the client stops.",
         {"tls": "1.3,1.2", "path": "older"}),
        ("The mark wiped out too", "They also remove the server's mark. But the server signs what it sent, and the client notices.",
         {"tls": "1.3,1.2", "path": "unmarked"}),
        ("No mark to wipe out", "The server has only TLS 1.2, and leaves no mark. But each side saw another hello, so their keys differ.",
         {"tls": "1.3,1.2", "server_tls": "1.2", "path": "older"}),
    ]),
]  # fmt: skip
PRESETS = [lesson for _, _, lessons in LESSONS for lesson in lessons]

KIND, VERSION = "tls-handshake-lab setup", 1
MOST_BYTES = 10_000  # of a setup file, or of a form


def checked(given: dict) -> dict[str, str]:
    """A whole setup: what is given, and the defaults for the rest. Raises
    ValueError, with a text for the learner, for anything else."""
    setup = dict(DEFAULTS)
    for name, value in given.items():
        if name not in CHOICES:
            raise ValueError(f"The lab has no choice called {name!r}.")
        choice = CHOICES[name]
        if isinstance(value, str) and value not in choice.options and choice.own:
            value = choice.own.read(value)
        elif not isinstance(value, str) or value not in choice.options:
            raise ValueError(f"{value!r} isn't one of the lab's choices for {name!r}.")
        setup[name] = value
    if setup["broken"] == "missing-intermediate" and setup["intermediates"] == "0":
        raise ValueError("There is no intermediate to forget: choose one or two, or another mistake.")
    if setup["trusts"] == "intermediate" and setup["intermediates"] == "0":
        raise ValueError("There is no intermediate to trust: choose one or two, or trust the root.")
    if setup["broken"] == "revoked-intermediate" and setup["intermediates"] == "0":
        raise ValueError("There is no intermediate to revoke: choose one or two, or another mistake.")
    if setup["trusts"] and setup["broken"] == "untrusted-root":
        raise ValueError(f"The mistake says that {BROKEN['untrusted-root']}, so leave whom it trusts at the root.")
    if setup["trusts"] == "intermediate" and setup["broken"] == "revoked-intermediate":
        raise ValueError(
            "A client that trusts the intermediate itself doesn't ask whether anyone has revoked it: let it trust the root, or choose another mistake."
        )
    if setup["stolen_ca"] == "intermediate" and setup["intermediates"] == "0":
        raise ValueError("There is no intermediate whose key could be stolen: choose one or two, or the root's key.")
    if setup["stolen_ca"] and any(setup[name] for name in ("psk", "resume", "path", "stolen", "stolen_client")):
        raise ValueError(
            "The lab shows a CA's stolen key with certificates, a single connection and one attacker: leave out the pre-shared key and whoever else is there, and don't connect again."
        )
    for whose in ("valid", "root", "intermediate", "client"):
        if setup[f"{whose}_from"] and "" < setup[f"{whose}_until"] < setup[f"{whose}_from"]:
            what = {"valid": "server", "client": "client"}.get(whose, whose)
            raise ValueError(f"The last day of the {what}'s certificate is before its first.")
    if setup["broken"] in ("expired", "not-yet-valid") and (setup["valid_from"] or setup["valid_until"]):
        raise ValueError(f"The mistake says that {BROKEN[setup['broken']]}, so leave its dates empty.")
    if setup["broken"].startswith("wrong-usage") and (setup["usage"] or setup["key_usage"]):
        raise ValueError(f"The mistake says that {BROKEN[setup['broken']]}, so leave what it is for to the lab.")
    if setup["client_cert"] in ("expired", "wrong-usage"):
        about = (
            ("client_from", "client_until")
            if setup["client_cert"] == "expired"
            else ("client_usage", "client_key_usage")
        )
        if any(setup[name] for name in about):
            what = "its dates" if setup["client_cert"] == "expired" else "what it is for"
            raise ValueError(
                f"The client's certificate is {CLIENT_CERTIFICATES[setup['client_cert']]}, so leave {what} to the lab."
            )
    upper, lower = INTERMEDIATES[2]
    names = [setup["root_subject"] or "Lab Root", upper, setup["intermediate_subject"] or lower]
    if len(set(names)) < len(names):
        raise ValueError(f"The CAs need a name each, and there are {', '.join(names)}.")
    if setup["broken"] == "wrong-name" and setup["names"] not in ("own", "both", "wildcard"):
        raise ValueError(f"The mistake says that {BROKEN['wrong-name']}, so leave its names to the lab.")
    if setup["psk"] and (setup["broken"] or setup["client_auth"]):
        what = "make a mistake in" if setup["broken"] else "ask the client for"
        raise ValueError(f"With a pre-shared key there is no certificate to {what}: choose one or the other.")
    if setup["fresh"] and not setup["psk"]:
        raise ValueError(
            "Without a pre-shared key, the key exchange is all that the keys are made from: it can't be left out."
        )
    if setup["leak"] and (setup["psk"] != "same" or setup["resume"]):
        raise ValueError(
            "The key can leak only if both sides have the same one, and the lab shows it with a single connection of the client's: don't connect again."
        )
    if setup["path"] and (setup["tls"] != "1.3,1.2" or setup["server_tls"] == "1.3"):
        raise ValueError(
            "Someone on the path strikes out TLS 1.3 so that the two speak 1.2: the client has to offer both, and the server to take 1.2."
        )
    if setup["stolen"] and (setup["psk"] or setup["resume"] or setup["path"]):
        raise ValueError(
            "The lab shows a stolen key with certificates, a single connection and one attacker: leave out the pre-shared key and whoever else is on the path, and don't connect again."
        )
    if setup["stolen_client"] and not (setup["client_cert"] and setup["client_auth"] == "required"):
        raise ValueError(
            "The key of the client's certificate is of use only if the client has one, and the server demands it: choose both."
        )
    if setup["stolen_client"] and (setup["resume"] or setup["path"] or setup["stolen"]):
        raise ValueError(
            "The lab shows the client's stolen key with a single connection of the client's and one attacker: leave out whoever else is there, and don't connect again."
        )
    if setup["path"] and (setup["psk"] or setup["resume"]):
        raise ValueError(
            "The lab shows someone who changes the hello with certificates and a single connection: leave out the pre-shared key, and don't connect again."
        )
    if setup["early"] and setup["resume"] != "yes" and (setup["early"], setup["resume"]) != ("yes", "lost"):
        raise ValueError("Early data needs a ticket from the connection before: choose to connect again with one.")
    return setup


def agreed(setup: dict[str, str]) -> str | None:
    """The version of TLS that the two sides will speak: the newest that both
    have, and that nobody on the path strikes out."""
    offered = {"1.2"} if setup["path"] else set(setup["tls"].split(","))
    return max(offered & set(setup["server_tls"].split(",")), default=None)


def wanted(setup: dict[str, str]) -> str:
    """The host that the client wants, also if it doesn't say so."""
    return setup["hosts"].split(",")[-1] if setup["sni"] == NO_SNI else setup["sni"]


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
