"""What can be seen before a run: the choices of a setup that don't fit
together, so that its handshake can't work (CFG-8). A mistake chosen for the
server's certificate isn't among them, as that choice says so itself."""

from __future__ import annotations

import datetime

from certificates import names_served
from scenario import CIPHERS, GROUPS, NO_ALPN, NO_SNI, SUITES, VERSIONS, agreed, wanted

CURVES = {"p256": "secp256r1", "p384": "secp384r1"}  # an ECDSA key's curve, by its name as a group


def conflicts(setup: dict[str, str]) -> dict[str, str]:
    """Why the setup can't work, each reason by a short name. None, if it can.
    `tests/test_forecast.py` holds this against real runs."""
    found, tls = {}, agreed(setup)
    if not tls:
        offered, taken = VERSIONS[setup["tls"]], VERSIONS[setup["server_tls"]]
        found["versions"] = f"No version of TLS in common: the client offers {offered}, and the server takes {taken}."
    if setup["path"]:
        found["path"] = (
            "Someone on the path strikes TLS 1.3 out of the client's offer. One of the two notices, and ends the handshake."
        )
    hosts = setup["hosts"].split(",")
    if setup["sni"] not in (NO_SNI, *hosts):
        found["host"] = f"The client asks for {setup['sni']}, and the server doesn't have that host."
    elif not setup["psk"] and not setup["checks"] and setup["broken"] != "wrong-name":
        found |= name_conflict(setup, hosts)
    offered, spoken = setup["alpn"].split(","), setup["server_alpn"].split(",")
    if setup["alpn"] != NO_ALPN and not set(offered) & set(spoken):
        found["alpn"] = (
            f"No protocol in common: the client offers {listed(offered)}, and the server speaks {listed(spoken)}."
        )
    if setup["alpn"] == NO_ALPN and setup["no_alpn"]:
        found["no-alpn"] = "The client offers no protocol, and the server refuses a client that names none."
    ciphers, taken = setup["ciphers"], setup["server_ciphers"]
    common = set(ciphers and [ciphers] or SUITES) & set(taken and [taken] or SUITES)
    if not common:
        found["ciphers"] = (
            f"No cipher in common: the client offers {CIPHERS[ciphers]}, and the server takes {CIPHERS[taken]}."
        )
    if setup["psk"]:
        found |= key_conflicts(setup, common)
    client_groups, server_groups = groups(setup["groups"]), groups(setup["server_groups"])
    if not setup["fresh"] and not set(client_groups) & set(server_groups):
        found["groups"] = (
            f"No group in common: the client offers {listed(client_groups)}, and the server takes {listed(server_groups)}."
        )
    if setup["early"] and setup["resume"] == "lost" and tls == "1.3":
        found["early"] = (
            "The client sends early data with a ticket that the server can't open. The server should skip the data and do the "
            "whole handshake, but Mbed TLS 4.1.2 ends the connection."
        )
    if setup["psk"]:
        return found  # nobody shows a certificate
    # In TLS 1.3 the groups are for the key exchange only.
    curve = CURVES.get(setup["key"])
    if tls == "1.2" and setup["checks"] != "nothing" and curve and curve not in client_groups:
        found["curve"] = (
            f"The server's key is on the curve {curve}, which isn't among the client's groups. In TLS 1.2 those are for "
            "the certificate's key too, so the client refuses it."
        )
    today = datetime.datetime.now(datetime.UTC).date().isoformat()  # as text, such dates sort by time
    if setup["checks"] != "nothing":
        found |= date_conflict("dates", "The server's certificate", setup["valid_from"], setup["valid_until"], today)
        if setup["trusts"] != "intermediate":  # or the client looks no higher
            found |= date_conflict("root-dates", "The root", setup["root_from"], setup["root_until"], today)
        if setup["trusts"] == "intermediate" and setup["stolen_ca"] == "root":
            found["stolen-ca"] = (
                "The client trusts the intermediate only. The attacker has the root's key, and what the root signs is nothing to this client."
            )
        if setup["intermediates"] != "0" and setup["stolen_ca"] != "root":  # who has the root's key needs no other
            what = "The intermediate" if setup["intermediates"] == "1" else "Each intermediate"
            days = (setup["intermediate_from"], setup["intermediate_until"])
            found |= date_conflict("intermediate-dates", what, *days, today)
        if setup["lists"] == "old":
            found["lists"] = (
                "The client's lists of revoked certificates have run out. With them it can't tell whether a certificate is "
                "still good, so it takes none."
            )
        if setup["ca_usage"] == "other":
            found["ca-usage"] = (
                "The CAs' certificates don't let them sign others, so the client takes none that they signed."
            )
    if setup["key_usage"] == "encipher":
        found["key-usage"] = (
            "The server's certificate doesn't let its key sign, and the server must sign. So Mbed TLS's server won't use it."
        )
    if setup["client_auth"] == "required" and (setup["stolen"] == "between" or setup["stolen_ca"]):
        found["stolen"] = (
            "The server demands a certificate from the client. The attacker doesn't have the client's key, so the server "
            "refuses them, and the client gets no answer."
        )
    elif setup["client_auth"] == "required":
        found |= client_conflicts(setup, server_groups, today)
    return found


def date_conflict(name: str, what: str, first: str, last: str, today: str) -> dict[str, str]:
    """Why a certificate isn't valid today."""
    if first > today:
        return {name: f"{what} isn't valid before {first}."}
    return {name: f"{what} was valid until {last} only."} if "" < last < today else {}


def covers(name: str, host: str) -> bool:
    """Whether a certificate's name is for a host. A * stands for its first part."""
    name = name.lower()
    return name == host or (name.startswith("*.") and name[2:] == host.partition(".")[2])


def name_conflict(setup: dict[str, str], hosts: list[str]) -> dict[str, str]:
    """Why the certificate that the server sends isn't for the host that the client wants."""
    host = wanted(setup)
    sent_for = hosts[0] if setup["sni"] == NO_SNI else host
    names = names_served(setup["names"], tuple(hosts))[sent_for]
    if any(covers(name, host) for name in names or [setup["subject"] or sent_for]):
        return {}
    why = (
        f"The server's certificate is for {listed(list(names))}, "
        if names
        else (f"The server's certificate has no list of names, and its subject is {setup['subject'] or sent_for}, ")
    )
    if setup["sni"] == NO_SNI:
        why = "The client doesn't say which host it wants, so the server sends the certificate of its first one. " + why
    return {"name": f"{why}not for {host}, and the client checks the name."}


def key_conflicts(setup: dict[str, str], common: set[str]) -> dict[str, str]:
    """Why the two can't use a pre-shared key."""
    found = {}
    if setup["psk"] == "other-key":
        found["key"] = "Both sides have a key for device-1, but not the same one."
    if setup["psk"] == "unknown":
        found["key"] = "The client's key is for device-1, and the server has none for it."
    if agreed(setup) == "1.3" and common == {"aes256"}:
        found["key-cipher"] = (
            "AES-256-GCM is the only cipher in common. In TLS 1.3 it goes with the hash SHA-384, and a pre-shared key goes "
            "with SHA-256 unless both sides agreed on another."
        )
    if agreed(setup) == "1.2" and not setup["fresh"] and common and "chacha20" not in common:
        found["key-cipher"] = (
            f"{' and '.join(CIPHERS[c].removesuffix(' only') for c in SUITES if c in common)}: in TLS 1.2, Mbed TLS has no "
            "such cipher for a pre-shared key with fresh keys besides, only ChaCha20-Poly1305."
        )
    return found


def client_conflicts(setup: dict[str, str], server_groups: list[str], today: str) -> dict[str, str]:
    """Why a server that demands a good certificate refuses the client's."""
    own, trusted, curve = setup["client_cert"], setup["server_trusts"], CURVES.get(setup["client_key"])
    if not own:
        return {"client": "The server demands a certificate from the client, and the client has none."}
    found = {}
    if own in ("expired", "wrong-usage"):
        why = "has expired" if own == "expired" else "is for servers only"
        found["client"] = f"The server demands a good certificate from the client, and the client's {why}."
    found |= date_conflict(
        "client-dates", "The client's certificate", setup["client_from"], setup["client_until"], today
    )
    if setup["client_key_usage"] == "encipher":
        found["client-key-usage"] = "The client's certificate doesn't let its key sign, and the client must sign."
    if trusted != "both" and (own == "untrusted") != (trusted == "another"):
        issuer = "Another Devices Root" if own == "untrusted" else "Lab Devices Root"
        found["issuer"] = f"The client's certificate is from {issuer}, which the server doesn't trust."
    if agreed(setup) == "1.2" and curve and curve not in server_groups:
        found["client-curve"] = (
            f"The client's key is on the curve {curve}, which isn't among the server's groups. In TLS 1.2 those "
            "are for the certificate's key too, so the server refuses it."
        )
    return found


def groups(chosen: str) -> list[str]:
    return chosen.split(",") if chosen else list(GROUPS)


def listed(names: list[str]) -> str:
    return " and ".join(names)
