"""What can be seen before a run: the choices of a setup that don't fit
together, so that its handshake can't work (CFG-8). A mistake chosen for the
server's certificate isn't among them, as that choice says so itself."""

from __future__ import annotations

from scenario import CIPHERS, GROUPS, NO_ALPN, NO_SNI, SUITES, UNSAID, VERSIONS, agreed

CURVES = {"p256": "secp256r1", "p384": "secp384r1"}  # an ECDSA key's curve, by its name as a group


def conflicts(setup: dict[str, str]) -> dict[str, str]:
    """Why the setup can't work, each reason by a short name. None, if it can.
    `tests/test_forecast.py` holds this against real runs."""
    found, tls = {}, agreed(setup)
    if not tls:
        offered, taken = VERSIONS[setup["tls"]], VERSIONS[setup["server_tls"]]
        found["versions"] = f"No version of TLS in common: the client offers {offered}, and the server takes {taken}."
    if setup["sni"] == "other.example":
        found["host"] = "The client asks for other.example, and the server doesn't have that host."
    if setup["sni"] == NO_SNI and not setup["psk"] and setup["names"] == "own" and not setup["checks"]:
        found["name"] = (
            "The client doesn't say which host it wants, so the server sends the certificate of its first one. "
            f"That doesn't name {UNSAID}, and the client checks the name."
        )
    offered, spoken = setup["alpn"].split(","), setup["server_alpn"].split(",")
    if setup["alpn"] != NO_ALPN and not set(offered) & set(spoken):
        found["alpn"] = (
            f"No protocol in common: the client offers {listed(offered)}, and the server speaks {listed(spoken)}."
        )
    ciphers, taken = setup["ciphers"], setup["server_ciphers"]
    common = set(ciphers and [ciphers] or SUITES) & set(taken and [taken] or SUITES)
    if not common:
        found["ciphers"] = (
            f"No cipher in common: the client offers {CIPHERS[ciphers]}, and the server takes {CIPHERS[taken]}."
        )
    if setup["psk"]:
        found |= key_conflicts(setup, common)
    client_groups, server_groups = groups(setup["groups"]), groups(setup["server_groups"])
    if not set(client_groups) & set(server_groups):
        found["groups"] = (
            f"No group in common: the client offers {listed(client_groups)}, and the server takes {listed(server_groups)}."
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
    if setup["client_auth"] == "required":
        found |= client_conflicts(setup, server_groups)
    return found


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
    if agreed(setup) == "1.2" and common and "chacha20" not in common:
        found["key-cipher"] = (
            f"{' and '.join(CIPHERS[c].removesuffix(' only') for c in SUITES if c in common)}: in TLS 1.2, Mbed TLS has no "
            "such cipher for a pre-shared key with fresh keys besides, only ChaCha20-Poly1305."
        )
    return found


def client_conflicts(setup: dict[str, str], server_groups: list[str]) -> dict[str, str]:
    """Why a server that demands a good certificate refuses the client's."""
    own, trusted = setup["client_cert"], setup["server_trusts"]
    if not own:
        return {"client": "The server demands a certificate from the client, and the client has none."}
    found = {}
    if own in ("expired", "wrong-usage"):
        why = "has expired" if own == "expired" else "is for servers only"
        found["client"] = f"The server demands a good certificate from the client, and the client's {why}."
    if trusted != "both" and (own == "untrusted") != (trusted == "another"):
        issuer = "Another Devices Root" if own == "untrusted" else "Lab Devices Root"
        found["issuer"] = f"The client's certificate is from {issuer}, which the server doesn't trust."
    if agreed(setup) == "1.2" and CURVES["p256"] not in server_groups:
        found["client-curve"] = (
            f"The client's key is on the curve {CURVES['p256']}, which isn't among the server's groups. In TLS 1.2 those "
            "are for the certificate's key too, so the server refuses it."
        )
    return found


def groups(chosen: str) -> list[str]:
    return chosen.split(",") if chosen else list(GROUPS)


def listed(names: list[str]) -> str:
    return " and ".join(names)
