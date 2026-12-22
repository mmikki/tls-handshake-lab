"""What each step of a handshake does and why, for the learner (VIS-2), with
the RFC sections that say it in full."""

from __future__ import annotations

# (RFC, section): the section's title, checked against the RFC's text.
SECTIONS = {
    (8446, "4.1.2"): "Client Hello", (8446, "4.1.3"): "Server Hello", (8446, "4.2.8"): "Key Share",
    (8446, "4.3.1"): "Encrypted Extensions", (8446, "4.4.2"): "Certificate", (8446, "4.4.3"): "Certificate Verify",
    (8446, "4.4.4"): "Finished", (8446, "5.2"): "Record Payload Protection", (8446, "6.1"): "Closure Alerts",
    (8446, "6.2"): "Error Alerts", (8446, "7.1"): "Key Schedule", (8446, "A.1"): "Client",
    (8446, "D.4"): "Middlebox Compatibility Mode",
    (5246, "7.1"): "Change Cipher Spec Protocol", (5246, "7.2.1"): "Closure Alerts", (5246, "7.2.2"): "Error Alerts",
    (5246, "7.4.1.2"): "Client Hello", (5246, "7.4.1.3"): "Server Hello", (5246, "7.4.2"): "Server Certificate",
    (5246, "7.4.5"): "Server Hello Done", (5246, "7.4.9"): "Finished",
    (5246, "8.1"): "Computing the Master Secret",
    (8422, "5.4"): "Server Key Exchange", (8422, "5.7"): "Client Key Exchange",
    (6066, "3"): "Server Name Indication", (7301, "3.2"): "Protocol Selection",
    (5280, "4.1.2.5"): "Validity", (5280, "4.2.1.9"): "Basic Constraints", (5280, "4.2.1.12"): "Extended Key Usage",
    (5280, "6.1"): "Basic Path Validation", (5280, "6.1.3"): "Basic Certificate Processing",
    (9525, "6"): "Verifying Service Identity",
}  # fmt: skip


def about(text: str, *sections: tuple[int, str]) -> dict:
    links = {}
    for rfc, section in sections:
        anchor = f"appendix-{section}" if section[0].isalpha() else f"section-{section}"
        links[f"RFC {rfc}, {section}: {SECTIONS[rfc, section]}"] = f"https://www.rfc-editor.org/rfc/rfc{rfc}#{anchor}"
    return {"text": text, "links": links}


def client_hello(f: dict, tls13: bool) -> dict:
    text = "The client opens the handshake with everything it can do, and the server will choose from it."
    if "sni" in f:
        text += (
            f"\n\nSNI (server_name) says which host it wants, {f['sni']}, as one server may hold certificates for many."
        )
    if "alpn" in f:
        text += (
            f"\n\nALPN offers the application protocols it speaks, in its order of preference: {f['alpn']}. "
            "So the two agree on a protocol without an extra round trip."
        )
    if tls13:
        text += (
            f"\n\nThe key share ({f.get('key_share', 'none')}) is a guess: the client sends its public key at once, for "
            "a group it expects the server to take. When it is right, TLS 1.3 saves a round trip over TLS 1.2."
        )
    text += "\n\nThis message isn't encrypted, so anyone on the path can read the host's name in it."
    rfc = [(8446, "4.1.2"), (8446, "4.2.8")] if tls13 else [(5246, "7.4.1.2")]
    return about(text, *rfc, (6066, "3"), (7301, "3.2"))


def server_hello(f: dict, tls13: bool) -> dict:
    text = f"The server chooses, from what the client offered: {f.get('version')} and {f.get('cipher_suite')}."
    if tls13:
        return about(
            text + f"\n\nIts own key share ({f.get('key_share')}) completes the key exchange: from the other's public key "
            "and its own private one, each side now computes the same secret. Everything after this is encrypted.",
            (8446, "4.1.3"), (8446, "7.1"),
        )  # fmt: skip
    if "alpn" in f:
        text += (
            f"\n\nIt also answers ALPN: they will speak {f['alpn']}. In TLS 1.2 this is visible to anyone on the path."
        )
    text += (
        "\n\nIn TLS 1.2, the suite's name also says how the server signs: with ECDSA or RSA, by its certificate's key. "
        "TLS 1.3 chooses that apart from the suite."
    )
    return about(text + "\n\nThe key exchange is still to come.", (5246, "7.4.1.3"), (7301, "3.2"))


def certificate(f: dict, tls13: bool) -> dict:
    text = (
        f"The server's certificate, and the ones that link it to a root the client may trust: {f.get('subjects')}. "
        "The root itself isn't sent, as the client must have it already."
    )
    if f.get("names"):
        text += f"\n\nThe server's own certificate names the hosts it is for: {f['names']}."
        if "*" in f["names"]:
            text += " The * stands for one label, so it covers shop.example but not www.shop.example."
        elif "," in f["names"]:
            text += " One certificate can name several, and anyone who gets it sees them all."
    text += f" The keys, in the same order: {f.get('keys')}.\n\n"
    text += (
        "In TLS 1.3 it is encrypted, so who the server is can't be read here."
        if tls13
        else "In TLS 1.2 it isn't encrypted: anyone on the path sees who the server is."
    )
    text += "\n\nA certificate is public, so having it proves nothing yet: the next signature does."
    return about(text, (8446, "4.4.2") if tls13 else (5246, "7.4.2"), (5280, "6.1"))


ALERTS = {
    "close_notify": "A side says it won't send more. Without it, the other couldn't tell a finished answer from one "
    "that an attacker cut short.",
    "unrecognized_name": "The server holds no certificate for the name in the client's SNI, and refuses to go on.",
    "no_application_protocol": "The client and the server speak no application protocol in common, so ALPN fails and "
    "the handshake with it.",
    "certificate_expired": "The client refuses the certificate: its validity period has ended.",
    "certificate_unknown": "The client refuses the certificate, for a reason that has no alert of its own.",
    "bad_certificate": "The client refuses the certificate. The checks before this alert say why.",
    "unknown_ca": "The client couldn't link the certificate to a root it trusts. A bad signature, a missing "
    "intermediate and an unknown root all give this alert: the checks before it tell them apart.",
    "handshake_failure": "The server found no way to go on with what the two sides can do.",
    "bad_record_mac": "A record didn't decrypt, or its integrity check failed. It could be an attack, so the "
    "connection ends at once.",
}


def alert(name: str, f: dict, tls13: bool) -> dict:
    text = ALERTS.get(name, f"One side tells the other of a problem: {name}.")
    if f.get("read_by_server") is False:
        text += (
            "\n\nThe server never learns this. The client sent the alert in the clear, though the server already expects "
            "encrypted records, so to the server it is a damaged one. The RFC allows it, but says a client should "
            "switch to the handshake keys first if it can."
        )
        return about(text, (8446, "6.2"), (8446, "A.1"))
    closing = name == "close_notify"
    if tls13:
        return about(text, (8446, "6.1" if closing else "6.2"))
    return about(text, (5246, "7.2.1" if closing else "7.2.2"))


def message(name: str, sender: str, f: dict, tls13: bool) -> dict | None:
    """`f` holds the message's fields."""
    if name.startswith("Alert "):
        return alert(name.removeprefix("Alert "), f, tls13)
    if name == "ClientHello":
        return client_hello(f, tls13)
    if name == "ServerHello":
        return server_hello(f, tls13)
    if name == "Certificate":
        return certificate(f, tls13)
    if name == "ChangeCipherSpec":
        if tls13:
            return about(
                "It means nothing in TLS 1.3. It is sent only so that the handshake looks like TLS 1.2 to network "
                "equipment that would otherwise block it.", (8446, "D.4"),
            )  # fmt: skip
        return about(f"The {sender} says: everything I send after this is encrypted.", (5246, "7.1"))
    if name == "EncryptedExtensions":
        text = "The first encrypted message: the server's answers that needn't be visible."
        if "alpn" in f:
            text += (
                f"\n\nHere it answers ALPN: they will speak {f['alpn']}. In TLS 1.2, anyone on the path could see it."
            )
        return about(text, (8446, "4.3.1"), (7301, "3.2"))
    if name == "CertificateVerify":
        return about(
            "The server signs the handshake so far with its certificate's private key. That proves it holds the key, and "
            "isn't just showing someone else's certificate. As the signature covers this handshake's fresh random "
            f"values, an old one can't be used again.\n\nThe signature is {f.get('signature_algorithm')}: its first part "
            "follows the kind of the certificate's key.", (8446, "4.4.3"),
        )  # fmt: skip
    if name == "ServerKeyExchange":
        return about(
            f"The server's public key for this connection only ({f.get('key_share')}), signed with its certificate's "
            f"private key, as {f.get('signature_algorithm')}. The signature proves it holds that key.\n\nAs the key is thrown away afterwards, someone who "
            "steals the certificate's key later still can't read this connection: forward secrecy.", (8422, "5.4"),
        )  # fmt: skip
    if name == "ServerHelloDone":
        return about("The server has said all it has to, and waits for the client.", (5246, "7.4.5"))
    if name == "ClientKeyExchange":
        return about(
            "The client's public key for this connection. Both sides can now compute the same secret, from which the "
            "encryption keys are made. TLS 1.3 sends this key in the ClientHello already.", (8422, "5.7"), (5246, "8.1"),
        )  # fmt: skip
    if name == "Finished":
        text = (
            f"A check over the whole handshake, which only a side with the right keys can make. If anyone had changed a "
            f"message on the way, such as removing the stronger cipher suites, the {sender}'s value would be wrong here."
        )
        if tls13 and sender == "client":
            text += "\n\nWith this, the client has nothing more to wait for, and can send its request at once."
        return about(text, (8446, "4.4.4") if tls13 else (5246, "7.4.9"))
    if name == "ApplicationData":
        what = "request" if sender == "client" else "answer"
        return about(
            f"The {what} itself, in the protocol ALPN chose. An observer sees only that something of this size was sent.",
            *([(8446, "5.2")] if tls13 else []),
        )  # fmt: skip
    return None


ISSUERS = {
    "issuer": "Its name matches, it is allowed to sign certificates, and its key verifies the signature. So this is "
    "the issuer, and the check goes on with it.",
    "other name": "It has another name than the issuer the certificate gives, so it isn't tried further. That is "
    "normal: each candidate is looked at in turn, the trusted ones first.",
    "bad signature": "It has the right name, but its key doesn't verify the certificate's signature. So the "
    "certificate was changed after it was signed, or signed by someone else in this issuer's name.",
    "out of date": "It has the right name, but isn't valid at this time.",
    "not allowed to sign": "It has the right name, but isn't a CA certificate that may sign others.",
    "chain too long": "It allows fewer certificates below it than this chain has.",
}


def certificate_issuer(e: dict) -> dict:
    if not e["candidate"]:
        return about(
            f"{e['subject']} says {e['issuer']} issued it, but no such certificate is among those the client trusts, or "
            "those the server sent. So the chain ends without reaching a trusted root.", (5280, "6.1"),
        )  # fmt: skip
    where = "is one the client trusts" if e["source"] == "trusted" else "was sent by the server"
    return about(
        f"The client looks for the certificate that issued {e['subject']}, which should be {e['issuer']}. It tries "
        f"{e['candidate']}, which {where}.\n\n{ISSUERS.get(e['result'], e['result'])}",
        (5280, "6.1.3"), (5280, "4.2.1.9"),
    )  # fmt: skip


def certificate_checked(e: dict) -> dict:
    flags = e["flags"]
    place = {0: "the server's own certificate"}.get(e["depth"], f"{e['depth']} above the server's certificate")
    if not flags:
        text = f"The client accepts {e['subject']} ({place}): signed by the next one, or trusted itself, and valid now."
        if e["depth"] == 0:
            text += " It is also for the host the client asked for."
        return about(text, (5280, "6.1.3"), *([(9525, "6")] if e["depth"] == 0 else []))
    reasons, sections = [], [(5280, "6.1.3")]
    if flags & 0x01:
        reasons.append("its validity period has ended")
        sections.append((5280, "4.1.2.5"))
    if flags & 0x200:
        reasons.append("its validity period hasn't begun")
        sections.append((5280, "4.1.2.5"))
    if flags & 0x04:
        reasons.append("it isn't for the host the client asked for")
        sections.append((9525, "6"))
    if flags & 0x08:
        reasons.append(
            "it isn't linked to a trusted root by good signatures (the steps before this say where it broke)"
        )
    if flags & 0x1000:
        reasons.append("it isn't meant for servers")
        sections.append((5280, "4.2.1.12"))
    return about(
        f"The client refuses {e['subject']} ({place}): {', and '.join(reasons) or e['problems'].strip()}.",
        *dict.fromkeys(sections),
    )


def event(e: dict, tls13: bool) -> dict | None:
    """What one of the programs' own events means, or None."""
    kind = e["event"]
    if kind == "cert.issuer":
        return certificate_issuer(e)
    if kind == "cert.checked":
        return certificate_checked(e)
    if kind == "tls.sni":
        text = (
            f"The client asked for {e['asked']}, and the server has a certificate for it: that is the one it will send."
            if e["chosen"]
            else f"The client asked for {e['asked']}, and the server has no certificate for it."
        )
        return about(text, (6066, "3"))
    if kind == "tls.connected":
        protocol = f", and they will speak {e['alpn']}" if e["alpn"] else ""
        return about(f"For this side, the handshake is done: {e['version']} with {e['cipher_suite']}{protocol}.")
    if kind == "tls.secret":
        return about(
            f"{e['name']}, one of the secrets the encryption keys are made from. Never show one in real use: the lab "
            "does because its keys are thrown away.", (8446, "7.1") if tls13 else (5246, "8.1"),
        )  # fmt: skip
    if kind == "app.request":
        return about("The server has decrypted the request, and answers it in the protocol ALPN chose.")
    if kind == "app.answer":
        return about("The client has decrypted the answer. The transaction is done, and what's left is to close it.")
    if kind == "lab.failed":
        return about(
            f"This side gives up, with Mbed TLS's error {e['code']}: {e['error']}. It is only what this side knows: the "
            "other may give another reason."
        )
    return None
