"""What each step of a handshake does and why, for the learner (VIS-2), with
the RFC sections that say it in full."""

from __future__ import annotations

# (RFC, section): the section's title, checked against the RFC's text.
SECTIONS = {
    (8446, "4.1.2"): "Client Hello", (8446, "4.1.3"): "Server Hello", (8446, "4.2.8"): "Key Share", (8446, "4.1.4"): "Hello Retry Request",
    (8446, "4.3.1"): "Encrypted Extensions", (8446, "4.3.2"): "Certificate Request", (8446, "4.4.2.4"): "Receiving a Certificate Message",
    (5246, "7.4.4"): "Certificate Request", (5246, "7.4.6"): "Client Certificate", (5246, "7.4.8"): "Certificate Verify",
    (8446, "4.4.2"): "Certificate", (8446, "4.4.3"): "Certificate Verify",
    (8446, "4.4.4"): "Finished", (8446, "5.2"): "Record Payload Protection", (8446, "6.1"): "Closure Alerts",
    (8446, "6.2"): "Error Alerts", (8446, "7.1"): "Key Schedule", (8446, "7.3"): "Traffic Key Calculation", (8446, "A.1"): "Client", (8446, "A.2"): "Server",
    (8446, "D.4"): "Middlebox Compatibility Mode",
    (8446, "4.2.1"): "Supported Versions", (8446, "4.1.1"): "Cryptographic Negotiation",
    (8446, "4.2.3"): "Signature Algorithms", (8446, "4.2.7"): "Supported Groups", (5246, "7.4.1.4.1"): "Signature Algorithms", (8446, "D.1"): "Negotiating with an Older Server",
    (8446, "D.2"): "Negotiating with an Older Client",
    (5246, "7.1"): "Change Cipher Spec Protocol", (5246, "7.2.1"): "Closure Alerts", (5246, "7.2.2"): "Error Alerts",
    (5246, "7.4.1.2"): "Client Hello", (5246, "7.4.1.3"): "Server Hello", (5246, "7.4.2"): "Server Certificate",
    (5246, "7.4.5"): "Server Hello Done", (5246, "7.4.9"): "Finished",
    (5246, "6.3"): "Key Calculation", (5246, "8.1"): "Computing the Master Secret", (7627, "4"): "The Extended Master Secret",
    (8422, "5.3"): "Server Certificate", (8422, "5.6"): "Client Certificate", (8422, "5.4"): "Server Key Exchange", (8422, "5.7"): "Client Key Exchange",
    (8446, "2.2"): "Resumption and Pre-Shared Key (PSK)", (8446, "4.2.11"): "Pre-Shared Key Extension",
    (8446, "4.6.1"): "New Session Ticket Message", (8446, "C.4"): "Client Tracking Prevention",
    (5077, "3.1"): "Overview", (5077, "3.3"): "NewSessionTicket Handshake Message",
    (5077, "3.4"): "Interaction with TLS Session ID", (5077, "5.8"): "Identity Privacy, Anonymity, and Unlinkability",
    (8446, "4.2.11.2"): "PSK Binder", (4279, "2"): "PSK Key Exchange Algorithm", (4279, "7"): "Security Considerations", (4279, "7.3"): "Identity Privacy", (4279, "7.1"): "Perfect Forward Secrecy (PFS)",
    (8446, "4.2.9"): "Pre-Shared Key Exchange Modes", (8446, "E.1"): "Handshake",
    (5489, "2"): "ECDHE_PSK Key Exchange Algorithm",
    (5246, "7.3"): "Handshake Protocol Overview", (5246, "F.1.4"): "Resuming Sessions",
    (6066, "3"): "Server Name Indication", (7301, "3.2"): "Protocol Selection",
    (5280, "4.1.2.5"): "Validity", (5280, "4.2.1.9"): "Basic Constraints", (5280, "4.2.1.12"): "Extended Key Usage", (5280, "4.2.1.3"): "Key Usage",
    (5280, "4.2.1.6"): "Subject Alternative Name", (9325, "4.5"): "Public Key Length", (9325, "3.8"): "Application-Layer Protocol Negotiation (ALPN)",
    (5280, "4.1.1.3"): "signatureValue", (5280, "8"): "Security Considerations", (5280, "3.3"): "Revocation", (5280, "5.1.2.5"): "Next Update", (5280, "5.1.2.6"): "Revoked Certificates",
    (5280, "6.1"): "Basic Path Validation", (5280, "6.3"): "CRL Validation", (5280, "6.1.3"): "Basic Certificate Processing",
    (9525, "6"): "Verifying Service Identity",
    (8446, "5.1"): "Record Layer", (8446, "5.3"): "Per-Record Nonce", (8446, "5.4"): "Record Padding",
    (8446, "2.3"): "0-RTT Data", (8446, "4.2.10"): "Early Data Indication", (8446, "4.5"): "End of Early Data",
    (8446, "8"): "0-RTT and Anti-Replay", (8446, "8.1"): "Single-Use Tickets", (8446, "8.3"): "Freshness Checks",
    (8446, "E.5"): "Replay Attacks on 0-RTT",
    (5246, "7.4.3"): "Server Key Exchange Message", (5246, "F.1.1"): "Authentication and Key Exchange",
    (5246, "F.1.1.2"): "RSA Key Exchange and Authentication", (8422, "2"): "Key Exchange Algorithm", (8446, "1.2"): "Major Differences from TLS 1.2",
    (5246, "6.2.1"): "Fragmentation", (5246, "6.2.3"): "Record Payload Protection",
}  # fmt: skip


BAD_KEY = 0x10000  # MBEDTLS_X509_BADCERT_BAD_KEY; in cert.unfit, the certificate's curve


def about(text: str, *sections: tuple[int, str]) -> dict:
    links = {}
    for rfc, section in sections:
        anchor = f"appendix-{section}" if section[0].isalpha() else f"section-{section}"
        links[f"RFC {rfc}, {section}: {SECTIONS[rfc, section]}"] = f"https://www.rfc-editor.org/rfc/rfc{rfc}#{anchor}"
    return {"text": text, "links": links}


def client_hello(f: dict, tls13: bool) -> dict:
    if f.get("after_retry"):
        return about(
            f"The client tries again, now with a key for the group the server named: {f.get('key_share')}. The rest is as "
            "before, and a server refuses a second hello that asks for something else.", (8446, "4.1.2"), (8446, "4.2.8"),
        )  # fmt: skip
    text = "The client opens the handshake with everything it can do, and the server will choose from it."
    tls13 = "TLS 1.3" in f.get("versions", "")  # it offers it, whatever comes of it
    if tls13 and "TLS 1.2" in f.get("versions", ""):
        text += (
            "\n\nIt speaks TLS 1.3 and TLS 1.2, and says so in supported_versions, the favourite first. So it can talk to "
            "servers of either kind."
        )
    elif tls13:
        text += "\n\nIt speaks only TLS 1.3, and says so in supported_versions."
    else:
        text += "\n\nIt speaks only TLS 1.2, and says so in the message's version field."
    if tls13:
        text += (
            " The message's own version field says TLS 1.2 all the same: servers without TLS 1.3 read only that one, and some "
            "refused a number they didn't know."
        )
    if "sni" in f:
        text += (
            f"\n\nSNI (server_name) says which host it wants, {f['sni']}, as one server may hold certificates for many."
        )
    else:
        first, _, others = f.get("hosts", "").partition(", ")
        text += "\n\nThere is no SNI (server_name) in it, so the server isn't told which host the client wants." + (
            f" This one has only {first}."
            if not others
            else f" It can only answer as its default. Here, that is {first}."
            if f.get("by_key")
            else f" One with several certificates can only send its default. Here, that is {first}'s."
        )
    if "alpn" in f:
        text += (
            f"\n\nALPN offers the application protocols it speaks, in its order of preference: {f['alpn']}. "
            "So the two agree on a protocol without an extra round trip."
        )
    else:
        text += (
            "\n\nThere is no ALPN in it, so the two agree on no application protocol. Each must already know what the other "
            + (
                "speaks, and this server refuses to guess."
                if f.get("refused")
                else "speaks: this server falls back to hello/1."
            )
        )
    if tls13 and "key_share" not in f:
        text += (
            "\n\nThere is no key share in it, and psk_key_exchange_modes says psk_ke: the client wants no fresh key exchange. "
            "Every key will be made from what both have already. That is less to compute, but gives up forward secrecy: "
            "whoever gets that secret later can read this connection, if they recorded it."
        )
    elif tls13:
        text += (
            f"\n\nThe key share ({f.get('key_share', 'none')}) is a guess: the client sends its public key at once, for "
            "a group it expects the server to take. When it is right, TLS 1.3 saves a round trip over TLS 1.2."
        )
    rfc = (
        [(8446, "4.1.2"), (8446, "4.2.1"), (8446, "4.2.8" if "key_share" in f else "4.2.9")]
        if tls13
        else [(5246, "7.4.1.2")]
    )
    if "psk" in f:
        text += (
            f"\n\nIt says that it has a key from beforehand, and by which name: {f['psk']}. It proves it too, with a "
            "binder: a check over this message that only a side with the key can make. The key itself isn't sent. But "
            "the name is there for anyone on the path, who can so follow this client."
        )
        rfc += [(8446, "4.2.11"), (8446, "4.2.11.2")]
    elif f.get("by_key"):
        text += (
            "\n\nIts cipher suites, with PSK in their names, say that it has a key from beforehand. Which one, it says "
            "later, in its ClientKeyExchange."
        )
        rfc += [(5489 if any("ECDHE_PSK" in s for s in f.get("cipher_suites", [])) else 4279, "2")]
    if "ticket" in f:
        text += (
            f"\n\nIt also shows the ticket from the connection before ({f['ticket']}), and so asks to go on from there. "
            "It still offers all that a new handshake needs, in case the server doesn't take the ticket."
        )
        text += (
            " Anyone on the path sees the ticket, so a client should use each one only once, or its connections can be "
            "linked to each other."
            if tls13
            else " The server gave the ticket in the clear, so anyone who saw both connections knows that they are the "
            "same client's."
        )
        rfc += [(8446, "2.2"), (8446, "C.4")] if tls13 else [(5077, "3.1"), (5077, "5.8")]
    if "session" in f:
        text += (
            f"\n\nIt also shows the ID of the session before ({f['session']}), and so asks to go on from there. The ID says "
            "nothing by itself: it only works if the server still remembers that session. The client offers all that a new "
            "handshake needs too, in case it doesn't.\n\nThe server sent the ID in the clear, so anyone who saw both "
            "connections knows that they are the same client's."
        )
        rfc += [(5246, "7.3")]
    if "early_data" in f:
        text += (
            "\n\nWith early_data it says that its request comes right after this message, before the server has answered. "
            "It can only do so because it has the ticket: there is no other secret yet to encrypt with."
        )
        rfc += [(8446, "2.3"), (8446, "4.2.10")]
    text += "\n\nThis message isn't encrypted, so anyone on the path can read what it asks for."
    return about(text, *rfc, (6066, "3"), (7301, "3.2"))


def resumed(f: dict, tls13: bool) -> dict:
    if f.get("by_id"):
        return about(
            f"The server remembers the session, and takes it up again, with {f.get('version')} and {f.get('cipher_suite')}. The "
            "sign of it is that it sends the client's own session ID back. It sends no certificate and signs nothing: only the "
            "same server has the session's master secret, and the next messages show that it does.\n\n"
            + (
                "The pre-shared key isn't used again either."
                if f.get("by_key")
                else "So the client doesn't check a certificate now. It relies on the check it made, or left out, the first time."
            )
            + "\n\nThere is no new key exchange: both use the first connection's master secret again, so whoever learns it can "
            "read both connections. A server keeps it in memory for that long, for each client, and several servers behind one "
            "name must share it. With a ticket, the client keeps it instead.",
            (5246, "7.3"), (5246, "F.1.4"),
        )  # fmt: skip
    text = (
        f"The server takes the ticket: this connection goes on from the one before, with {f.get('version')} and "
        f"{f.get('cipher_suite')}. It sends no certificate and signs nothing. That it could open the ticket, which only it "
        "can, shows that it is the same server, or one that shares its key."
    )
    if f.get("by_key"):
        text += "\n\nThe pre-shared key isn't used either: having the ticket shows that the client had it before."
    else:
        text += (
            "\n\nSo the client doesn't check a certificate now. It relies on the check it made, or left out, when it got "
            "the ticket."
        )
    if tls13:
        shares = (
            f"The two still exchange fresh keys ({f['key_share']}), so someone who steals the ticket's key later can't read "
            "this connection: forward secrecy."
            if f.get("key_share")
            else "There is no new key exchange, so someone who steals the ticket's key later can read this connection."
        )
        if f.get("by_key") and not f.get("key_share"):
            shares += " So can someone who gets the pre-shared key: the ticket's secret was made from it, without anything fresh."
        return about(f"{text}\n\n{shares}", (8446, "2.2"), (8446, "4.2.11"))
    return about(
        text + "\n\nIn TLS 1.2 there is no new key exchange either: both use the first connection's master secret again. So "
        "someone who steals the key that seals the tickets can read this connection, and the first one too. TLS 1.3 mends "
        "that with a fresh key exchange.\n\nThe sign of it is that the server sends the client's own session id back.",
        (5077, "3.1"), (5077, "3.4"),
    )  # fmt: skip


def new_session_ticket(f: dict, tls13: bool) -> dict:
    text = (
        f"The server gives the client a ticket ({f.get('ticket')}) for its next connection, good for {f.get('lifetime')}. In "
        "it is what the server needs to go on from here, sealed with a key that only the server has. So the client keeps "
        "it, and the server needn't remember anything.\n\n"
    )
    if tls13:
        text += "It is encrypted, so nobody else sees it until the client uses it."
        if "early_data" in f:
            text += f"\n\nIt also allows early data: {f['early_data']}. So next time, the client can send its request at once."
            return about(text, (8446, "4.6.1"), (8446, "2.2"), (8446, "2.3"))
        return about(text, (8446, "4.6.1"), (8446, "2.2"))
    text += "In TLS 1.2 it is sent in the clear. Nobody else can open it or use it, but they can recognise it later."
    return about(text, (5077, "3.3"), (5077, "5.8"))


def server_hello(f: dict, tls13: bool) -> dict:
    if f.get("resumed"):
        return resumed(f, tls13)
    text = f"The server chooses, from what the client offered: {f.get('version')} and {f.get('cipher_suite')}."
    if f.get("resumed") is False:
        text = (
            (
                "The server doesn't remember the session, so it gives a new ID. That is no error: they "
                if f.get("by_id")
                else "The server doesn't take the ticket, as it can't open it. That is no error: they "
            )
            + (
                "use the pre-shared key again instead"
                if f.get("by_key")
                else "do a whole handshake instead, certificates and all"
            )
            + f".\n\n{text}"
        )
    if "psk" in f:
        text += (
            f"\n\nIt takes the client's key, {f['psk']}, as the client's proof fits its own copy of that key. So it sends "
            "no certificate and signs nothing: only a side with the same key can go on from here, and that is how the "
            "client knows the server too."
        )
    if tls13 and "key_share" not in f:
        return about(
            text + "\n\nIt has no key share, as they do no fresh key exchange. Both now make the same keys from the pre-shared one and "
            "the two hellos, and the rest of the handshake is encrypted. But the hellos are there for anyone to read, so the "
            "pre-shared key is all that keeps this connection secret, for as long as someone keeps a recording of it.",
            (8446, "4.1.3"), (8446, "4.2.9"), (8446, "7.1"), (8446, "2.2"),
        )  # fmt: skip
    if tls13:
        return about(
            text + f"\n\nIts own key share ({f.get('key_share')}) completes the key exchange: from the other's public key "
            "and its own private one, each side now computes the same secret. The rest of the handshake is encrypted, and all that comes after it.",
            (8446, "4.1.3"), (8446, "7.1"), *([(8446, "4.2.11")] if "psk" in f else []),
        )  # fmt: skip
    rfc = []
    if f.get("struck") and "downgrade" in f:
        text += (
            "\n\nThe hello that reached the server has no TLS 1.3 in it, so the server takes the client for an older one. But it has TLS 1.3 "
            "itself, so it ends its random value with a mark, the letters DOWNGRD. It does that for every client that asks for less. "
            "One that really is older doesn't know the mark. One that did offer TLS 1.3 knows by it that someone struck out the offer."
        )
        rfc = [(8446, "4.1.3"), (8446, "D.2")]
    elif f.get("struck"):
        text += (
            "\n\nThis server has only TLS 1.2, so it leaves no mark, and the client can't tell yet that its hello was changed. The attacker has "
            "gained nothing: the two would have spoken TLS 1.2 anyway. But TLS lets no change of the handshake pass, not even one "
            "that makes no difference."
        )
        rfc = [(8446, "4.1.3"), (8446, "D.1")]
    elif "TLS 1.3" in f.get("offered", ""):
        text += (
            "\n\nThe client would rather have spoken TLS 1.3, but this server doesn't have it. It doesn't say so: it passes "
            "over the extension that it doesn't know, and answers with the version it has. The key share that the client "
            "sent as a guess goes unused.\n\nCould someone on the path have struck out the offer of TLS 1.3, to make them "
            "use the older one? The client looks for that: a server that has TLS 1.3 but is asked for less ends its random "
            "value with the letters DOWNGRD. This one doesn't, so the client goes on."
        )
        rfc = [(8446, "4.1.3"), (8446, "D.1")]
    elif "downgrade" in f:
        text += (
            "\n\nThis server has TLS 1.3 too, but this client doesn't offer it. So the server ends its random value with a "
            "mark, the letters DOWNGRD. A client that did offer TLS 1.3 would know by it that someone on the path had struck "
            "out the offer, and would stop. This client didn't, so for it the mark means nothing."
        )
        rfc = [(8446, "4.1.3"), (8446, "D.2")]
    if f.get("by_id"):
        text += (
            f"\n\nIt gives the session an ID, {f.get('session_id', '')[:16]}\u2026, by which it will remember it. The client can "
            "show it later to go on from here."
        )
    if "alpn" in f:
        text += (
            f"\n\nIt also answers ALPN: they will speak {f['alpn']}. In TLS 1.2 this is visible to anyone on the path."
        )
    if f.get("by_key") and "ECDHE" not in f.get("cipher_suite", ""):
        text += (
            "\n\nThe suite's name says how they agree on keys: PSK, the key that both have from beforehand, and nothing else. So "
            "the server sends no certificate, and no key of its own either."
        )
        return about(text, (5246, "7.4.1.3"), (4279, "2"), (7301, "3.2"), *rfc)
    if f.get("by_key"):
        text += (
            "\n\nThe suite's name says how they agree on keys: ECDHE, a fresh key exchange, and PSK, the key that both have "
            "from beforehand. So the server sends no certificate."
        )
        return about(text, (5246, "7.4.1.3"), (5489, "2"), (7301, "3.2"), *rfc)
    text += (
        "\n\nIn TLS 1.2, the suite's name also says how the server signs: with ECDSA or RSA, by its certificate's key. "
        "TLS 1.3 chooses that apart from the suite."
    )
    return about(text + "\n\nThe key exchange is still to come.", (5246, "7.4.1.3"), (7301, "3.2"), *rfc)


def hello_retry_request(f: dict) -> dict:
    return about(
        f"The client guessed wrong: its key is of a kind that the server doesn't take. The server names one that both "
        f"have, {f.get('key_share')}, and asks for a new ClientHello. This costs a round trip, so a client does well to "
        "guess what its servers prefer.\n\nOn the wire this is a ServerHello with a fixed value in place of its random "
        "one, so that network equipment sees nothing new.", (8446, "4.1.4"), (8446, "4.1.3"),
    )  # fmt: skip


def certificate(f: dict, tls13: bool) -> dict:
    text = (
        f"The server's certificate, and the ones that link it to a root the client may trust: {f.get('subjects')}. "
        "The root itself isn't sent, as the client must have it already."
    )
    if f.get("names"):
        text += f"\n\nThe server's own certificate names the hosts it is for: {f['names']}."
        if "*" in f["names"]:
            base = next(name for name in f["names"].split(", ") if "*" in name).removeprefix("*.")
            text += f" The * stands for one label, so *.{base} covers shop.{base} but not www.shop.{base}."
        elif "," in f["names"]:
            text += " One certificate can name several, and anyone who gets it sees them all."
    elif f.get("names") == "":
        text += (
            "\n\nIt has no list of the hosts it is for (subjectAltName). A name in the subject is meant for people to read: a "
            "client shouldn't look for the host there, though older ones did."
        )
    text += f" The keys, in the same order: {f.get('keys')}.\n\n"
    text += (
        "In TLS 1.3 it is encrypted, so who the server is can't be read here."
        if tls13
        else "In TLS 1.2 it isn't encrypted: anyone on the path sees who the server is."
    )
    text += "\n\nA certificate is public, so having it proves nothing yet: the next signature does."
    return about(text, (8446, "4.4.2") if tls13 else (5246, "7.4.2"), (5280, "6.1"))


def client_certificate(f: dict, tls13: bool) -> dict:
    section = (8446, "4.4.2") if tls13 else (5246, "7.4.6")
    if not f.get("certificates"):
        return about(
            "The client was asked for a certificate and has none, so it sends an empty list. What happens now is up to the "
            "server.", section,
        )  # fmt: skip
    seen = (
        "It is encrypted, so an observer can't tell which device this is."
        if tls13
        else "In TLS 1.2 it isn't encrypted, so anyone on the path can tell which device this is, and follow it."
    )
    return about(
        f"The client's own certificate: {f.get('subjects')}, issued by {f.get('issuers')}. The key is {f.get('keys')}. "
        f"The client's signature, in a later message, proves that it holds that key.\n\n{seen}", section,
    )  # fmt: skip


ALERTS = {
    "close_notify": "A side says it won't send more. Without it, the other couldn't tell a finished answer from one "
    "that an attacker cut short.",
    "unexpected_message": "The {sender} got something that has no place here, and refuses to go on.",
    "unrecognized_name": "The server holds no certificate for the name in the client's SNI, and refuses to go on.",
    "no_application_protocol": "The client and the server speak no application protocol in common, so ALPN fails and "
    "the handshake with it.",
    "certificate_expired": "The {sender} refuses the certificate: its validity period has ended.",
    "certificate_revoked": "The {sender} refuses the certificate: its issuer has revoked it.",
    "certificate_unknown": "The {sender} refuses the certificate, for a reason that has no alert of its own.",
    "bad_certificate": "The {sender} refuses the certificate. The checks before this alert say why.",
    "unknown_ca": "The {sender} couldn't link the certificate to a root it trusts. A bad signature, a missing "
    "intermediate and an unknown root all give this alert: the checks before it tell them apart.",
    "certificate_required": "The server demands a certificate, and the client sent none.",
    "no_certificate": "The server demands a certificate, and the client sent none. The right alert for this in TLS 1.3 "
    "is certificate_required. This one is from SSL 3.0 and must not be sent any more, but Mbed TLS 4.1.2 does.",
    "unsupported_certificate": "The {sender} refuses the certificate: it isn't of a kind that fits here, such as one "
    "for clients that a server shows, or the other way round. In TLS 1.2 it can also be that its key is on a curve "
    "that the {sender} doesn't take.",
    "protocol_version": "The client offers no version of TLS that the server takes. The server looks at that first, so "
    "nothing else that the client asks for has been considered.",
    "handshake_failure": "The server found no way to go on with what the two sides can do: no cipher, "
    "group or certificate that suits both. The alert doesn't say which.",
    "decrypt_error": "The server can't use the key that the client named. Either the client's proof that it has the key "
    "(the binder) doesn't fit the server's key by that name, so the two keys aren't the same. Or no cipher in common goes "
    "with the key's hash, and then Mbed TLS sends this alert without looking at the proof. The server stops before it has "
    "said anything of itself.",
    "missing_extension": "The server has no key by the name that the client gave. A server should then try a handshake "
    "with certificates. But this client offered only its key, and left out what a certificate needs "
    "(signature_algorithms), so the server says that something is missing. The alert unknown_psk_identity would say more, "
    "but a server needn't send it.",
    "unknown_psk_identity": "The server has no key by the name that the client gave. That tells anyone who asks which names "
    "it knows, so a server may answer as if the key was wrong instead.",
    "illegal_parameter": "Something in a message is well formed, but can't be right here. So the {sender} refuses to go on.",
    "bad_record_mac": "A record didn't decrypt, or its integrity check failed. It could be an attack, so the "
    "connection ends at once.",
}


def alert(name: str, sender: str, f: dict, tls13: bool) -> dict:
    text = ALERTS.get(name, f"One side tells the other of a problem: {name}.").replace("{sender}", sender)
    if f.get("cause"):
        text += f"\n\nWhat caused it here: {f['cause']}."
        if name == "unexpected_message" and "early data" in f["cause"]:
            text += (
                " A server that takes no early data must throw it away unread, and go on with the handshake. Mbed TLS 4.1.2 does "
                "so only if it took the ticket. If not, it counts the data against the 0 bytes that no ticket allows, and "
                "finds that too much came. So an honest client, whose ticket the server can no longer open, is turned away too. It must try again without early data."
            )
            f = {**f, "early_skip": True}
    elif "from" in f and f.get("alert_level") == "fatal":
        text += f"\n\nThis name is all that the alert says. What caused it, only the {sender} knows."
    if f.get("read_by_server") is False:
        text += (
            "\n\nThe server never learns this. The client sent the alert in the clear, though the server already expects "
            "encrypted records, so to the server it is a damaged one. The RFC allows it, but says a client should "
            "switch to the handshake keys first if it can."
        )
        return about(text, (8446, "6.2"), (8446, "A.1"))
    if f.get("read_by_client") is False:
        text += (
            "\n\nThe client never learns this. After its own Finished, a server should send with the application keys, but "
            "Mbed TLS 4.1.2 still uses the handshake keys here. The client has moved on to the application keys, so to it "
            "the alert is a damaged record."
        )
        more = (8446, "4.2.10") if f.get("early_skip") else (8446, "4.4.2.4")
        return about(text, (8446, "6.2"), (8446, "A.2"), more)
    if f.get("early_skip"):
        return about(text, (8446, "6.2"), (8446, "4.2.10"))
    if f.get("struck") and (told := struck_out(name, sender, f)):
        return about(*told)
    if name == "protocol_version":
        return about(text, (5246, "7.2.2"), (8446, "D.2"))
    if name == "handshake_failure" and f.get("no_version"):
        text += (
            "\n\nHere it is the version of TLS. The client offers only TLS 1.3, in an extension that a server without it "
            "doesn't know and passes over. The message's own version field says TLS 1.2, so this server took it for a hello "
            "of that version. Then it found no cipher in it that TLS 1.2 has."
        )
        return about(text, (5246, "7.2.2"), (8446, "4.2.1"), (8446, "D.1"))
    if f.get("by_key") and name == "bad_record_mac":
        text += (
            "\n\nHere it is what two different pre-shared keys look like in TLS 1.2. The keys of the connection are made "
            "from them, so each side made its own, and the server can't open the client's first encrypted message."
        )
        return about(text, (5246, "7.2.2"), (4279, "2"))
    if name == "no_application_protocol" and f.get("refused"):
        text = (
            "The client named no application protocol, and this server demands one. RFC 7301 has this alert for a client that "
            "names only others. For one that names none it has no rule: the program on the server decides."
        ) + text.removeprefix(ALERTS[name])
        return about(text, (7301, "3.2"), (9325, "3.8"))
    if name in ("decrypt_error", "missing_extension", "unknown_psk_identity"):
        return about(text, *([(8446, "6.2"), (8446, "4.2.11")] if tls13 else [(4279, "2")]))
    closing = name == "close_notify"
    if tls13:
        return about(text, (8446, "6.1" if closing else "6.2"))
    return about(text, (5246, "7.2.1" if closing else "7.2.2"))


def struck_out(name: str, sender: str, f: dict) -> tuple | None:
    """How a side finds out that someone on the path struck out TLS 1.3, if this alert says so."""
    text = ALERTS.get(name, "").replace("{sender}", sender)
    if f.get("cause"):
        text += f"\n\nWhat caused it here: {f['cause']}."
    if name == "illegal_parameter":
        return (
            text + " The client did offer TLS 1.3. So someone on the way must have struck it out, and the client stops, before it has "
            "sent anything that matters.\n\nThe server can't tell. To it, this looks like a client that has only TLS 1.2, and that is why "
            "it leaves the mark for the client to judge.", (8446, "4.1.3"), (8446, "6.2"),
        )  # fmt: skip
    if name == "decrypt_error" and sender == "client":
        text = (
            "The client couldn't verify the server's signature, so it refuses to go on."
            + (f"\n\nWhat caused it here: {f['cause']}." if f.get("cause") else "")
            + "\n\nThe server signs its key share together with both random values. The "
            "attacker changed the end of the server's, so the client checked the signature against other bytes than the server had signed. "
            "To sign the changed ones, the attacker would need the key of the server's certificate.\n\nSo the mark is safe in TLS 1.2, "
            "though that version knows nothing of it: it sits in a field that was always signed."
        )
        return text, (8446, "4.1.3"), (8422, "5.4"), (5246, "7.2.2")
    if name == "bad_record_mac":
        return (
            text + "\n\nNobody damaged that message on the way. Both sides make the keys from a hash of the handshake so far (the extended master secret), "
            "and the client's hello isn't the one that the server got. So each side has keys of its own, and the server can't open what the client "
            "encrypted.\n\nWithout that hash in the keys it would have come out a moment later: the Finished is a checksum of every "
            "message, and each side compares it with its own.", (7627, "4"), (5246, "7.4.9"), (5246, "7.2.2"),
        )  # fmt: skip
    return None


POSES = "This is the attacker, who runs an ordinary TLS client with the leaked key. What is said of the client here goes for them."
SERVES = "This is the attacker, who is the server on this connection, with the leaked key. What is said of the server here goes for them."
POSES_BY_CERTIFICATE = "This is the attacker, who runs an ordinary TLS client with the client's certificate and its stolen key. What is said of the client here goes for them."
# Whom an attacker in between is, on the connection where they are that side.
WHO = {
    "between": {"server": SERVES, "client": POSES},
    "stolen": {
        "server": "This is the attacker, who is the server on this connection, with its real certificate and the stolen key. What is said of the server here goes for them.",
        "client": "This is the attacker, who runs an ordinary TLS client. What is said of the client here goes for them.",
    },
}
WHO["forged"] = WHO["stolen"] | {
    "server": "This is the attacker, who is the server on this connection, with the certificate that they made. What is said of the server here goes for them."
}


def message(name: str, sender: str, f: dict, tls13: bool) -> dict | None:
    """`f` holds the message's fields."""
    if sender == "attacker" and f.get("struck"):
        return on_the_way(name)
    if sender == "attacker" and (told := from_the_attacker(name, tls13)):
        return told
    if name.startswith("Alert "):
        return alert(name.removeprefix("Alert "), sender, f, tls13)
    if name == "ClientHello":
        return client_hello(f, tls13)
    if name == "ServerHello":
        return server_hello(f, tls13)
    if name == "NewSessionTicket":
        return new_session_ticket(f, tls13)
    if name == "HelloRetryRequest":
        return hello_retry_request(f)
    if name == "CertificateRequest":
        text = "The server asks the client for a certificate too. Without this message, a client never sends one."
        if f.get("authorities"):
            text += f"\n\nIt names the CAs it accepts, {f['authorities']}, so that a client with several can choose."
        return about(text, (8446, "4.3.2") if tls13 else (5246, "7.4.4"))
    if name == "Certificate":
        return certificate(f, tls13) if sender == "server" else client_certificate(f, tls13)
    if name == "ChangeCipherSpec":
        if tls13:
            return about(
                "It means nothing in TLS 1.3. It is sent only so that the handshake looks like TLS 1.2 to network "
                "equipment that would otherwise block it. As it says nothing, it isn't encrypted.", (8446, "D.4"),
            )  # fmt: skip
        return about(f"The {sender} says: everything I send after this is encrypted.", (5246, "7.1"))
    if name == "EncryptedExtensions":
        text = "The first encrypted message: the server's answers that needn't be visible."
        if "alpn" in f:
            text += (
                f"\n\nHere it answers ALPN: they will speak {f['alpn']}. In TLS 1.2, anyone on the path could see it."
            )
        if "early_data" in f:
            text += (
                "\n\nIt has early_data in it too: the server takes the request that came with the client's hello, and the client "
                "needn't send it again."
            )
        elif f.get("early_offered"):
            text += (
                "\n\nIt has no early_data in it, though the client's hello had. So the server doesn't take the request that came "
                "with the hello. The client reads that here, and must send the request again after the handshake."
            )
        rfc = [(8446, "4.2.10")] if "early_data" in f or f.get("early_offered") else []
        return about(text, (8446, "4.3.1"), (7301, "3.2"), *rfc)
    if name == "EndOfEarlyData":
        return about(
            "The client says that no more early data comes. What follows is encrypted with the handshake's keys. It is a "
            "message of the handshake, so the client's Finished covers it too.",
            (8446, "4.5"),
        )  # fmt: skip
    if name == "CertificateVerify":
        return about(
            f"The {sender} signs the handshake so far with its certificate's private key. That proves it holds the key, and "
            "isn't just showing someone else's certificate. As the signature covers this handshake's fresh random "
            f"values, an old one can't be used again.\n\nThe signature is {f.get('signature_algorithm')}: its first part "
            "follows the kind of the certificate's key.", (8446, "4.4.3") if tls13 else (5246, "7.4.8"),
        )  # fmt: skip
    if name == "ServerKeyExchange" and f.get("by_key"):
        return about(
            f"The server's public key for this connection only ({f.get('key_share')}). It isn't signed, as the server has no "
            "certificate to sign for. Someone on the path could put in their own, but without the pre-shared key they couldn't "
            "make the connection's keys.\n\nThe fresh key gives forward secrecy: someone who steals the pre-shared key later "
            "still can't read this connection.", (5489, "2"),
        )  # fmt: skip
    if name == "ServerKeyExchange":
        return about(
            f"The server's public key for this connection only ({f.get('key_share')}), signed with its certificate's "
            f"private key, as {f.get('signature_algorithm')}. The signature proves it holds that key.\n\nAs the key is thrown away afterwards, someone who "
            "steals the certificate's key later still can't read this connection: forward secrecy.", (8422, "5.4"),
        )  # fmt: skip
    if name == "ServerHelloDone":
        return about("The server has said all it has to, and waits for the client.", (5246, "7.4.5"))
    if name == "ClientKeyExchange" and f.get("by_key") and "public_key" not in f:
        return about(
            f"The client says by which name the server knows its key, {f.get('psk')}. There is nothing else in it: without a fresh key "
            "exchange, both make the secret from the pre-shared key alone. So whoever gets that key later can read this "
            "connection, if they recorded it: there is no forward secrecy.\n\nThe name isn't encrypted, so anyone on the path can follow this "
            "client. The key itself isn't sent.",
            (4279, "2"), (4279, "7.1"), (4279, "7.3"),
        )  # fmt: skip
    if name == "ClientKeyExchange" and f.get("by_key"):
        return about(
            f"The client says by which name the server knows its key, {f.get('psk')}, and sends its public key for this "
            "connection. Both sides now make the same secret, from the key exchange and the pre-shared key together.\n\nThe "
            "name isn't encrypted, so anyone on the path can follow this client. The key itself isn't sent.",
            (5489, "2"), (4279, "7.3"),
        )  # fmt: skip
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
        if f.get("by_key"):
            text += f"\n\nIt also shows that the {sender} has the pre-shared key, or the ticket, as its keys are made from it."
        if f.get("read_by_server") is False:
            text += (
                "\n\nThe server can't even open this one. It was made with other keys than the server's, as the two pre-shared "
                "keys aren't the same."
            )
        if tls13 and sender == "client":
            text += "\n\nWith this, the client has nothing more to wait for, and can send its request at once."
        return about(text, (8446, "4.4.4") if tls13 else (5246, "7.4.9"))
    if name == "ApplicationData" and f.get("early"):
        return early_data(sender, f)
    if name == "ApplicationData":
        what = "request" if sender == "client" else "answer"
        return about(
            f"The {what} itself, in the protocol ALPN chose, or hello/1 without ALPN. An observer sees only that something of this size was sent.",
            *([(8446, "5.2")] if tls13 else []),
        )  # fmt: skip
    return None


def early_data(sender: str, f: dict) -> dict:
    """The request sent before the handshake is over."""
    if sender == "attacker":
        text = (
            "The attacker sends the client's encrypted request again, byte for byte. They can't read it. But they needn't: it "
            "was good once, and the server can't tell by looking at it that it is a copy."
        )
    else:
        text = (
            "The request itself, sent before the server has said anything. That spares a whole round trip. It is encrypted "
            "with a key made from the ticket's secret alone, as there has been no key exchange yet. So it lacks two "
            "things that data after the handshake has.\n\nOne is forward secrecy: whoever steals the key that seals the server's "
            "tickets can read it later. The other is a sign that it is fresh: nothing from the server went into it, so "
            "someone on the path can send a copy, and the copy is just as good."
        )
    if f["early"] == "skipped":
        text += "\n\nThe server doesn't take it. It throws the record away without opening it, and goes on with the handshake."
    if f["early"] == "too much":
        text += (
            "\n\nThe server should throw this record away unread, as it didn't take the ticket. But Mbed TLS 4.1.2 counts it "
            "against what the ticket allows, and without a ticket that is 0 bytes. So it finds that too much came, and ends "
            "the connection."
        )
    return about(text, (8446, "2.3"), (8446, "4.2.10"), (8446, "8"), (8446, "E.5"))


def on_the_way(name: str) -> dict:
    """A message that someone on the path changed, as they send it on."""
    if name == "ClientHello":
        return about(
            "The client's hello as the server gets it. Only the list of versions is another: TLS 1.3 isn't in it. The rest is as the client "
            "wrote it, down to its random value and the key share, which TLS 1.2 has no use for. Nothing in it tells the server that "
            "it was changed.", (8446, "4.2.1"), (8446, "D.2"),
        )  # fmt: skip
    return about(
        "The server's hello as the client gets it, with zeros where the mark was. The client offered TLS 1.3 and is answered with 1.2, which is "
        "what an older server does. So it goes on, for now.", (8446, "4.1.3"), (8446, "D.1"),
    )  # fmt: skip


def from_the_attacker(name: str, tls13: bool) -> dict | None:
    if name == "ClientHello" and not tls13:
        return about(
            "The client's hello, sent again by someone who saw it on the path. The ticket in it is the client's. But "
            "that is all they have: to go on, they would need the first connection's master secret. In TLS 1.2 no "
            "request comes before that, so a copy does no harm.", (5077, "3.1"),
        )  # fmt: skip
    if name == "ClientHello":
        return about(
            "The client's hello, sent again by someone who saw it on the path. They changed nothing in it, as its binder "
            "covers it, and they couldn't make a new one without the ticket's secret. The ticket in it is the client's.",
            (8446, "4.2.11.2"), (8446, "8"),
        )  # fmt: skip
    if name == "ChangeCipherSpec":
        return about(
            "It came after the client's hello, so the attacker sends it too. It means nothing in TLS 1.3.",
            (8446, "D.4"),
        )
    return None


ISSUERS = {
    "issuer": "Its name matches, it is allowed to sign certificates, and its key verifies the signature. So this is "
    "the issuer, and the check goes on with it.",
    "other name": "It has another name than the issuer the certificate gives, so it isn't tried further. That is "
    "normal: each candidate is looked at in turn, the trusted ones first.",
    "bad signature": "It has the right name, but its key doesn't verify the certificate's signature. So the "
    "certificate was changed after it was signed, or signed by someone else in this issuer's name.",
    "out of date": "It has the right name, but isn't valid at this time.",
    "not allowed to sign": "It has the right name, but isn't a CA certificate that may sign others: either it isn't a CA's, or its key usage says other things only.",
    "chain too long": "It allows fewer certificates below it than this chain has.",
}


def certificate_issuer(e: dict) -> dict:
    checker = e["program"]
    peer = "server" if checker == "client" else "client"
    if not e["candidate"]:
        return about(
            f"{e['subject']} says {e['issuer']} issued it, but no such certificate is among those the {checker} trusts, or "
            f"those the {peer} sent. So the chain ends without reaching a trusted root.", (5280, "6.1"),
        )  # fmt: skip
    where = f"is one the {checker} trusts" if e["source"] == "trusted" else f"was sent by the {peer}"
    return about(
        f"The {checker} looks for the certificate that issued {e['subject']}, which should be {e['issuer']}. It tries "
        f"{e['candidate']}, which {where}.\n\n{ISSUERS.get(e['result'], e['result'])}",
        (5280, "6.1.3"), (5280, "4.2.1.9"),
    )  # fmt: skip


PLURALS = {"version": "versions of TLS", "cipher suite": "cipher suites", "group": "groups",
           "protocol": "application protocols", "signature": "ways to sign"}  # fmt: skip
RULES = {
    "the newest": "Both sides want the newest version, so that is the one.",
    "the first that the other side offers": "Mbed TLS goes by the other side's order here: it takes the first one offered "
    "that it can use.",
    "the first of its own": "Mbed TLS goes by its own order here: it takes the first of its own that the client offers.",
    "the one whose key came along": "The client sent a key for this group already, as a guess. The server takes it, even if "
    "it likes another better, as asking for that one would cost a round trip.",
    "the one with the cipher suite's hash": "Mbed TLS's client doesn't go by the server's order in TLS 1.2: it signs with "
    "the hash that the cipher suite has.",
}


def choice(e: dict, tls13: bool) -> dict:
    """What a side chose, and from what (lab/choices.py)."""
    what, chosen, both = e["what"], e["chosen"], e["details"]["in_common"]
    chooser, other = e["program"], "server" if e["program"] == "client" else "client"
    plural, offered, own = PLURALS[what], e["details"]["offered"], e["details"]["taken"]
    rfc = {
        "version": [(8446, "4.2.1")],
        "cipher suite": [(8446, "4.1.1")] if tls13 else [(5246, "7.4.1.3")],
        "group": [(8446, "4.1.1"), (8446, "4.2.7")] if tls13 else [(8422, "5.4")],
        "protocol": [(7301, "3.2")],
        "signature": [(8446, "4.2.3")] if tls13 else [(5246, "7.4.1.4.1")],
    }[what]
    if not chosen:
        return about(
            f"The two have no {plural} in common that would do, so the handshake can't go on.\n\nThe {other} offers "
            f"{some(offered)}.\n\nThe {chooser} takes {some(own)}.",
            *rfc,
        )
    text = f"The {chooser} chooses {chosen}. "
    if len(both) == 1:
        text += f"It is the only one of the {other}'s {plural} that would do, so there was nothing to choose."
    else:
        text += f"{len(both)} of the {other}'s {plural} would do: {some(both)}.\n\n{RULES[e['rule']]}"
    if len(offered) > len(both):
        text += f"\n\nThe {other} offers more: {some([x for x in offered if x not in both])}. " + {
            "cipher suite": "Those are for another version or another kind of key, or the server doesn't take them.",
            "signature": f"Those don't fit the key in the {chooser}'s certificate, or the version"
            + (", or go with another hash." if "hash" in e["rule"] else "."),
        }.get(what, f"The {chooser} can't use those.")
    if what == "signature" and not tls13 and chosen.startswith("ecdsa_"):
        text += (
            "\n\nIn TLS 1.2 such a name stands for ECDSA and the hash only, so a key on another curve can sign by it too. In "
            "TLS 1.3 the curve counts as well."
        )
    return about(text, *rfc)


def some(names: list[str], most: int = 6) -> str:
    """The first few of a list, as the whole can be long. The step's fields have it all."""
    if not names:
        return "none"
    left = len(names) - most
    return ", ".join(names[:most]) + (f" and {left} more" if left > 0 else "")


def certificate_check(e: dict) -> dict:
    """One check of one certificate, which Mbed TLS made."""
    checker, good = e["program"], e["result"] == "good"
    peer = "server" if checker == "client" else "client"
    what, says, wanted = e["subject"], e["found"], e["wanted"]
    if e["check"] == "dates":
        return about(
            f"Each certificate says when it is valid. For {what} that is from {says} (UTC), and the {checker}'s clock says "
            f"{wanted}. "
            + {"good": "So it is valid now.", "expired": "So its time is over."}.get(e["result"], "So its time is still to come.")
            + "\n\nThe limit is there because a key can leak, and a CA's word shouldn't last for ever. The check is only as good as "
            "the clock: a device that has lost the time refuses good certificates, or takes old ones.",
            (5280, "4.1.2.5"), (5280, "6.1.3"),
        )  # fmt: skip
    if e["check"] == "revocation":
        return about(
            f"A CA can revoke a certificate before its time is over, for instance when its key was stolen. It then puts the "
            f"certificate's number on a list that it signs (a CRL). The {checker} has {says} (UTC), and {wanted}. "
            + {
                "good": "The number isn't there, so as far as the client can tell, the issuer hasn't revoked the certificate.",
                "revoked": "The number is there, so the certificate doesn't count any more, whatever else is right about it.",
                "list out of date": "But the list has run out. The certificate may have been revoked since, so Mbed TLS refuses it.",
            }.get(e["result"], "But the list isn't one that Mbed TLS can rely on.")
            + f"\n\nThe list comes from the CA, not in the handshake, so the {checker} has to fetch it beforehand, and again before it "
            "runs out. If it has none from a certificate's issuer, Mbed TLS leaves this check out and says nothing.",
            (5280, "3.3"), (5280, "5.1.2.5" if e["result"] == "list out of date" else "5.1.2.6"), (5280, "6.3"),
        )  # fmt: skip
    if e["check"] == "name" and says.startswith("CN="):
        return about(
            f"The client wants {wanted}. The certificate has no list of names (subjectAltName), so Mbed TLS looks at its "
            f"subject instead: {says}. "
            + ("That is the host, so Mbed TLS takes it." if good else "That isn't the host.")
            + "\n\nLong ago the subject was the only place for a host's name. RFC 9525 tells clients not to look there any "
            "more, and browsers don't, so they would refuse this certificate.",
            (9525, "6"), (5280, "4.2.1.6"),
        )  # fmt: skip
    if e["check"] == "name":
        return about(
            f"The client wants {wanted}, and the certificate is for {says or 'no host'}. "
            + (
                "So it is the right one."
                if good
                else "So it belongs to someone else, whoever issued it."
            )
            + "\n\nThe names are in its extension for alternative names (subjectAltName). One that starts with *. stands for any "
            "name with one more part. Without this check, anyone with a good certificate for a host of their own could pose as "
            "this one.",
            (9525, "6"), (5280, "4.2.1.6"),
        )  # fmt: skip
    if e["check"] == "use":
        limits = (
            "It says nothing of its use, so it is good for any."
            if says == "anything"
            else "The certificate says that it is for any use, in its extended key usage."
            if says == "any use"
            else f"The certificate says that it is for {says}, in its extended key usage."
        )
        return about(
            f"The {checker} looks whether the {peer}'s certificate is meant for {wanted}. {limits} "
            + ("So it fits." if good else "So it doesn't fit, though a CA may well have issued it."),
            (5280, "4.2.1.12"),
        )
    if e["check"] == "key use":
        return about(
            f"The {peer} proves who it is with a signature by the certificate's key. A certificate can say what its key may do, "
            f"in its key usage. This one says: {says}. "
            + ("So its key may sign." if good else "So its key may not sign, though it could.")
            + "\n\nA CA uses this to keep a key to one job. Older TLS had a way for a server to use an RSA key without signing: "
            "the client encrypted a secret to it. TLS 1.3 dropped that, and Mbed TLS 4 has it no more either.",
            (5280, "4.2.1.3"),
        )  # fmt: skip
    if e["check"] == "curve":
        return about(
            f"In TLS 1.2 a side's groups are for the certificate's key too. This key is on {says}, which is "
            f"{'one' if good else 'not one'} of the {checker}'s groups.",
            (8422, "5.3" if peer == "server" else "5.6"),
        )
    return about(
        f"{what} is {says}. The {checker} takes only what nobody can break in practice: {wanted}. "
        + ("So it is strong enough." if good else "So it is too weak, or its issuer's key is.")
        + "\n\nA certificate signed with a broken hash such as SHA-1 could be a forgery that has the same hash as a real one. A "
        "root that is trusted already isn't checked for this, as nobody relies on its signature.",
        (9325, "4.5"), (5280, "6.1.3"),
    )  # fmt: skip


def certificate_checked(e: dict) -> dict:
    flags, checker = e["flags"], e["program"]
    peer = "server" if checker == "client" else "client"
    place = {0: f"the {peer}'s own certificate"}.get(e["depth"], f"{e['depth']} above the {peer}'s certificate")
    if not flags:
        text = (
            f"The {checker} accepts {e['subject']} ({place}): signed by the next one, or trusted itself, and valid now."
        )
        if e["depth"] == 0 and checker == "client":
            if not e.get("expected"):
                return about(f"{text} Whether it names the right host, nobody has checked.", (5280, "6.1.3"))
            text += f" It also names {e['expected']}, the host the client wants."
            return about(text, (5280, "6.1.3"), (9525, "6"))
        return about(text, (5280, "6.1.3"))
    reasons, sections = [], [(5280, "6.1.3")]
    if flags & 0x01:
        reasons.append("its validity period has ended")
        sections.append((5280, "4.1.2.5"))
    if flags & 0x200:
        reasons.append("its validity period hasn't begun")
        sections.append((5280, "4.1.2.5"))
    if flags & 0x02:
        reasons.append("its issuer has revoked it")
        sections.append((5280, "3.3"))
    if flags & 0x20:
        reasons.append("the list that would say whether it was revoked has run out")
        sections.append((5280, "5.1.2.5"))
    if flags & 0x04:
        reasons.append(f"it doesn't name {e.get('expected') or 'the host'}, which the client wants")
        sections.append((9525, "6"))
    if flags & 0x08:
        reasons.append(
            "it isn't linked to a trusted root by good signatures (the steps before this say where it broke)"
        )
    return about(
        f"The {checker} finds a problem with {e['subject']} ({place}): "
        f"{', and '.join(reasons) or e['problems'].strip()}."
        + (
            " A server that only asks for a certificate goes on, but knows no more about the client."
            if peer == "client"
            else ""
        ),
        *dict.fromkeys(sections),
    )


# What Mbed TLS does in each state that has to do with a message: whose it is,
# and which. The others are in WORK. A state may find that there is none.
STATES = {
    "CLIENT_HELLO": ("client", "ClientHello"),
    "END_OF_EARLY_DATA": ("client", "EndOfEarlyData"),
    "CLIENT_CCS_AFTER_CLIENT_HELLO": ("client", "ChangeCipherSpec"),
    "HELLO_RETRY_REQUEST": ("server", "HelloRetryRequest"),
    "SERVER_HELLO": ("server", "ServerHello"),
    "ENCRYPTED_EXTENSIONS": ("server", "EncryptedExtensions"),
    "CERTIFICATE_REQUEST": ("server", "CertificateRequest"),
    "SERVER_CERTIFICATE": ("server", "Certificate"),
    "SERVER_KEY_EXCHANGE": ("server", "ServerKeyExchange"),
    "SERVER_HELLO_DONE": ("server", "ServerHelloDone"),
    "CLIENT_CERTIFICATE": ("client", "Certificate"),
    "CLIENT_KEY_EXCHANGE": ("client", "ClientKeyExchange"),
    "CERTIFICATE_VERIFY": ("client", "CertificateVerify"),  # in TLS 1.3 the server's
    "CLIENT_CERTIFICATE_VERIFY": ("client", "CertificateVerify"),
    "CLIENT_CHANGE_CIPHER_SPEC": ("client", "ChangeCipherSpec"),
    "CLIENT_CCS_BEFORE_2ND_CLIENT_HELLO": ("client", "ChangeCipherSpec"),
    "CLIENT_CCS_AFTER_SERVER_FINISHED": ("client", "ChangeCipherSpec"),
    "SERVER_CHANGE_CIPHER_SPEC": ("server", "ChangeCipherSpec"),
    "SERVER_CCS_AFTER_SERVER_HELLO": ("server", "ChangeCipherSpec"),
    "SERVER_CCS_AFTER_HELLO_RETRY_REQUEST": ("server", "ChangeCipherSpec"),
    "CLIENT_FINISHED": ("client", "Finished"),
    "SERVER_FINISHED": ("server", "Finished"),
}
# These have no message in some handshakes, and Mbed TLS passes through them all the same.
MAYBE = {"SERVER_KEY_EXCHANGE", "CERTIFICATE_REQUEST", "SERVER_CERTIFICATE", "CLIENT_CERTIFICATE", "CERTIFICATE_VERIFY",
         "CLIENT_CCS_AFTER_SERVER_FINISHED", "SERVER_CCS_AFTER_SERVER_HELLO"}  # fmt: skip
SURE = {"SERVER_CERTIFICATE", "CERTIFICATE_VERIFY"}  # but TLS 1.3 comes to these only for a message
WORK = {
    "FLUSH_BUFFERS": "it sends whatever is still waiting to go out.",
    "HANDSHAKE_WRAPUP": "it puts the handshake's own data away, and keeps what the connection needs.",
    "HANDSHAKE_OVER": "nothing is left to do, and the connection is ready for the program's data.",
    "TLS1_3_NEW_SESSION_TICKET": "the handshake is over, and the server can send the client a ticket for another time.",
}


def state(e: dict, tls13: bool) -> dict:
    """What a side goes on to when Mbed TLS moves from one state to another."""
    name = e["entered"]
    if name in STATES:
        whose, message = STATES[name]
        if name == "CERTIFICATE_VERIFY" and tls13:
            whose = "server"
        work = f"it {'sends' if whose == e['program'] else 'waits for'} the {whose}'s {message}"
        work = work.replace(f"sends the {whose}'s", "sends its")
        work += ", if this handshake has one." if name in MAYBE and not (tls13 and name in SURE) else "."
        if name == "SERVER_HELLO" and tls13 and e["program"] == "client":
            work += " The first time, a HelloRetryRequest can come in its place."
        if name == "SERVER_CHANGE_CIPHER_SPEC" and not tls13:
            work += " A ticket comes just before it, if the server gives one."
    else:
        work = WORK.get(name, "Mbed TLS has no more to say about it than its name.")
    return about(
        f"The {e['program']}'s Mbed TLS is done with {e['left']}, and goes on to {name}: {work}\n\nMbed TLS works through a "
        "handshake in states, and each step does the work of one. The names are its own. TLS fixes the order of the "
        "messages, not how a library keeps count of them.",
        *([(8446, "A.1" if e["program"] == "client" else "A.2")] if tls13 else [(5246, "7.3")]),
    )


def ticket_age(off: int) -> dict:
    """The server doesn't take a ticket that is `off` milliseconds older than the client's hello says."""
    return about(
        "The server has opened the ticket, and looks at its age. The hello says how old the ticket was when the client sent it. By the "
        f"server's own count, it is {abs(off) / 1000:.1f} seconds {'more' if off > 0 else 'less'}. Mbed TLS lets the two differ by 6 seconds, for a slow network or clocks that "
        "don't run quite alike. This is too much, so it doesn't take the ticket, nor the early data, and goes on as with a new client."
        "\n\nA client that comes back late has no trouble with this: its own count has gone on too. The two differ only if a hello was held up on "
        "the way, or if it is a copy. And whoever has a copy can't correct the age, as the hello's binder covers it."
        "\n\nIt isn't enough by itself. A copy that is sent sooner is taken, and one can be sent within a moment. So a server must also "
        "remember the tickets that were used, or take nothing as early data that does harm if it is done twice.",
        (8446, "8.3"), (8446, "4.2.10"), (8446, "8"),
    )  # fmt: skip


def in_between(kind: str, side: str) -> dict:
    """What an attacker in between does with what the two say. `side` is whom they are on this connection."""
    if kind == "app.request" and side == "server":
        return about(
            "The attacker reads the client's request. The client encrypted it, but with keys that it made together with them.\n\n"
            "Next they connect to the real server, as the client."
        )
    if kind == "app.request":
        return about(
            "The attacker asks the server for something else: an order, where the client only said hello. TLS protects what is sent on a connection "
            "from changes, but these are two connections, and between them everything is in the clear."
        )
    if side == "client":
        return about(
            "The attacker reads the server's answer. It says that an order was done, which the client would notice."
        )
    return about(
        "The attacker takes the order out of the answer and encrypts the rest for the client, with the keys of the first connection."
    )


def with_the_server_s_key(e: dict, tls13: bool) -> dict | None:
    """What is different if the attacker in between has the key of the server's
    certificate (LES-12), and not a pre-shared one. None for the rest."""
    kind, side, client = e["event"], e.get("side"), e["program"] == "client"
    if kind == "lab.stolen":
        return about(
            f"Someone who can change where the client's connection goes has got hold of the private key of the server's certificate, for {e['subject']}. They broke into "
            "the server, or found a backup. The certificate itself is no secret: the server shows it to everyone.\n\nIn the lab they get these two files and "
            "nothing else. With them they can be the server to the client.", (8446, "4.4.3") if tls13 else (5246, "7.4.3"),
        )  # fmt: skip
    if kind == "cert.unchecked" and side:
        return about(
            "The attacker doesn't check the server's certificate. They know whom they have connected to, and have the same one themselves."
        )
    if kind == "tls.connected" and client and side:
        return about("The attacker is connected to the real server, as any client could be.")
    if kind == "tls.connected" and client:
        return about(
            f"For the client, the handshake is done, with {e['cipher_suite']}, and all is well. It isn't the server, though: it is the attacker. The client was right in all that it "
            "checked. The certificate is the real one, and whoever is there has its key. TLS can show that and no more, not whether the key was stolen.\n\nA fresh key "
            "exchange makes no difference: the client did it with the attacker. What helps is that the CA revokes the certificate and the client learns "
            "of it, or that the certificate soon runs out.", (8446, "E.1") if tls13 else (5246, "F.1.1"), (5280, "3.3"),
        )  # fmt: skip
    if kind == "tls.connected" and not side:
        return about(
            f"For the server, the handshake is done, with {e['cipher_suite']}. It didn't learn who the client is, as most servers don't: anyone may connect. So "
            "nothing is wrong here, and the server can't know that the real client is behind this one.\n\nIf the server demanded a certificate, the attacker would have none "
            "to show: they have the server's key, and not the client's.", (8446, "4.3.2") if tls13 else (5246, "7.4.4"),
        )  # fmt: skip
    if kind == "app.order":
        return about(
            "The server does an order, and the client never gave one. It asked for a greeting, and the attacker sent this in its place."
        )
    if kind == "app.answer" and e["program"] == "server" and not side:
        return about(
            "The server sends its answer, encrypted, to whoever connected. It says that an order was done, but the attacker is the one who reads that."
        )
    if kind == "app.answer" and client and not side:
        return event({**e, "attacked": "between"}, tls13)
    return None


def with_a_ca_s_key(e: dict, tls13: bool) -> dict | None:
    """The same, if they have a CA's key (LES-14), and made a certificate with it."""
    kind, side, client = e["event"], e.get("side"), e["program"] == "client"
    if kind == "lab.stolen":
        who = {
            "intermediate": f"the intermediate that signed the server's certificate, {e['subject']}",
            "root": f"the root itself, {e['subject']}",
        }[e["whose"]]
        return about(
            f"Someone who can change where the client's connection goes has got hold of the private key of a CA: {who}. The server has lost nothing, and whoever runs it "
            "has done nothing wrong.\n\nThis is worse than the server's own key. A CA can sign a certificate for any host, and so can whoever has its key. That is why a root's "
            "key is kept offline, and an intermediate signs from day to day.", (5280, "8"),
        )  # fmt: skip
    if kind == "lab.forged":
        return about(
            f"They make a key of their own, and a certificate for it that says what the server's says: it is for {e['subject']}. They sign it with the stolen key, as {e['issuer']}. "
            f"\n\nIts number is {e['number']}, and that of the server's certificate is {e['real']}. The CA has never seen the new one, so it can't put it on a list. "
            "Browsers ask for proof that a certificate is in public logs (Certificate Transparency), so that someone can notice such a one. Mbed TLS doesn't.",
            (5280, "4.1.1.3"), (5280, "8"),
        )  # fmt: skip
    if kind == "cert.unchecked" and side:
        return about(
            "The attacker doesn't check the server's certificate. They know whom they have connected to, and have copied what it says."
        )
    if kind == "tls.connected" and client and not side:
        return about(
            f"For the client, the handshake is done, with {e['cipher_suite']}, and all is well. It isn't the server, though: it is the attacker. The client was right in all that it "
            "checked. The certificate names the host, and a CA that the client trusts has signed it. Who used the CA's key, the client can't see.\n\nRevoking the "
            "server's certificate wouldn't help, as this is another one. "
            + (
                "The CA above has to revoke the intermediate, and the client has to have its list. Then every certificate from that intermediate is refused, the real server's too."
                if e["ca"] == "intermediate"
                else "Nor do lists: nobody is above the root to revoke it, and whoever has its key can sign lists as well. The client has to stop trusting this root, with an update of "
                "its software or its settings. Then every certificate under it is refused, the real server's too."
            ),
            (8446, "E.1") if tls13 else (5246, "F.1.1"), (5280, "6.1"), (5280, "8"),
        )  # fmt: skip
    if kind == "tls.connected" and not client and not side:
        return about(
            f"For the server, the handshake is done, with {e['cipher_suite']}. It didn't learn who the client is, as most servers don't: anyone may connect. So "
            "nothing is wrong here, and the server can't know that the real client is behind this one, nor that there is a second certificate in its name.",
            (8446, "4.3.2") if tls13 else (5246, "7.4.4"),
        )  # fmt: skip
    return with_the_server_s_key(e, tls13)


def event(e: dict, tls13: bool, certificate_asked: bool = False, forgotten: str = "") -> dict | None:
    """What one of the programs' own events means, or None. `certificate_asked`
    is whether the server asked the client for one on this connection, and
    `forgotten` what showed who the client was on the one that this goes on
    from, a certificate or a key, if this one goes on from another."""
    kind = e["event"]
    if e.get("attacked") == "stolen" and (told := with_the_server_s_key(e, tls13)):
        return told
    if e.get("attacked") == "forged" and (told := with_a_ca_s_key(e, tls13)):
        return told
    if kind == "tls.state":
        return state(e, tls13)
    if kind == "lab.reconnect" and e.get("attacked"):
        return about("The server waits for one more connection. It doesn't know who will come.")
    if kind == "wire.copied":
        return about(
            f"Someone on the path saw what the client sent on its second connection, {counted(e['records'])}, before the server "
            "had answered. Now they open a connection of their own and send the same bytes. They have no key, "
            "no ticket's secret and no certificate: in the lab, they get nothing but those bytes.\n\nIt needn't be a break-in: "
            "whoever runs a network that the client uses can do this.", *([(8446, "8"), (8446, "E.5")] if tls13 else []),
        )  # fmt: skip
    if kind == "wire.changed" and e["what"] == "offer":
        return about(
            "The client offers TLS 1.3 and 1.2, and the attacker leaves only 1.2. They need no key for it, as the hello is in the clear: there "
            "is nothing yet to encrypt it with. Everything else they pass on as it is.\n\nWhy would they? An older version has "
            "weaknesses that a newer one doesn't. In TLS 1.2 the certificates are there to read, and some servers still take old ciphers with "
            "it. Such downgrade attacks have worked: on SSL 2.0, which didn't check the handshake, and later on browsers that tried again with an older version when a newer one failed.",
            (8446, "4.1.3"), (8446, "4.2.1"),
        )  # fmt: skip
    if kind == "wire.changed":
        return about(
            "The attacker knows what the mark is for, and writes zeros over it. The server's hello is in the clear too, so nothing stops them "
            "here.", (8446, "4.1.3"),
        )  # fmt: skip
    if kind == "wire.waits":
        return about(
            f"Someone on the path saw what the client sent on its second connection, and keeps a copy. They wait for {e['seconds']} seconds before "
            "they send it. A copy may come late for many reasons: whoever made it had no use for it before, or tries it again and again.",
            *([(8446, "8")] if tls13 else []),
        )  # fmt: skip
    if kind == "wire.recorded":
        return about(
            f"Someone on the path has recorded all that the two sent, {counted(e['records'])}. It is over now, and they couldn't read what was "
            "encrypted. But a recording can wait.", *([(8446, "E.1")] if tls13 else []),
        )  # fmt: skip
    if kind == "lab.leaked":
        return about(
            f"Years may have passed. Now the same person has got hold of the key for {e['identity']}: from a device that was stolen or "
            "thrown away, from a backup, or from the server. In the lab they get nothing else, and work out every other key "
            "themselves from the recording, by the RFCs' formulas.", (8446, "7.1") if tls13 else (4279, "7.1"),
        )  # fmt: skip
    if kind == "wire.opened":
        what = "request" if e["sender"] == "client" else "answer"
        return about(
            f"They read the {what}. With the pre-shared key and the messages that are in the clear, they made the same keys as the {e['sender']}, "
            "as nothing else went into them.\n\nEvery connection that this key alone ever protected is open to them now, as far as "
            "they recorded it. A fresh key exchange would have prevented this.",
            *([(8446, "2.2"), (8446, "E.1")] if tls13 else [(4279, "7.1")]),
        )  # fmt: skip
    if kind == "lab.stolen" and e["whose"] == "client":
        return about(
            f"Someone else has got hold of the client's certificate, for {e['subject']}, and its private key: from a device that was stolen, sold or thrown away. In "
            "the lab they get these two files and nothing else. They need nothing else: what a client offers, anyone can read in its hello.\n\nThe certificate "
            "is no secret by itself. In TLS 1.2 anyone on the path can read it, but without the key it is of no use.",
            (8446, "4.4.3") if tls13 else (5246, "7.4.8"),
        )  # fmt: skip
    if kind == "lab.lists":
        return about(
            f"Someone has noticed that the client's key was stolen, and told the CA, {e['issuer']}. It has revoked the certificate, and the server now has its new list. "
            "All of this takes time, and until the server has the list, the thief gets in.\n\nThe list says which certificate, not who shows it. So "
            "the real device would be refused from now on too, and needs a new key and a new certificate.",
            (5280, "3.3"), (5280, "5.1.2.6"),
        )  # fmt: skip
    if kind == "cert.unchecked" and e["program"] == "attacker":
        return about("The attacker doesn't check the server's certificate. They know whom they have connected to.")
    if kind == "lab.stolen":
        return about(
            f"Years may have passed. Now the same person has got hold of the private key of the server's certificate, for {e['subject']}: they broke into the "
            "server, or found a backup. In the lab they get that key, the certificate, which is no secret, and the recording.\n\nThey look for a use for the "
            "key, and there is none. What encrypted the connection was made from a key exchange, and this key isn't part of it.",
            (8446, "E.1") if tls13 else (8422, "2"),
        )  # fmt: skip
    if kind == "wire.sealed" and e.get("by_certificate"):
        return about(
            f"The {e['sender']}'s first encrypted record doesn't open, and so nor do those after it. The server only signed with the stolen key, to show "
            "that it was the server. The keys that encrypt came from a key exchange, whose private parts were never sent, and both threw them away.\n\n"
            "This is forward secrecy. It wasn't always so: up to TLS 1.2 a client could also encrypt its secret with the key in the certificate (the RSA key exchange), and then whoever "
            "stole that key could read every old recording. TLS 1.3 has no such thing any more, and nor has Mbed TLS since 4.0.\n\nNew connections are another "
            "matter: with this key they can pose as the server, until the certificate runs out or is revoked.",
            *([(8446, "1.2"), (8446, "E.1")] if tls13 else [(5246, "F.1.1.2"), (8422, "2")]),
        )  # fmt: skip
    if kind == "wire.sealed":
        return about(
            f"The key isn't enough. The {e['sender']}'s first encrypted record doesn't open, and so nor do those after it. The two also did a key exchange, "
            "and what it gave went into the keys. That was never sent, and both threw it away.\n\nThis is forward secrecy: a "
            "key that leaks later doesn't open what was said before. But from now on, whoever has it can pose as either side.",
            *([(8446, "2.2"), (8446, "E.1")] if tls13 else [(5489, "2")]),
        )  # fmt: skip
    if kind == "lab.no_early_data":
        return about(
            "The server no longer takes early data, though it did when it gave its ticket. It happens when its settings "
            "are changed, or when another server behind the same name gets the connection. A server is always free to refuse it.",
            *([(8446, "4.2.10")] if tls13 else []),
        )  # fmt: skip
    if kind == "tls.ticket":
        text = (
            "This server notes each ticket that it opens, and takes none a second time. It hasn't seen this one before."
            if e["result"] == "first use"
            else "The server has opened this ticket before, so it doesn't take it. It treats the client as a new one, and asks for a "
            "whole handshake." + (" Early data goes with the ticket, so it isn't read." if tls13 else "")
        )
        return about(
            text + "\n\nThis is the program's own work: Mbed TLS has no defence against copies. A server must remember the tickets "
            "for as long as they could be used, and several servers behind one name must share that memory, or a copy "
            "sent to another one works.", *([(8446, "8.1"), (8446, "8")] if tls13 else []),
        )  # fmt: skip
    if kind == "tls.early_data" and e["result"] == "taken":
        return about(
            "The server has said that it took the early data, so the client doesn't send its request again.",
            (8446, "4.2.10"),
        )
    if kind == "tls.early_data":
        return about(
            "The server didn't take the early data, so the client sends the request again, now with the handshake's protection. "
            "It must know that this can happen, and keep the request until then.\n\nIt must be careful too. A client that sends again "
            "whatever wasn't answered can be made to have it done twice.", (8446, "4.2.10"), (8446, "E.5"),
        )  # fmt: skip
    if kind == "app.order" and e.get("attacked") == "between":
        return about(
            "The server does an order for device-1, and device-1 never gave one. The client asked for a greeting, and the attacker sent this "
            "in its place. The server's records will say that the device ordered it."
        )
    if kind == "app.order" and e["orders"] != "1":
        return about(
            f"The server does the order again: that is {e['orders']} now, and the client asked for one. Nothing was broken into. "
            "The attacker couldn't read the request, and doesn't get the answer. The server just can't tell a "
            "copy of early data from the first.\n\nA request in early data must be one that does no harm if it is done "
            "twice, such as reading a page. An order isn't. TLS leaves that to the program, and so does Mbed TLS. If a "
            "server takes orders so, it must see for itself that it does each only once.\n\nMbed TLS does look at the ticket's age: a copy sent "
            "more than about 6 seconds late isn't taken. That makes the time for this short, but doesn't close it.",
            (8446, "8"), (8446, "8.3"), (8446, "E.5"),
        )  # fmt: skip
    if kind == "app.order":
        return about(
            "The server does what the client asks. An order, unlike a greeting, makes a difference if it is done twice, so the "
            "server counts them."
        )
    if kind == "lab.reconnect":
        text = "The first connection is closed. The client opens another one"
        if e.get("with") == "nothing":
            return about(
                f"{text}, and has nothing to go on from. TLS 1.3 has no session IDs any more: only a ticket can do that, and this "
                "server gives none. So they do the whole handshake again.\n\nA hello still has a field for the ID. In TLS 1.3 it is "
                "only there so that the handshake looks like TLS 1.2 to network equipment.", (8446, "2.2"), (8446, "D.4"),
            )  # fmt: skip
        if e.get("with") == "session id":
            return about(
                f"{text}, and has the ID of the first one's session, with its master secret. The server keeps the same.",
                (5246, "7.3"),
            )
        if e.get("with") == "ticket":
            return about(f"{text}, and has the ticket from the first.", (8446, "2.2") if tls13 else (5077, "3.1"))
        return about(f"{text}.")
    if kind == "lab.forgot":
        return about(
            "The server no longer has the sessions that it remembered. It happens when a server is started again, when its "
            "memory for them is full or their time is up, or when another one behind the same name gets the connection.",
            (5246, "F.1.4"),
        )
    if kind == "tls.session" and e.get("made_up"):
        return about(
            "The client's hello has a session ID, so the server looks for it. But there was no session before: a client that "
            "offers TLS 1.3 makes one up, so that network equipment takes its hello for one of TLS 1.2. So they go on with a "
            "whole handshake, as they would have anyway.", (8446, "D.4"), (8446, "4.1.2"),
        )  # fmt: skip
    if kind == "tls.session":
        text = {
            "kept": "The server keeps this session in its memory, by its ID: the master secret, the cipher suite, and the client's "
            "certificate if it showed one. That is a secret that must be kept safe, and thrown away in time.",
            "known": "The client shows the ID of an earlier session, and the server remembers it. So they can go on from there.",
            "unknown": "The client shows the ID of an earlier session, and the server remembers none by it. So they start over.",
        }[e["result"]]
        return about(text, (5246, "7.3"), (5246, "F.1.4"))
    if kind == "lab.ticket_key":
        return about(
            "The server now seals its tickets with another key, and can't open the ones it gave before. It happens when a "
            "server is started again, or when another one behind the same name gets the connection.",
            *([] if tls13 else [(5077, "3.1")]),
        )
    if kind == "cert.issuer":
        return certificate_issuer(e)
    if kind == "cert.check":
        return certificate_check(e)
    if kind == "cert.checked":
        return certificate_checked(e)
    if kind == "cert.unfit" and e["flags"] & BAD_KEY:
        other = "server" if e["program"] == "client" else "client"
        text = (
            f"The {e['program']} finds that the key in the {other}'s certificate is on a curve that isn't among its own "
            "groups. In TLS 1.2 those are for the certificate's key too, and not only for the key exchange. In TLS 1.3 "
            "they are for the key exchange only."
        )
        if other == "client":
            text += " RFC 8422 asks this of a server's certificate, and Mbed TLS of a client's too."
        if e["flags"] & ~BAD_KEY:
            text += f"\n\nIt finds more than that: {e['problems'].strip()}"
        return about(text, (8422, "5.3" if other == "server" else "5.6"))
    if kind == "cert.unfit":
        return about(
            f"The {e['program']} finds that the certificate isn't meant for this, though a CA it trusts issued it: "
            f"{e['problems'].strip()}. The certificate says itself what it is for, in its extended key usage, and what its key may do, in its key usage. Without this check, "
            "whoever has a certificate of one kind could pose as the other: any client as a server, for one.",
            (5280, "4.2.1.12"),
        )
    if kind == "cert.unchecked" and e["skipped"] == "name":
        return about(
            f"The client doesn't check which host the certificate names: {e['names']}. A CA it trusts issued the certificate, but to "
            "whom? Whoever has one for any host at all, even their own, could pose as this one. A TLS library can't "
            "guess the name: the program must tell it which to expect.",
            (9525, "6"),
        )
    if kind == "cert.unchecked" and e["skipped"] == "revocation":
        return about(
            f"The certificate of {e['subject']} was revoked by its issuer, and the client has accepted it. Only the lab knows: nothing in the "
            "certificate says so, as it is the same one as before. A client can tell only if it asks someone, and this one has no list "
            "of revoked certificates. If the certificate was revoked because its key was stolen, the thief could be at the other end.\n\n"
            "Mbed TLS checks this only if the program gives it the CA's list. It says nothing if there is none. A certificate that is "
            "valid for a short time only limits the harm: it soon runs out by itself.",
            (5280, "3.3"),
        )  # fmt: skip
    if kind == "cert.unchecked":
        return about(
            "The client takes the certificate without checking it: neither who issued it, nor when it is valid, nor which "
            "host it names. The connection is still encrypted, and the server holds the certificate's key, but anyone can "
            "make a certificate. An attacker on the path could show their own, and read and change everything.",
            (5280, "6.1"), (9525, "6"),
        )  # fmt: skip
    if kind == "tls.sni" and e["chosen"] and e.get("by_key"):
        return about(
            f"The client asked for {e['asked']}, which is one of the server's hosts, so the server answers as that one. It has "
            "a certificate for it too, but with a pre-shared key it sends none.", (6066, "3"),
        )  # fmt: skip
    if kind == "tls.sni" and e["chosen"] and e.get("resumed"):
        return about(
            f"The client asked for {e['asked']}, which is one of the server's hosts, so the server answers as that one. It has "
            "a certificate for it, but sends it only in a whole handshake. This connection goes on from the one before, so "
            "it isn't sent.", (6066, "3"),
        )  # fmt: skip
    if kind == "tls.sni":
        text = (
            f"The client asked for {e['asked']}, and the server has a certificate for it: that is the one it will send."
            if e["chosen"]
            else f"The client asked for {e['asked']}, and the server has no certificate for it."
        )
        many = ", " in e["hosts"]
        hosts = f"{'Its hosts are' if many else 'Its only host is'} {e['hosts'].replace(', ', ' and ')}"
        return about(f"{text} {hosts}.", (6066, "3"))
    if kind == "tls.no_alpn":
        return about(
            "The client's hello has no ALPN, so it doesn't say which protocol it means to speak. This server refuses it "
            "rather than guess. If a server guesses, someone on the path can lead a client to another service than it "
            "meant, and that one takes the message for its own protocol. Mbed TLS would go on: the lab's program decides this.",
            (7301, "3.2"), (9325, "3.8"),
        )  # fmt: skip
    if e.get("side") and kind in ("app.request", "app.answer"):
        return in_between(kind, e["side"])
    if kind == "tls.connected" and e.get("attacked") == "between" and e["program"] == "client":
        return about(
            f"For the client, the handshake is done, with {e['cipher_suite']}, and all is well. It checked that the other side has the key, "
            "and this one has. But it isn't the server: it is the attacker. On the path, they could answer the client's connection "
            "themselves.\n\nBoth sides have the same key, so the one that a client keeps is also enough to pose as the server. A "
            "certificate is different: a server shows it and keeps the private key to itself, so nothing that a client has "
            "can stand in for that.\n\nA fresh key exchange makes no difference: the client did it with the attacker.",
            *([(8446, "2.2"), (8446, "E.1")] if tls13 else [(4279, "7")]),
        )  # fmt: skip
    if kind == "app.answer" and e.get("attacked") == "between" and e["program"] == "client":
        return about(
            "The client has decrypted the answer, and it is what it would have expected. Nothing here shows that the server was asked for something "
            "else, or that anyone but the server has read it. The encryption did its work, but only as far as the attacker."
        )
    if kind == "app.answer" and e.get("attacked") == "between":
        return about(
            "The server sends its answer, encrypted, to whom it takes for device-1. It says that an order was done, but the attacker "
            "is the one who reads that."
        )
    if kind == "lab.psk" and e["program"] == "attacker" and e.get("attacked") == "between":
        return about(
            f"Someone who can change where the client's connection goes has got hold of the key for {e['identity']}: whoever runs a network that "
            "the client uses, for one. In the lab they get nothing else. With the key they can be the server to the client, and the client to the server.",
            (8446, "2.2") if tls13 else (4279, "2"),
        )  # fmt: skip
    if kind == "lab.psk" and e["program"] == "attacker":
        return about(
            f"Someone else has got hold of the key for {e['identity']}: from a device that was stolen or thrown away, from a backup, or from "
            "the server. In the lab they get nothing else. They need nothing else: what a client offers, anyone can read "
            "in its hello.", (8446, "2.2") if tls13 else (4279, "2"),
        )  # fmt: skip
    if kind == "lab.psk":
        return about(
            f"The {e['program']} was given this key beforehand, and it is for {e['identity']}. Whoever has it can pose as either "
            "side, so each client should have one of its own. It must be random: a word or a short code could be guessed "
            "by someone who only listened to a handshake." + NEVER, (8446, "2.2") if tls13 else (4279, "2"),
        )  # fmt: skip
    if kind == "tls.psk":
        text = (
            f"The client says that it is {e['identity']}, and the server has a key by that name. "
            + (
                "Next it checks the client's proof with it."
                if tls13
                else "If it isn't the same as the client's, the next encrypted message won't open."
            )
            if e["result"] == "known"
            else f"The client says that it is {e['identity']}, and the server has no key by that name."
        )
        return about(text, (8446, "4.2.11") if tls13 else (4279, "2"))
    if kind == "tls.connected" and e.get("attacked") in ("posing", "between"):
        return about(
            f"For the server, the handshake is done, with {e['cipher_suite']}, and all is well. It checked that the client has the key, "
            "and this one has. TLS shows who has a key, not who should have it, so nothing here tells the server that this is someone else."
            "\n\nA fresh key exchange makes no difference: it keeps old connections closed, not new ones. What helps is to stop "
            "taking the key, as soon as someone knows that it leaked, and to give each device one of its own, so that only that one "
            "must be replaced.", (8446, "2.2") if tls13 else (4279, "2"),
        )  # fmt: skip
    if kind == "tls.connected" and e.get("attacked") == "certificate":
        return about(
            f"For the server, the handshake is done, with {e['cipher_suite']}, and all is well. The client's certificate is the real one, and whoever is there has its "
            "key. TLS can show that and no more, so nothing here tells the server that this is someone else.\n\nWhat helps is that the CA revokes the "
            "certificate and the server gets its list, or that the certificate soon runs out. And each device should have one of its own, so that only that one must be replaced.",
            (8446, "4.4.3") if tls13 else (5246, "7.4.8"), (5280, "3.3"),
        )  # fmt: skip
    if kind == "app.answer" and e.get("attacked") in ("posing", "certificate"):
        return about(
            "The server answers the attacker as it answered the device. Whatever that client may do or read, they now can too."
        )
    if kind == "tls.connected":
        protocol = f", and they will speak {e['alpn']}" if e["alpn"] else ""
        text = f"For this side, the handshake is done: {e['version']} with {e['cipher_suite']}{protocol}."
        if tls13 and certificate_asked and e["program"] == "client":
            text += (
                "\n\nBut the server hasn't told yet whether it accepts the client's certificate. A TLS 1.3 client should "
                "take its first answer as the sign of that."
            )
            return about(text, (8446, "4.4.2.4"))
        if forgotten == "key" and e["program"] == "server":
            text += (
                "\n\nOn the first connection the server looked up the client's key by its name. Going on from there "
                "spares that, but neither a ticket nor what the server remembers of a session holds the name. So the program no "
                "longer knows which client this is, only that it is the same one. A server that needs the name must keep it "
                "itself."
            )
            return about(text, *([(8446, "2.2"), (8446, "4.6.1")] if tls13 else [(5246, "F.1.4")]))
        if tls13 and forgotten and e["program"] == "server":
            text += (
                "\n\nOn the first connection the server asked who the client was. It doesn't ask again, and Mbed TLS 4.1.2 "
                "doesn't put the client's certificate in a TLS 1.3 ticket. So the program no longer knows which client this "
                "is, only that it is one it gave a ticket to. A server that decides by the certificate must keep the "
                "client's name with the ticket, or give no tickets. In TLS 1.2, Mbed TLS keeps the certificate in the ticket."
            )
            return about(text, (8446, "2.2"), (8446, "4.6.1"))
        return about(text)
    if kind == "app.request" and e.get("early"):
        return about(
            "The client has sent its request already. It hasn't heard from the server yet, so it doesn't know whether the server takes it."
            if e["program"] == "client"
            else "The server has read the request before the handshake is over. It can act on it now, and this one does. But it doesn't "
            "know yet whether the client is there: only the client's Finished, which is still to come, shows that.",
            (8446, "2.3"),
        )  # fmt: skip
    if kind == "app.request" and e["program"] == "client":
        return about("The client has sent its request, after the handshake.")
    if kind == "app.request":
        return about(
            "The server has decrypted the request, and answers it in the protocol ALPN chose, or hello/1 without ALPN."
        )
    if kind == "app.answer" and e["program"] == "server":
        return about(
            "The server has sent its answer, encrypted. It has nothing more to say, so it closes its side next."
        )
    if kind == "app.answer":
        return about("The client has decrypted the answer. The transaction is done, and what's left is to close it.")
    if kind == "lab.timeout":
        return about(
            f"The {e['program']} was still running after {e['seconds']} seconds, so the lab stopped it. It was waiting for "
            "something that never came. TLS has no time limit of its own over TCP: a program must set one, or whoever "
            "connects and says nothing keeps it waiting."
        )
    if kind == "lab.failed" and e.get("attacked") == "copy" and not tls13:
        return about(
            "The handshake doesn't end, and it can't: whoever this is has only the client's old message, and not the master "
            "secret that the next ones need. The server did nothing for them."
        )
    if kind == "lab.failed" and e.get("attacked") == "copy":
        return about(
            "The handshake doesn't end, and it can't: whoever this is has only the client's old messages. To go on, they would need "
            "keys made from the ticket's secret, or the private key that goes with the client's key share.\n\n"
            + ("But for early data, this comes too late: the server read it before it could know." if e.get("read_early") else
               "The server didn't read any early data from them either, so it did nothing for them."), (8446, "4.4.4"), (8446, "8"),
        )  # fmt: skip
    if kind == "lab.failed" and e["code"] == "-0x7280":
        return about(
            "The other side closed the connection without an alert, so this side can't tell why. An attacker who cuts the "
            "connection looks the same."
        )
    if kind == "lab.failed":
        return about(
            f"This side gives up, with Mbed TLS's error {e['code']}: {e['error']}. It is only what this side knows: the "
            "other may give another reason."
        )
    return None


NEVER = "\n\nNever show one in real use. The lab does, because its keys are made for one run."


def record(e: dict, tls13: bool) -> dict:
    """A record: the envelope that messages travel in."""
    sent = e["way"] == "sent"
    does = f"The {e['program']} {'sends' if sent else 'reads'} a record"
    layer = (8446, "5.1") if tls13 else (5246, "6.2.1")
    if e.get("skipped"):
        return about(
            f"{does} of early data, and throws it away. It has no key to open it, as it didn't take the client's ticket or the early "
            "data. So it leaves out what it can't open, until something comes that it can.", (8446, "4.2.10"),
        )  # fmt: skip
    if not e["keys"] and not e["holds"]:  # the attacker's
        return about(
            f"{does} that is encrypted, with {e['length']} bytes in it. The attacker has no key to open it. They see what anyone on the "
            "path does: that something was sent, how long it is, and when.", layer,
        )  # fmt: skip
    if not e["keys"]:
        return about(
            f"{does} with {e['holds']} in it, in the clear: anyone on the path can read it.\n\nA record is "
            "the envelope of everything in TLS. Before the content there are 5 bytes: its type, a version and its length.",
            layer,
        )  # fmt: skip
    details = e["details"]
    sender = details["key"].removesuffix("_key")
    order = ordinal(details["number"] + 1)
    which = f"the {e['keys'].removeprefix('the ')}"
    protection = [(8446, "5.2"), (8446, "5.3")] if tls13 else [(5246, "6.2.3")]
    if not e["holds"]:
        return about(
            f"{does}, and tries to open it with the {sender}'s key, one of {which}. It can't. Either the {sender} didn't encrypt "
            "it with this key, or at all, or it was changed on the way.\n\nThe tag at the end of an encrypted record shows only "
            "that something is wrong, and not what. TLS doesn't try to go on after that.",
            *protection,
        )  # fmt: skip
    text = (
        f"{does}, encrypted with the {sender}'s key, one of {which}. It is the {order} with that key. Both sides count them and "
        "don't send the number: it goes into the encryption, so a record that is left out, sent twice or moved can't be opened."
    )
    text += (
        f"\n\nIn it is {e['holds']}, {details['content_length']} bytes long. The record has {e['length']}: the rest is what "
        "encryption adds, above all a tag that shows whether anything was changed."
    )
    if tls13:
        text += (
            f" The record's type says ApplicationData, as for every encrypted record in TLS 1.3. The true type "
            f"is encrypted too: here, it is {details['content']}. Zeros may follow it to hide the length: Mbed TLS fills up to a "
            "multiple of 16. So someone on the path sees only that something was sent, how long it is, and when."
        )
        protection.append((8446, "5.4"))
    else:
        text += (
            f" In TLS 1.2 the record's type, {e['type']}, isn't encrypted. So anyone on the path can tell a handshake "
            "message, an alert and data from each other, though they can't read them."
        )
    return about(text, *protection)


def counted(records: str) -> str:
    return "1 record" if records == "1" else f"{records} records"


def ordinal(number: int) -> str:
    return {1: "first", 2: "second", 3: "third"}.get(number, f"{number}th")


def derived(e: dict, tls13: bool, resumed: bool, by_key: bool, fresh: bool = True) -> dict:
    """What a secret or a set of keys is made of, and what for. `resumed` is
    whether this connection goes on from an earlier one, `by_key` whether the
    two have a pre-shared key, and `fresh` whether they did a key exchange."""
    name = e["name"]
    if name == "early data keys":
        return about(
            f"The {e['program']} now has the key for early data. It comes from the early secret, with the label c e traffic and a hash "
            "of the client's hello, and the early secret comes from the ticket's secret alone. Only the client sends early "
            "data, so there is no key for the server.\n\nNothing here is from the server's side of this connection. So the same "
            "hello always gives the same key, and that is why a copy of the hello and the data works." + NEVER,
            (8446, "7.1"), (8446, "2.3"),
        )  # fmt: skip
    if name == "handshake keys":
        return about(
            f"The {e['program']} now has the keys for the rest of the handshake: one for what the client sends, and one for "
            "what the server sends.\n\nEach comes from the handshake secret, with a label (c hs traffic or s hs traffic) and a "
            "hash of the two hellos. So the two sides get the same keys only if they saw the same hellos: someone on the "
            "path who changed one breaks the handshake. From each of these secrets come a key and an IV, with the labels "
            "key and iv." + NEVER, (8446, "7.1"), (8446, "7.3"),
        )  # fmt: skip
    if name == "application keys":
        return about(
            f"The {e['program']} now has the keys for the application's data. They come from the master secret, with the "
            "labels c ap traffic and s ap traffic, and a hash of everything up to the server's Finished: the certificate "
            "too, if there was one.\n\nThey aren't those of the handshake, so either set can be thrown away without the "
            "other." + NEVER, (8446, "7.1"), (8446, "7.3"),
        )  # fmt: skip
    if name == "the connection's keys":
        return about(
            f"The {e['program']} cuts the keys from one long block, made from the master secret, the label key expansion "
            "and both sides' random values: a key for each direction, then an IV for each. Those random values are fresh, "
            "so the keys are too, even when the master secret is an old one.\n\nTLS 1.2 uses them for the Finished messages "
            "and for the application's data. TLS 1.3 has a set for each." + NEVER, (5246, "6.3"),
        )  # fmt: skip
    if name == "early secret":
        source = (
            "from the ticket's secret, which only these two sides have. That is how a ticket proves who they are, without "
            "certificates."
            if resumed
            else "from the pre-shared key. So every key after it depends on that one, and only a side that has it gets them."
            if by_key
            else "from zeros, as the two share no secret from before. Anyone can compute this one, and nothing is "
            "encrypted with it."
        )
        return about(f"The first step of TLS 1.3's key schedule. It is made {source}", (8446, "7.1"))
    if name == "handshake secret" and not fresh:
        return about(
            "A key exchange would come in here. There is none, so zeros go in instead, and this is made from the early secret alone. "
            f"So whoever has the {'ticket' if resumed else 'pre-shared key'}{chr(39) + 's secret' if resumed else ''} can make it too, and every key after it: the rest that goes in is in the "
            "messages.", (8446, "7.1"), (8446, "2.2"),
        )  # fmt: skip
    if name == "handshake secret":
        return about(
            "The key exchange comes in here: this is made from the early secret, and from what the two key shares give. "
            "That shared secret never crosses the network, so whoever only listens can't go on from here.",
            (8446, "7.1"),
        )
    if name == "master secret" and tls13:
        return about(
            "The last step of the chain. Nothing new goes in, only the handshake secret and zeros. The keys for the "
            "application's data come from it.", (8446, "7.1"),
        )  # fmt: skip
    if name == "resumption master secret":
        return about(
            "What a later connection can go on from. It covers the whole handshake, to the client's Finished. The secret of "
            "each ticket is made from it.", (8446, "7.1"), (8446, "4.6.1"),
        )  # fmt: skip
    if name == "ticket's secret":
        return about(
            "The secret that belongs to one ticket, from the resumption master secret and the ticket's own nonce. The client "
            "keeps it beside the ticket. The server can find it again in the ticket, which only it can open.",
            (8446, "4.6.1"),
        )
    if name == "premaster secret":
        return about(
            "What the two keys of the key exchange give. Both sides compute the same value, and it never crosses the "
            "network.", (5246, "8.1"),
        )  # fmt: skip
    if resumed:
        return about(
            "The first connection's master secret, used again: the client kept it, and the server remembered it, or has it from "
            "the ticket. "
            "So whoever learns it can read both connections.", (5246, "8.1"), (5077, "3.1"),
        )  # fmt: skip
    if by_key and not fresh:
        return about(
            "Made from the pre-shared key, with the label extended master secret and a hash of the handshake so far. That much of the "
            "handshake is in the clear, so whoever has the pre-shared key and a recording can make it too.",
            (4279, "2"), (4279, "7.1"), (7627, "4"),
        )  # fmt: skip
    if by_key:
        return about(
            "Made from what the key exchange gives and the pre-shared key together, with the label extended master secret and a "
            "hash of the handshake so far. Without either of the two, nobody can make it.", (5489, "2"), (7627, "4"),
        )  # fmt: skip
    return about(
        "Made from the premaster secret, with the label extended master secret and a hash of the handshake so far. Older "
        "implementations use only the two random values instead of the hash, and that let an attacker give two connections "
        "the same master secret.", (7627, "4"), (5246, "8.1"),
    )  # fmt: skip
