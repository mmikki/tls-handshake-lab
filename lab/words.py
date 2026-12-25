"""The words that the lessons take for granted, each in a sentence or two, for
the page that says what they mean. In an order to read them in: each one uses
only what comes before it, or explains it."""

WORDS = {
    "Handshake": "The messages before the first request. In them the two agree on how to encrypt, and the client finds "
    "out whether it talks to the right server.",
    "Round trip": "A message there and an answer back. Each one that the client must wait for makes the start slower.",
    "Private and public key": "A pair that belongs together. What the private key signs, the public key checks, so "
    "only the public one is given to others.",
    "Certificate": "Says whose a public key is, such as api.example's, and until when. Someone else has signed it.",
    "CA (certificate authority)": "One that signs certificates for others. Whoever trusts the CA trusts what its "
    "certificates say.",
    "Root": "The certificate of a CA that the client trusts from the start. A browser comes with a list of them.",
    "Intermediate": "A CA between the root and the server: the root signed its certificate, and it signed the "
    "server's. So the root's own key is seldom needed, and can be locked away.",
    "Chain": "The server's certificate, then its issuer's, and so on up to a root. The server sends all but the root.",
    "Revoked": "Taken back by the CA before its time was up, such as when its key was stolen. A CA publishes a list of "
    "them (CRL), which the client has to have.",
    "Key exchange": "Each side sends a public key that it made for this connection only. From the other's public key "
    "and its own private one, both compute the same secret. Someone who listens can't.",
    "Key share": "The public key that a side sends for the key exchange, in TLS 1.3.",
    "Group": "The kind of key exchange, such as x25519 or secp256r1. Both sides must use the same one.",
    "Cipher, or cipher suite": "How the connection is encrypted and protected from changes, such as with AES-128 or "
    "ChaCha20.",
    "Forward secrecy": "Someone who records a connection now, and steals the server's private key later, still can't "
    "read it, as the key exchange used other keys, and those are gone.",
    "SNI (Server Name Indication)": "The part of the client's first message that says which host it wants. One server "
    "can have many.",
    "ALPN (Application-Layer Protocol Negotiation)": "How the two agree what to speak once they are connected, such as "
    "HTTP/2. In the lab it is hello/1 or hello/2.",
    "Mutual TLS": "The client shows a certificate too, so the server knows who it is.",
    "Alert": "A short message that says why a side gives up, or that it has nothing more to send.",
    "Record": "What a message travels in: a few bytes that say what it is and how long, and then the message, "
    "encrypted or not.",
    "Ticket": "Something that the server gives the client, to show when it connects again. Then they can leave out the "
    "certificates.",
    "Pre-shared key (PSK)": "A secret that both sides were given beforehand. It can take the place of certificates.",
    "Early data (0-RTT)": "A request that the client sends with its first message, without waiting for an answer. It "
    "needs a ticket or a pre-shared key.",
    "RSA": "An older kind of key pair, with much larger keys than the newer ECDSA.",
    "Mbed TLS": "The library that does TLS for the lab's client and server. Browsers and other servers use other ones.",
}
