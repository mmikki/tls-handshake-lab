# tls-handshake-lab

Learn TLS by running real handshakes and seeing inside them.

You set up a client and a server in a web application: the certificates,
the TLS versions and cipher suites, the names the server answers to (SNI)
and the protocols it speaks (ALPN). The lab runs the two in Podman
containers, on a build of [Mbed TLS](https://github.com/Mbed-TLS/mbedtls)
that records every step of the handshake as a structured event. The run's
report is a sequence diagram: each message, each decision, each
certificate check and each derived key, explained, with links to the RFCs.

**Status:** requirements, for review: [docs/requirements.md](docs/requirements.md).
Nothing runs yet.

**Not for production.** The instrumented Mbed TLS records keys and
secrets on purpose, so that the key schedule can be shown. Every key in
the lab is made for one run and thrown away. Never use the lab's build of
Mbed TLS, or its certificates, anywhere else.

## Licence

Apache-2.0 ([LICENSE](LICENSE)). Mbed TLS is Apache-2.0 or
GPL-2.0-or-later, at your choice; the lab uses it under Apache-2.0.
