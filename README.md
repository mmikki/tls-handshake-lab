# tls-handshake-lab

Learn TLS by running real handshakes and seeing inside them.

You set up a client and a server in a web application: the certificates,
the TLS versions and cipher suites, the names the server answers to (SNI)
and the protocols it speaks (ALPN). The lab runs the two in Podman
containers, on a build of [Mbed TLS](https://github.com/Mbed-TLS/mbedtls)
that records every step of the handshake as a structured event. The run's
report is a sequence diagram: each message, each decision, each
certificate check and each derived key, explained, with links to the RFCs.

**Status:** early. A client and a server do a TLS 1.3 or 1.2 handshake and a
hello world, and the run is drawn as a sequence diagram. Click a step to read
what it does and why, with links to the RFCs. It starts with the messages and
whatever went wrong. Tick a box to add the choices, the checks of the
certificates, the keys and secrets, or the library's own steps. In the web application you
choose the host names, your own if you like, the protocols, the TLS versions of each side, the ciphers and key
exchange, the certificates of both sides, with a mistake if you like, and what
each side checks and whom it trusts, or a key that both have beforehand
instead of certificates. If the choices don't fit together, the page
says why before you run them. A setup can be saved as a file, shared and run again, and two
runs can be shown side by side, such as the same setup in TLS 1.2 and 1.3.
The plan is in [docs/requirements.md](docs/requirements.md), and what Mbed
TLS shows of a handshake, and what needed a patch, is in
[docs/what-mbedtls-shows.md](docs/what-mbedtls-shows.md). Moving to another
release of it is in [docs/moving-mbedtls.md](docs/moving-mbedtls.md).

## Try it

On Linux, with Podman and Python's `cryptography`:

```sh
scripts/start.sh
```

Then open <http://localhost:8600>. The first start takes a few minutes, as
it builds Mbed TLS. Only this computer can reach the page.

The same runs from the command line:

```sh
scripts/setup.sh                                      # once: builds the image, fetches the tools
python3 lab/run.py                                    # both sides agree
python3 lab/run.py --sni shop.example --alpn hello/1  # another certificate, another protocol
python3 lab/run.py --hosts my.example --sni my.example  # a host of your own
python3 lab/run.py --sni other.example                # a name the server doesn't have
python3 lab/run.py --alpn hello/9                     # no protocol in common
python3 lab/run.py --tls 1.2                          # the older handshake
python3 lab/run.py --tls 1.3,1.2 --server-tls 1.2     # the client offers both, and the server has only the older
python3 lab/run.py --key rsa2048 --names wildcard     # another kind of certificate
python3 lab/run.py --client-auth required --client-cert good  # the client proves itself too
python3 lab/run.py --server-groups secp256r1          # the client guesses wrong
python3 lab/run.py --sni none                         # the client doesn't say which host it wants
python3 lab/run.py --broken wrong-name --checks no-name  # and doesn't notice that it got another's
python3 lab/run.py --resume yes                       # connects again with a ticket, without certificates
python3 lab/run.py --tls 1.2 --resume id              # the server remembers the session, without a ticket
python3 lab/run.py --psk same                         # a key that both have beforehand, and no certificates
python3 lab/run.py --setup my-setup.json              # one saved from the web application
python3 lab/run.py --broken missing-intermediate      # a certificate refused; --help lists them
```

Each run gets a directory in `runs/`, with its sequence diagram
(`handshake.html`, which opens in any browser), its [events](docs/events.md) and
its certificates. The lab never deletes them: remove those you don't need.

**In Wireshark,** open the run's `capture.pcapng`, or use the link on its page. It
is decrypted at once, as the keys are in the file; `keys.log` has them by
themselves. The TLS records are those that the two sides sent. The TCP and IP
around them are made up, so don't learn those from it. In TLS 1.2, Wireshark calls
a Finished in a packet of its own an "Encrypted Handshake Message", though it has
decrypted it.

`scripts/check.sh` runs the tests and the other checks, as CI does.

**Not for production.** The instrumented Mbed TLS records keys and
secrets on purpose, so that the key schedule can be shown. Every key in
the lab is made for one run and thrown away. Never use the lab's build of
Mbed TLS, or its certificates, anywhere else.

## Licence

Apache-2.0 ([LICENSE](LICENSE)). Mbed TLS is Apache-2.0 or
GPL-2.0-or-later, at your choice; the lab uses it under Apache-2.0.
