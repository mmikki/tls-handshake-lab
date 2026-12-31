# tls-handshake-lab

Learn TLS by running real handshakes and seeing inside them.

Choose what a client and a server can do, or start from a lesson, and the lab
runs a real TLS 1.3 or 1.2 handshake between them. It then draws what happened:
each message, choice, certificate check and key, with an explanation and links
to the RFCs.

![A sequence diagram of a TLS 1.3 handshake. The server's CertificateVerify is
selected, and beside the diagram is what it does and why.](docs/diagram.png)

**What you can try:**
- **Lessons:** a forged certificate, a forgotten intermediate, a client that
  checks nothing, a resumed session, a request that an attacker sends twice, a
  key that leaks and opens an old recording, a stolen private key, an older server,
  and many more.
- **Your own setup:** the host names (SNI), the protocols (ALPN), the TLS
  versions, ciphers and groups of each side, tickets, early data and pre-shared keys. If the
  choices don't fit together, the page says why before you run them.
- **Your own certificates:** their names, dates, keys and usages, for the
  server, its CAs and the client, with a mistake if you like.
- **Two runs side by side,** such as the same setup in TLS 1.2 and 1.3.
- **Wireshark:** each run can be opened there, already decrypted.

The client and the server are small C programs on
[Mbed TLS](https://github.com/Mbed-TLS/mbedtls), each in a Podman container of
its own, without a network outside.

## See it first

[The lessons, recorded](https://mmikki.github.io/tls-handshake-lab/): each is a
real handshake with its explained diagram, in your browser, with nothing to
install. To change a setup and run it, you need the lab itself.

## Try it

On Linux, with Podman and Python 3:

```sh
scripts/start.sh
```

Then open <http://localhost:8600>, pick a lesson and run it. Click a step of the
diagram to read what it does and why. It starts with the messages and whatever
went wrong; tick a box to add the choices, the certificate checks, the keys or
the library's own steps.

The first start takes a minute or a few, as it downloads and builds what it
needs. After that, the lab works offline. Only this computer can reach the
page.

## From the command line

The same runs, without the web application:

```sh
scripts/setup.sh                                      # once: builds the image, fetches the tools
python3 lab/run.py                                    # both sides agree
python3 lab/run.py --tls 1.2                          # the older handshake
python3 lab/run.py --alpn hello/9                     # no protocol in common
python3 lab/run.py --broken missing-intermediate      # a certificate refused
python3 lab/run.py --client-auth required --client-cert good  # the client proves itself too
python3 lab/run.py --resume yes                       # connects again with a ticket, without certificates
python3 lab/run.py --resume yes --early replayed      # early data, and an attacker who sends a copy of it
python3 lab/run.py --psk same --fresh none --leak later  # a pre-shared key alone, and who gets it later
python3 lab/run.py --psk same --leak between          # someone in between has the key, and changes what is said
python3 lab/run.py --stolen between                   # the same, with the key of the server's certificate
python3 lab/run.py --stolen-ca root                   # and with a CA's key, and a certificate made with it
python3 lab/run.py --client-auth required --client-cert good --stolen-client posing  # someone has the client's
python3 lab/run.py --broken revoked --lists new           # a revoked certificate, and a client with the CA's list
python3 lab/run.py --tls 1.3,1.2 --path older         # someone on the path strikes TLS 1.3 out of the client's offer
python3 lab/run.py --setup my-setup.json              # one saved from the web application
python3 lab/run.py --help                             # every choice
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

## Not for production

**Never use the lab's build of Mbed TLS, or its certificates, anywhere else.**
It records keys and secrets on purpose, so that the key schedule can be shown.
Every key in the lab is made for one run and never used again.

## Related projects

The lab stands on its own. It came with a small set of projects for IoT devices,
which don't use it. To see those work together, start with
[lean-iot-cloud-demo](https://github.com/mmikki/lean-iot-cloud-demo).

| Project | What it is |
|---|---|
| [lean-c-iot-client](https://github.com/mmikki/lean-c-iot-client) | A small MQTT client in C for IoT devices. It uses Mbed TLS too |
| [tiny-test-harness](https://github.com/mmikki/tiny-test-harness) | Tests embedded applications from the outside. It draws the lab's sequence diagrams |

## More

- [What Mbed TLS shows of a handshake](docs/what-mbedtls-shows.md), what needed
  a patch, and what surprised us
- [The events of a run](docs/events.md), to read them with a program
- [The requirements](docs/requirements.md), and what meets each
- [The changes](CHANGELOG.md) in each version
- [Maintaining the lab](docs/maintaining.md): its checks and releases, and
  [moving to another Mbed TLS](docs/moving-mbedtls.md)
- [Contributing](CONTRIBUTING.md), and [reporting a vulnerability](SECURITY.md) in private

## Licence

Apache-2.0 ([LICENSE](LICENSE)). Mbed TLS is Apache-2.0 or
GPL-2.0-or-later, at your choice; the lab uses it under Apache-2.0.
