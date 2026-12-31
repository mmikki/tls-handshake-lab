# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
[docs/maintaining.md](docs/maintaining.md) says what a version number promises.

## [Unreleased]

- **See the lessons without installing anything:** each is recorded, with its explained
  diagram, at <https://mmikki.github.io/tls-handshake-lab/>. `scripts/record.sh` makes the
  same site on your own computer.

## [0.7.0] - 2026-12-28

Easier to read, for programmers and for the curious: what the first people to try the
lab asked for, and what following it up showed.

- **An honest ending:** a diagram no longer says "passed" of a connection that someone
  else reads, or whose certificate nobody checked. It says "connected, not safe", and
  why. One that a side refused is "not connected", and says who refused what.
- **Plain words below each message,** such as "for api.example" and "encrypted" instead
  of `sni=api.example` and `encrypted=True`. The fields and their names are in the panel
  that a click opens.
- **Encrypted or not, at a glance:** in the diagram, a message that anyone on the path
  can read is a dashed amber arrow, and an encrypted one a solid blue one.
- **The client's choices beside the server's:** each is next to its counterpart, such as
  the ciphers that one offers and the other takes. So are the root's and the
  intermediates' names and dates, and the two dates of each certificate.
- **What is ALPN?** The setup page explains the words of a choice in place, so nobody
  has to leave a setup that is half filled in.
- **A lesson stays with its run:** the run's page says which lesson it was, what to
  look for, and which one comes next.
- **What the words mean:** a page that explains CA, root, intermediate and the other
  words that the lessons use, each in a sentence or two.
- **Corrected:** where the server forgot its intermediate, the diagram said that the
  certificate wasn't correctly signed. It now says that it isn't linked to a root.
- **Corrected:** the explanation of the ServerHello said that everything after it is
  encrypted, but the ChangeCipherSpec isn't.
- The first lesson says how to see the client's checks of the certificates.
- Setups saved by 0.6.0 still load, and the events are the same. The diagrams of runs
  made before keep their old look.

## [0.6.0] - 2026-12-25

What a client's stolen key is good for, and a CA's.

- **A client's stolen key:** two lessons, and an option for setups of your own.
  Someone with the client's certificate and its key connects as the client, and the
  server can't tell. If the CA revokes the certificate, and the server gets its list,
  it refuses them.
- **A CA's stolen key:** three lessons in a group of their own, and an option for
  setups of your own. Someone in between has the key of the intermediate or the
  root, and makes a certificate for the host. The client can't tell. If the root
  has revoked the intermediate and the client has its list, it refuses them.
- **A revoked intermediate** is a new mistake to choose.
- The events have new names, `lab.lists` and `lab.forged`. `lab.stolen` has a new
  field, `whose`, and so has `cert.unchecked` for a revoked certificate, `subject`.
  Their format is still version 1, and setups saved by 0.5.0 still load.

## [0.5.0] - 2026-12-25

What a stolen private key is good for, and lessons that are easier to find and
to start.

- **A stolen private key:** three lessons, and an option for setups of your own.
  Someone in between has the server's real certificate and its key, and the client
  notices nothing. It refuses them if the certificate was revoked and it has the CA's
  list. With a recording from before, the key opens nothing.
- **The lessons are in groups** on the page, in an order to learn from, and each
  group says what it is about. The lessons themselves are the same.
- **Picking a lesson** goes straight to its setup, with what to look for and a button
  to run it.
- "Change the setup" on a run's page goes straight to the setup.
- **Corrected:** with someone in between, and a client that names no host, the
  explanation of the ClientHello left out which host the server answers as.
- The events have a new name, `lab.stolen`. Their format is still version 1, and
  setups saved by 0.4.0 still load.

## [0.4.0] - 2026-12-25

Three things that a client or a server notices, or doesn't: a certificate that
its CA has taken back, someone on the path who tries to force an older TLS, and
a copy of early data that comes too late.

- **Revoked certificates:** three lessons, a mistake to choose for the server's
  certificate, and an option for what the client has. A client notices only if it
  has the CA's list of revoked certificates (CRL), and if that list has run out, it
  refuses good certificates too.
- **Someone on the path who wants an older TLS:** three lessons, and an option for
  setups of your own. The attacker has no key, and strikes TLS 1.3 out of the
  client's offer. The client notices by a mark that the server leaves, or by the
  server's signature if they wipe out the mark too. A server that has only TLS 1.2
  leaves no mark, and then the two end up with different keys.
- **A copy of early data that comes too late:** a lesson, and an option for setups
  of your own. The attacker waits for seven seconds, and the ticket's age gives
  the copy away. The run takes that much longer.
- **Corrected:** where the server takes each ticket only once, the page said of
  the attacker's failed handshake that the server had read the early data. It
  hadn't.
- The events have two new names, `wire.waits` and `wire.changed`, and new values:
  the check `revocation` with its results, and `skipped: revocation`. Their format
  is still version 1, and setups saved by 0.3.0 still load.

## [0.3.0] - 2026-12-24

What someone can do who has a client's pre-shared key now, and not only later:
pose as the client, or stand between the two sides.

- **Someone in between, with the leaked key:** a lesson, and an option for setups
  of your own. The attacker is the server to the client and the client to the
  server, reads what the two say, and changes it. The client asks for a greeting,
  and the server does an order.
- **A leaked key in someone else's hands:** a lesson, and an option for setups of
  your own. An attacker with the client's pre-shared key connects as the client,
  and the server can't tell. A fresh key exchange doesn't help against that.
- **Corrected:** the server's "answer" step was explained as if it were the
  client's. It now says that the server has sent its answer.
- **Fixed:** a run that was killed, or sometimes one that was interrupted, left its
  stopped containers behind. A later run now removes those with the lab's label
  that are more than ten minutes old.
- **The requirements are accepted,** and say what the lab does and doesn't show.
- The events of an attacker in between have a new field, `side`. Their format is
  still version 1, and setups saved by 0.2.0 still load.

## [0.2.0] - 2026-12-24

Two things that go wrong only later: a request that is sent again, and a key
that leaks. An attacker, a program of its own, shows each.

- **Early data (0-RTT), and someone who sends a copy of it:** four lessons, and a
  choice for setups of your own. A TLS 1.3 client sends its request before the
  handshake is over, the server takes it or not, and an attacker on the path,
  with a lane of their own in the diagram, sends the same bytes again. A server
  that takes each ticket only once does the request once.
- **A pre-shared key without a fresh key exchange, and one that leaks:** two
  lessons, and two choices for setups of your own. Someone records the connection
  and gets the key later. They can read it all if there was no fresh key
  exchange, and nothing if there was.
- The events have new names and a new `program`, `attacker`, for these. Their
  format is still version 1, and setups saved by 0.1.0 still load.

## [0.1.0] - 2026-12-24

The first release: run real TLS handshakes, and read what each step does.

- **Real handshakes** in TLS 1.3 and 1.2, between a client and a server on
  Mbed TLS 4.1.2, each in a container of its own. They need Linux, Podman and
  Python 3, and after the first start no internet.
- **A sequence diagram of each run:** the messages with their fields and bytes,
  and if wanted the choices and what they were made from, each check of the
  certificates, the key schedule, the TLS records and the library's own states.
  Each step is explained, with links to the RFCs, and an alert says what caused
  it.
- **Lessons** to start from, and setups of your own: host names, protocols,
  versions, ciphers, groups, client certificates, resumption by ticket or
  session ID, and pre-shared keys. The page warns of choices that don't fit
  together. A setup can be saved, shared and run again.
- **Certificates of your own,** with their names, dates, keys and usages, and
  mistakes to try: expired, for another name, badly signed, and more.
- **Two runs side by side,** with what differs.
- **Files of each run:** its events as JSON, in version 1 of their format, its
  certificates and keys, and a capture that Wireshark decrypts at once.
