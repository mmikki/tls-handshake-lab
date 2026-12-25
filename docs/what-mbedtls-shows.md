# What Mbed TLS shows without a patch

TLS-2 says a patch is added only for what Mbed TLS can't already show. This
is what it shows, found on 2026-12-22 by running the lab's client and server
on an unpatched Mbed TLS 4.1.2, with TLS 1.3 and TLS 1.2.

**The answer: nearly everything.** One gap has needed a patch: why a
certificate's chain was refused.

## Where it comes from

- **The debug output** at level 4 (`mbedtls_ssl_conf_dbg`): about 970 lines
  a side for one TLS 1.3 handshake. It is text for people, not an interface.
- **The callbacks:** certificate verification, key export and SNI.
- **The state,** read between steps of `mbedtls_ssl_handshake_step`. It is a
  private field. Its names come from `mbedtls_ssl_states_str`, which the library
  has for its debug output, and declares only in a header it doesn't install.

## What each requirement gets

| Requirement | Without a patch | Missing |
|---|---|---|
| TLS-3 states | Each step, on both sides, as our own event, with the states' names | Nothing |
| TLS-4 messages | Every message's bytes in plaintext, both directions, from the dumps made before encryption and after decryption | The fields must be decoded from the bytes, by the lab |
| TLS-5 decisions | What was chosen: version, cipher suite, group and signature algorithm in the debug output, SNI in our callback, ALPN from the API. What it was chosen from: the ClientHello, and the lists in Mbed TLS's settings (`tls.settings`) | The reason a candidate was passed over is given for some choices only. The lab tells the rule instead |
| TLS-6 certificate checks | The chain, and each certificate's result with its flags | **Which check failed, when the flag is "not trusted"** (below) |
| TLS-7 alerts | Each alert sent and received, with level and number, and the error that led to it | The link from the check to the alert, which is only in the order of the events. The lab finds it, by Mbed TLS's rules for which alert to send (`lab/causes.py`) |
| TLS-8 key schedule | The early, handshake and master secrets, the traffic secrets, the keys and the IVs, all dumped. The traffic secrets, or TLS 1.2's master secret, also come from the key export callback | The labels aren't printed; the RFCs fix them |
| TLS-9 records | Each record's type, length and bytes, and when each side switches keys | The record's number under its keys isn't printed. The lab counts it (`lab/records.py`) |

`lab/messages.py` rebuilds the messages from the debug output, and
`lab/fields.py` decodes them. `lab/keys.py` reads the key schedule from it, and
adds the labels.
`tests/test_run.py` checks that what one side sent is, byte for byte, what
the other received.

TLS 1.2 differs in the record header: it shows an encrypted record's type,
where TLS 1.3 calls every one application data.

## The gap: why a chain was refused

The broken certificates (CFG-3), each a test in both versions:

| Broken | What the client reports | Alert |
|---|---|---|
| Expired | flag 0x01, expired | certificate_expired |
| Not valid yet | flag 0x200, starts in the future | certificate_unknown |
| Wrong name | flag 0x04, name mismatch | bad_certificate |
| Signature doesn't verify | flag 0x08, not trusted | unknown_ca |
| Missing intermediate | flag 0x08, not trusted | unknown_ca |
| Unknown root | flag 0x08, not trusted | unknown_ca |
| Revoked, or the intermediate is, and the client has the CA's list | flag 0x02, revoked | certificate_revoked |
| Revoked, and it has none | Nothing: the client accepts it | none |
| Good, and the CA's list has run out | flag 0x20, the list has expired | certificate_unknown |
| Only for client use, on the server | Nothing: the server refuses to use it and stops | handshake_failure, from the server |
| The same, and the server sends it anyway | flag 0x1000, usage doesn't match | unsupported_certificate |

Three different mistakes give the same flag and the same alert.
[Patch 0001](../patches/0001-report-each-issuer-considered.patch) tells them
apart. For each certificate the library considers as an issuer, it reports
which one, whether it was trusted or sent, and what came of it:

| Broken | The server's certificate (its issuer: the intermediate) | The intermediate (its issuer: the root) |
|---|---|---|
| Signature doesn't verify | the intermediate sent: **bad signature** | the trusted root: issuer |
| Missing intermediate | **no issuer found** | not reached |
| Unknown root | the intermediate sent: issuer | **no issuer found** |

The patch only adds calls and changes no decision. Built without
`MBEDTLS_LAB_EVENTS`, the libraries are the same, byte for byte, as without
the patch (TLS-10); `scripts/check.sh upstream` compares them, in CI too.

## What the lab shows that may surprise

- **In TLS 1.3, the server doesn't learn why the client refused it.** Mbed
  TLS's client sends its alert in the clear, though the server already
  expects encrypted records. The server can't read it, answers
  `bad_record_mac`, and reports a MAC failure. RFC 8446 (A.1) allows the
  alert in the clear, but says a client should first switch to the handshake
  keys if possible. In TLS 1.2 the server reads the alert.
- **Mbed TLS's server won't send a certificate that isn't for servers,** so
  the client never gets to refuse it. It decides that by its parsed copy of
  the certificate, and sends the bytes as they were issued. To show the
  client's check, the lab's server can clear the mark for the extended key
  usage in that copy (`overlook_usage` in `src/server.c`): no patch, and both
  sides' checks are still Mbed TLS's.

- **In TLS 1.3, a client whose certificate is refused doesn't learn why.**
  After its Finished, a server should send with the application keys (RFC
  8446, A.2). Mbed TLS's server keeps the handshake keys for sending until
  the client's Finished has come (`mbedtls_ssl_set_outbound_transform` is
  called only at the end of the handshake). The client has moved on, can't
  decrypt the alert, and reports a MAC failure. It has by then finished its
  handshake and sent its request. In TLS 1.2 the client reads the alert.
- **A missing client certificate gets the wrong alert, or none.** In TLS 1.3
  Mbed TLS's server sends alert 41, `no_certificate`, which RFC 8446 (6.2)
  says must not be sent; `certificate_required` is meant for this. In TLS
  1.2 it closes the connection without an alert.
- **Each check of a certificate needs no patch.** The verification callback
  gives each parsed certificate with its flags, so the lab reports its dates,
  names and strength from there (`cert.check`). Mbed TLS makes all the checks
  even when one has failed. The times are those of the callback, just after the
  checks themselves.
- **Nobody says that a certificate wasn't looked up.** Mbed TLS looks for a
  revoked certificate only in the lists (CRLs) that the program gave it, by the
  issuer's name. Without a list from that issuer it leaves the check out, with no
  flag and nothing in the debug output. With a list that has run out it refuses
  every certificate of that CA. It doesn't fetch lists itself.
- **What a certificate is for is checked after the callback,** so a client's
  certificate for servers only passes the reported checks and is refused
  afterwards. The lab reads that result from the session (`cert.unfit`).
- **With no group in common, the server sends no alert.** It gives up with
  its own error (-0x6E00) and the client only sees the connection end. RFC
  8446 (4.1.1) says the server must send `handshake_failure` or
  `insufficient_security`. In TLS 1.2 it has by then sent its ServerHello and
  certificate. With no cipher suite in common, it does send the alert. Found
  in Mbed TLS 4.1.2.
- **Whose order decides** differs from choice to choice, in Mbed TLS 4.1.2:

  | Choice | TLS 1.3 | TLS 1.2 |
  |---|---|---|
  | Cipher suite | the client's | the server's, unless it is told otherwise |
  | Group | the one whose key the client sent, or else the client's | the server's |
  | Application protocol | the server's | the server's |
  | The server's signature | the client's | the client's |
  | The client's signature | the server's | nobody's: it takes the cipher suite's hash |

  A pre-shared key in TLS 1.3 leaves only the suites with SHA-256.
- **A signature's name means less in TLS 1.2.** There `ecdsa_secp256r1_sha256`
  is only ECDSA with SHA-256, so a P-384 key signs by that name too.

- **In TLS 1.2, the groups are for the certificates' keys too.** A side
  refuses an ECDSA certificate whose curve isn't among its own groups, even
  if a group for the key exchange is in common. In TLS 1.3 they are for the
  key exchange only. RFC 8422 (5.1, 5.3) says that a server must respect the
  client's curves, and nothing of the kind for a client's certificate. Mbed
  TLS's server sends the certificate anyway, and the client refuses it. Its
  check for this (`ssl_pick_cert`) compares numbers of two different kinds,
  and seems never to apply.

- **No version in common shows in two ways.** A server with only TLS 1.3
  answers a client with only 1.2 with `protocol_version`. A server with only
  TLS 1.2 doesn't read a client's `supported_versions`, takes its hello for one
  of TLS 1.2, finds no cipher that it knows and answers `handshake_failure`.
- **A server that settles for TLS 1.2 marks it.** If it has TLS 1.3 too, its
  random value ends with `DOWNGRD` and a 1 (RFC 8446, 4.1.3), and the lab shows
  that as `downgrade`. Mbed TLS's client looks for the mark if it offered
  TLS 1.3, and ends the handshake with `illegal_parameter`. The lab
  shows that with someone on the path who strikes out the offer
  (`lab/changer.py`). Its debug output doesn't say why the client stops, so the
  lab tells it from the mark in the message before the alert.
- **The mark can't be wiped out.** The server's signature covers its random
  value, so the client ends with `decrypt_error`. If the server has only TLS 1.2
  there is no mark, and the changed hello comes out at the client's `Finished`:
  Mbed TLS makes the master secret from the handshake's hash (RFC 7627), so the
  two have different keys, and the server answers `bad_record_mac`.
- **A client that offers TLS 1.3 sends a session ID even without a session**
  (RFC 8446, D.4). A TLS 1.2 server that remembers sessions looks for it, and
  finds none.
- **What the server remembers of a TLS 1.2 session** has the client's
  certificate, so after resuming by the session's ID it still knows the client,
  as with a TLS 1.2 ticket. It doesn't have the name of a pre-shared key.
- **A pre-shared key narrows the ciphers.** In TLS 1.3 it goes with one hash,
  SHA-256 unless both sides agreed on another (RFC 8446, 4.2.11), so
  AES-256-GCM, which goes with SHA-384, can't be used. The RFC says that a
  server must choose a key and a cipher that fit, and should do without the key
  if it can't. Mbed TLS's server finds no cipher that goes with the key, and
  answers `decrypt_error` before it has looked at the client's proof, even if
  it could go on with certificates. The same happens with a ticket whose cipher
  the server no longer takes: the client can't connect at all (tried outside
  the lab, on 2026-12-24). In TLS 1.2 Mbed TLS has no AES-GCM cipher with both a
  pre-shared key and a fresh key exchange, only ChaCha20-Poly1305.
- **What becomes of a pre-shared key that the server doesn't know** differs:
  in TLS 1.3 Mbed TLS's server answers `missing_extension`, as it goes on to
  try a handshake with certificates, and this client offered none. In TLS 1.2
  it answers `unknown_psk_identity`.
- **A pre-shared key without a fresh key exchange** works in both versions. In
  TLS 1.3 the client offers it if that is the only mode it is set to
  (`psk_ke`), and then sends neither a key share nor its groups. In TLS 1.2
  suites of their own say so, and here Mbed TLS has AES-GCM too. Mbed TLS dumps
  no premaster secret for these, only the master secret.
  What is lost is forward secrecy, and the lab shows it: a program with only the
  recorded records and the key makes every other key itself, and reads the
  connection (`lab/eavesdropper.py`).
- **The secret of TLS 1.2's key exchange isn't shown with a pre-shared key.**
  Mbed TLS makes the master secret from both in one step, and dumps that only.

- **One name serves for both the SNI and the check.** `mbedtls_ssl_set_hostname`
  sets the host that the client asks for and the one that the certificate must
  name, so a client can't leave out one of them only. That is a safe default.
  To show each without the other, the lab's client changes the name after its
  hellos and before the certificate comes (`lab_expect` in `src/lab.h`). The
  check itself is still Mbed TLS's.

- **After a TLS 1.3 resumption, the server no longer knows who the client
  is.** Mbed TLS's TLS 1.3 ticket doesn't hold the client's certificate, or
  the result of checking it (`ssl_tls13_session_save`), so
  `mbedtls_ssl_get_peer_cert` gives nothing on the second connection, even
  when the server demands a certificate. The ticket shows only that the
  client is one the server gave it to. A TLS 1.2 ticket holds both, and the
  server still knows the client. A server that decides by the certificate has
  to keep the client's name with the ticket itself, or give no tickets.
- **In TLS 1.2, a resumed session uses the first one's master secret again,**
  and its ticket is sent in the clear. TLS 1.3 does a fresh key exchange, and
  encrypts the ticket.
- **Nothing stops a copy of early data.** Mbed TLS says so itself, where
  `ssl.h` describes `MBEDTLS_SSL_EARLY_DATA`. It does check the ticket's age,
  so a copy that comes more than 6 seconds late isn't taken. Within that time,
  the server acts on it again. To take each ticket only once, the lab's server
  remembers the tickets itself (`open_once` in `src/server.c`). Early data is
  off in Mbed TLS's own configuration, and the lab's build turns it on.
- **A client that sends early data with a ticket that the server can't open is
  turned away.** The server should skip the data, up to its configured
  limit, and do the whole handshake (RFC 8446, 4.2.10). Mbed TLS counts the
  data against the limit in the ticket's session instead, and without a ticket
  that is 0. So it answers `unexpected_message`. It happens to every such
  client after the server's ticket key has changed. If the server takes the
  ticket and refuses only the early data, it skips it as it should. The code is
  the same in 4.3.0 and on the development branch (2026-12-24).

These are in Mbed TLS 4.1.2, found from 2026-12-22 on. The tests expect them,
so an update that fixes one will show. As of 2026-12-24, these have been reported
to Mbed TLS, the last two by this project:

| What | Reported in |
|---|---|
| Alert 41 for a missing client certificate, in TLS 1.3 | [#10900](https://github.com/Mbed-TLS/mbedtls/issues/10900), fix proposed in [#11020](https://github.com/Mbed-TLS/mbedtls/pull/11020) |
| The server's alerts after its Finished have the handshake keys | [#10877](https://github.com/Mbed-TLS/mbedtls/issues/10877), fix proposed in [#11020](https://github.com/Mbed-TLS/mbedtls/pull/11020) |
| No alert when no group is in common, in TLS 1.3 | [#10892](https://github.com/Mbed-TLS/mbedtls/issues/10892) |
| The check of a certificate's curve that never applies | [#11123](https://github.com/Mbed-TLS/mbedtls/issues/11123), fix proposed in [#11124](https://github.com/Mbed-TLS/mbedtls/pull/11124) |
| `missing_extension` for a key that the server doesn't know | [#10891](https://github.com/Mbed-TLS/mbedtls/issues/10891) |
| Early data with a ticket that can't be opened | [#11039](https://github.com/Mbed-TLS/mbedtls/issues/11039), fix proposed in [#11040](https://github.com/Mbed-TLS/mbedtls/pull/11040) |
| `decrypt_error` for a key or ticket that no cipher fits, in TLS 1.3 | [#11158](https://github.com/Mbed-TLS/mbedtls/issues/11158) |
| No alert for a missing client certificate, or when no group is in common, in TLS 1.2 | [#11159](https://github.com/Mbed-TLS/mbedtls/issues/11159) |

That a TLS 1.3 ticket leaves out the client's certificate is in Mbed TLS's own
notes (`docs/architecture/authentication-and-resumption.md`).

## What follows

1. **Messages, key schedule and records need no patch.** The lab decodes the
   messages' bytes itself.
2. **The debug texts are tied to the pinned release.** The tests are there to
   fail when a new release changes the ones that are read, and
   [the guide](moving-mbedtls.md) says how to move.
