# What Mbed TLS shows without a patch

TLS-2 says a patch is added only for what Mbed TLS can't already show. This
is what it shows, found on 2026-12-22 by running the lab's client and server
on an unpatched Mbed TLS 4.1.2, with TLS 1.3.

**The answer: nearly everything.** One gap is known to need a patch: why a
certificate's chain was refused. TLS 1.2 hasn't been looked at yet.

## Where it comes from

- **The debug output** at level 4 (`mbedtls_ssl_conf_dbg`): about 970 lines
  a side for one handshake. It is text for people, not an interface.
- **The callbacks:** certificate verification, key export and SNI.
- **The state,** read between steps of `mbedtls_ssl_handshake_step`. It is a
  private field.

## What each requirement gets

| Requirement | Without a patch | Missing |
|---|---|---|
| TLS-3 states | Each step, on both sides, as our own event | Nothing |
| TLS-4 messages | Every message's bytes in plaintext, both directions, from the dumps made before encryption and after decryption | The fields must be decoded from the bytes, by the lab |
| TLS-5 decisions | What was chosen: version, cipher suite, group and signature algorithm in the debug output, SNI in our callback, ALPN from the API. What it was chosen from: the ClientHello and the scenario | The reason a candidate was passed over is given for some choices only |
| TLS-6 certificate checks | The chain, and each certificate's result with its flags | **Which check failed, when the flag is "not trusted"** (below) |
| TLS-7 alerts | Each alert sent and received, with level and number, and the error that led to it | The link from the check to the alert is the order of events, not a field |
| TLS-8 key schedule | The early, handshake and master secrets, the traffic secrets, the keys and the IVs, all dumped. The four traffic secrets also come from the key export callback | The labels aren't printed; they are fixed by RFC 8446 |
| TLS-9 records | Each record's type, length and bytes, and when each side switches keys | Nothing |

`lab/messages.py` rebuilds the messages from the debug output.
`tests/test_run.py` checks that what one side sent is, byte for byte, what
the other received.

## The gap: why a chain was refused

Six broken certificates (CFG-3) were tried by hand; they aren't in the tests
yet.

| Broken | What the client reports | Alert |
|---|---|---|
| Expired | flag 0x01, expired | certificate_expired |
| Wrong name | flag 0x04, name mismatch | bad_certificate |
| Signature doesn't verify | flag 0x08, not trusted | unknown_ca |
| Missing intermediate | flag 0x08, not trusted | unknown_ca |
| Unknown root | flag 0x08, not trusted | unknown_ca |
| Only for client use, on the server | Nothing: the server refuses to use it and stops | handshake_failure, from the server |

Three different mistakes give the same flag and the same alert. The number
of certificates checked differs between them, which is a hint and not a
reason. The library does know: `x509_crt.c` keeps `signature_is_good` and
`parent_is_trusted` apart, then folds both into one flag. A small patch there
would record them.

The last row affects a lesson: Mbed TLS's server won't send a certificate
that isn't for servers, so the client never gets to refuse it. Showing the
client's check needs a server that sends it anyway.

## What follows

1. **Messages, key schedule and records need no patch.** The lab decodes the
   messages' bytes itself.
2. **The debug texts are tied to the pinned release.** The tests are there to
   fail when a new release changes the ones that are read.
3. **One patch to start with:** the two results behind "not trusted".
4. **TLS 1.2 is the open question.** It has other messages and its own code,
   so this table must be checked again for it.
