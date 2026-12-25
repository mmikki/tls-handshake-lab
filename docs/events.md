# The events of a run

Each run keeps what its programs recorded in
`runs/<run>/events.jsonl`: one JSON object a line, in the order of their
times. `tests/test_events.py` fails if this page and the runs differ.

**The format is version 1.** Each program's first event, `lab.started`, says
so. The number goes up when an event or a field is removed or renamed, or means
something else. New events and fields don't change it, so skip those that you
don't know. Runs from before 2026-12-24 have no number, and are read as version
1. The texts in `mbedtls.debug` aren't part of the format: they are Mbed TLS's.

## Fields of every event

| Field | Meaning |
|---|---|
| program | `client` or `server`; or `attacker`, if the setup has one: who sends a copy of the client's early data, or records the connection and gets the pre-shared key later, or gets that key and connects as the client, or gets it and stands between the two |
| side | On the connections of an attacker in between only: whom they are there, `server` to the client or `client` to the server. Their events of neither connection have none |
| event | The event's name, from the tables below |
| t | Seconds, as a number, by the computer's monotonic clock. All programs read the same clock, so their times can be compared, but only within a run. `lab.text` has none |

Other fields are text, unless they are said to be numbers. Bytes are in
hexadecimal.

## The handshake

| Event | Fields | When |
|---|---|---|
| `tls.state` | `left`, `entered` | A step of the handshake moved Mbed TLS from one state to another. Both are the library's own names, such as `CLIENT_HELLO`: those of `mbedtls_ssl_states` in its `ssl.h`, without `MBEDTLS_SSL_` |
| `tls.settings` | `versions`, `cipher_suites`, `groups`, `signature_algorithms`, `alpn` | What this side takes, each a list in its own order, from Mbed TLS's settings. All but `alpn` are lists of the numbers that TLS has for them. The suites are for every version, also one that this side doesn't take. Said once, at the start |
| `tls.sni` | `asked`, `hosts`, `chosen` | The server read the name that the client asks for, and chose a host's certificate from those of `hosts`. `chosen` is empty if it has none. After a HelloRetryRequest it comes twice, and without SNI not at all |
| `tls.no_alpn` | | The server refuses the client, as it names no application protocol (ALPN). Only if the setup says so |
| `tls.psk` | `identity`, `result` | The server looked for the pre-shared key that the client says it has. `result` is `known` or `unknown`. After a HelloRetryRequest it comes twice, and with a ticket that the server takes not at all |
| `tls.session` | `id`, `result` | The server's memory of TLS 1.2's sessions: it was `kept`, or the client showed an ID that is `known` or `unknown`. Only if the server remembers sessions instead of giving tickets |
| `tls.ticket` | `result` | The server opened the client's ticket, and looked whether it was used on an earlier connection: `first use`, or `used before`, and then it doesn't take it. Only if the setup says that it takes each ticket once |
| `tls.early_data` | `result` | The client learned what the server did with its early data: `taken`, or `refused`, and then it sends the request again |
| `tls.secret` | `name`, `client_random`, `secret` | A secret was derived. `name` is as in Wireshark's key log, such as `SERVER_HANDSHAKE_TRAFFIC_SECRET`; `CLIENT_RANDOM` is TLS 1.2's master secret |
| `tls.connected` | `version`, `cipher_suite`, `alpn` | This side has finished its handshake. `alpn` is empty if no protocol was agreed |

## The certificates

Names are the certificates' subjects, such as `CN=Lab Root`. `flags` is a
number, Mbed TLS's `MBEDTLS_X509_BADCERT_*` added up, and 0 when nothing is
wrong; `problems` is the same in words.

| Event | Fields | When |
|---|---|---|
| `cert.issuer` | `subject`, `issuer`, `candidate`, `source`, `result` | One certificate was considered as the issuer of `subject`, whose issuer should be `issuer`. `source` is `trusted` or `sent`. `result` is `issuer`, or why it isn't: `other name`, `not allowed to sign`, `chain too long`, `bad signature`, `out of date`. When none is left, it is `no issuer found`, and `candidate` and `source` are empty. From [patch 0001](../patches/0001-report-each-issuer-considered.patch) |
| `cert.check` | `depth`, `subject`, `check`, `found`, `wanted`, `result` | One check of the certificate at `depth`, a number, with what the certificate says (`found`) and what was `wanted`. For `name`, `found` is the list of alternative names, or without one the subject, as `CN=...`. `check` is `dates`; `strength`, of its signature and key, but not for a trusted root; and at depth 0 `name`, on a client that checks it, `curve`, in TLS 1.2 with an ECDSA key, `key use`, if the certificate says what its key may do, and `use`; and below the top of the chain `revocation`, if the client has a list from the certificate's issuer: `found` is the list with its dates, and `wanted` the certificate's number. `result` is `good`, or `expired`, `not valid yet`, `too weak`, `another name`, `not among them`, `another use`, `revoked`, `list out of date` or `list not trusted`. Mbed TLS makes the checks, and this tells their results: `curve`, `key use` and `use` come after `cert.checked`, as Mbed TLS checks them last |
| `cert.checked` | `depth`, `flags`, `subject`, `issuer`, `problems`, `expected` | A certificate was checked, from the root down to `depth` 0, a number. `expected` is the name that the server's certificate must have, on the client and at depth 0 only, and empty if the client doesn't check it |
| `cert.unfit` | `flags`, `problems` | The peer's certificate isn't for this use, or in TLS 1.2, its key is on a curve that isn't among this side's groups (flag 0x10000). Mbed TLS checks that after the rest. Recorded when the handshake is over, with the time of the check |
| `cert.unchecked` | `skipped`, `subject` | The client left out a check, because the setup says so: the `name`, or `everything`. Or `revocation`: the client has no list, and has accepted a certificate, for `subject`, that its issuer had revoked. Only the lab knows that, so `lab/run.py` adds this one |

## The request and the answer

| Event | Fields | When |
|---|---|---|
| `app.request` | `text`, `early` | The client sent its request, or the server read it. `early` is `yes` for early data, before the handshake is over, and otherwise the field isn't there |
| `app.order` | `orders` | The server did what the request asks for: an order, which is what the client sends if the setup has early data. `orders` is how many it has done in this run |
| `app.answer` | `text` | The server sent its answer, or the client read it |

## The attacker

| Event | Fields | When |
|---|---|---|
| `wire.waits` | `seconds` | The attacker has the copy that `wire.copied` tells of, and waits for so many seconds, a number, before it sends it. Only if the setup says so |
| `wire.copied` | `records` | The attacker has what the client sent on its second connection before the server had answered: so many TLS records |
| `wire.record` | `way`, `bytes` | It `sent` one of them to the server, or `received` one from it, as it is on the wire |
| `wire.changed` | `sender`, `what`, `was`, `now` | Someone on the path changed a record that the `client` or the `server` sent, and passed it on: the client's `offer` of TLS 1.3, or the server's `mark`. `was` and `now` are the record before and after, as on the wire. What they pass on unchanged has no event |
| `wire.recorded` | `records` | The attacker has a recording of the whole connection, from both sides: so many TLS records |
| `lab.leaked` | `identity`, `key` | The attacker has got the pre-shared key, after the connection was over, and the name it goes by |
| `lab.stolen` | `whose`, `subject` | The attacker has the private key of a certificate, and the certificate, which is for `subject`. `whose` is `intermediate` or `root`, if it is that of a CA, before the client connects. Or `server`: before the client connects, or after the connection was over if they only recorded it. Or `client`: once the server has served the client. Only the lab knows that one, so `lab/run.py` adds it |
| `wire.opened` | `sender`, `text` | The attacker made the keys from the pre-shared key and the recording, and read the data in a record that the `client` or the `server` sent |
| `wire.sealed` | `sender`, `records` | A record of `sender`'s doesn't open, so the attacker stops. `records` is how many are left, with that one |

An attacker does one of these: send a copy, change what passes, or read a
recording. Or they connect as the client, and then have the events of a client. One in between has those of a server and of a client, each
with its `side`. What the server does on the attacker's connection, if there
is one, comes after its last `lab.reconnect`. A copy always ends with `lab.failed`, and the server
ends with `lab.done` all the same.

## The programs

| Event | Fields | When |
|---|---|---|
| `lab.started` | `format`, `mbedtls` | The program has begun. `format` is a number, the version of this format, and `mbedtls` the release that it was built with, such as `4.1.2`. An attacker without TLS has no `mbedtls` |
| `lab.listening` | `port`, `hosts` | The server is ready for the client. `hosts` are the names it serves, its default first. An attacker whom the client connects to says it too, without `hosts` |
| `lab.psk` | `identity`, `key` | This side has a pre-shared key, and the name it goes by. If the attacker says so, they have the client's, and use it: as the client, or in between |
| `lab.forged` | `subject`, `issuer`, `number`, `real` | The attacker has made a certificate for `subject` with the stolen key of the CA `issuer`. `number` is its serial number, and `real` that of the server's own certificate |
| `lab.lists` | `issuer` | The server has got a list of revoked certificates from the clients' CA, `issuer`, and looks at it from now on |
| `lab.forgot` | | The server has emptied its memory of TLS 1.2's sessions |
| `lab.no_early_data` | | The server takes no early data from now on, though it did when it gave its ticket |
| `lab.reconnect` | `with` | This side goes on to the second connection, or the server to one for the attacker: the third, or the second if they connect as the client. The client says what it has to go on from: `ticket`, `session id` or `nothing`. The server's has no field |
| `lab.ticket_key` | | The server has replaced the key of its tickets, and can't open the old ones |
| `lab.failed` | `what`, `code`, `error` | This side gave up: at what, with Mbed TLS's error code, and that error in words |
| `lab.timeout` | `seconds` | The lab stopped this program, which was still running after that many seconds, a number. Recorded by `lab/run.py`, not by the program |
| `lab.done` | | This side has finished without an error |
| `lab.text` | `text` | A line of output that isn't an event, such as an error from Podman |
| `mbedtls.debug` | `level`, `line`, `file`, `text` | A line of Mbed TLS's own debug output, with its level and the line and file of its source. `level` and `line` are numbers |

## The messages

The TLS messages aren't events of their own. `lab/messages.py` rebuilds
them from the `mbedtls.debug` lines, and `lab/fields.py` decodes them, for
the diagram and the command line. Those lines are Mbed TLS's texts, and hold
for the release that the lab pins.

`lab/keys.py` reads the key schedule from the same lines, for the diagram:
each secret, what it is made from, and with which label. `tls.secret` above
has only those that Wireshark needs.

`lab/records.py` reads the TLS records from them, for the diagram too: each
with its type, its length, what it holds, and which keys it was encrypted with.

`lab/choices.py` puts together what each side chose and from what, for the
diagram: the version, the cipher suite, the group, the application protocol and
the signature. It takes the other side's offer and the choice from the messages,
and what this side takes from its `tls.settings`. It also
tells of a ticket that the server doesn't take because of its age.
