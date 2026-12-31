# Requirements

Status: accepted by the owner on 2026-12-24, with the limits that the statuses
name. A requirement that changes later says so here.

## 1. Purpose

TLS is hard to learn from its specifications alone: a handshake happens in
milliseconds, inside a library, and what a learner can see from the
outside is a packet capture of mostly encrypted bytes. This project lets a
learner **set up a client and a server, run a real handshake between them,
and see every step of it explained**: which message was sent and why, what
each extension asked for and what the other side answered, how the
certificate chain was checked, and how the keys were derived.

Example: the learner gives the server two certificates, one for
`shop.example` and one for `api.example`, and tells it to speak
`hello/1` and `hello/2`. The client connects with SNI `api.example`
and ALPN `hello/2`. The sequence diagram shows the ClientHello carrying
both, the server choosing the `api.example` certificate because of the
SNI and `hello/2` because of the ALPN, and the application data that
follows answering in the `hello/2` protocol. The learner then changes
the client's SNI to `other.example` and sees the handshake fail, with the
alert and the check that caused it.

The project's central assumption is that **a handshake recorded from
inside the TLS library, as structured events, explains more than a
capture from outside it**. Mbed TLS is small and readable enough to
instrument, and its handshake is a state machine whose steps map onto the
specification's.

### In scope

- TLS 1.3 and TLS 1.2, as Mbed TLS implements them, between one client and
  one server that the project builds, and in some lessons an attacker.
- Certificates, chains and keys made by the project, to the learner's
  choice, including broken ones.
- SNI, ALPN, mutual TLS, session resumption, HelloRetryRequest, pre-shared
  keys and early data.
- What an attacker can do with a copy of early data, or with a pre-shared key
  that leaked, or the stolen key of a certificate or a CA.
- What someone on the path can do who has none of these: try to make the two speak an
  older TLS.
- A web application to set up and run scenarios, and the reports that
  explain them.
- Running everything locally in Podman containers.
- A public site with the lessons, recorded (VIS-9).

### Out of scope

- Connecting to servers on the internet, or using real keys and
  certificates.
- DTLS, QUIC, and TLS versions before 1.2.
- A TLS library of our own, or a second library to compare against
  (could follow).
- Performance or security testing of Mbed TLS itself.
- Use in any product: the instrumented library logs secrets on purpose
  (SEC-2).

## 2. Terms

| Term | Meaning |
|---|---|
| Scenario | A complete setup: the certificates and keys, the client's and the server's TLS settings, and what the client sends. Saved as one file. |
| Run | One execution of a scenario: the containers started, the handshake and the hello world exchange, and the records they produced. |
| Event | One structured record from the instrumented library or the programs, in the run's `events.jsonl`: a state change, a check, a request, a line of the library's own output. |
| Step | One thing that a report shows and explains: an event, or what the lab makes of several, such as a message, a choice, a derived key, a record or an alert. |
| Instrumented Mbed TLS | Mbed TLS, pinned to an upstream release, with this project's logging patches applied. |
| Report | The HTML page that shows a run as a sequence diagram, with the events explained. |

## 3. How to read this document

Each requirement has an ID, a priority and a status.

**Priority:** **M**ust, **S**hould, **C**ould.

**Status:** **planned**, **partial**, **done**. Evidence is added as the
requirements are met.

IDs are permanent. If a requirement is dropped, its ID is not reused.

## 4. Functional requirements

### 4.1 Setting up a scenario (the web application)

| ID | Pri | Requirement | Status |
|---|---|---|---|
| CFG-1 | M | The learner sets up a scenario in a web application, in the browser, without editing files. Each choice shows a short explanation of what it does in TLS. | done: every choice the lab has, each explained, the client's beside the server's counterpart, and the root's beside the intermediates'. The words in them, such as ALPN, can be opened in place (`lab/web.py`, `lab/words.py`, `tests/test_web.py`) |
| CFG-2 | M | **Certificates:** a root CA, optionally intermediates, a server certificate and optionally a client certificate. For each: the key type and size (ECDSA P-256 and P-384, RSA 2048 and 3072), the subject, the subject alternative names, the validity period, and the key usages and extended key usages. | done: each has a kind of key, a subject, a validity period and usages to choose, and the server's and the client's have alternative names (`lab/certificates.py`, `tests/test_own.py`). The root and up to two intermediates share the kind of key and the key usage, and the intermediates their dates; the second one's name is fixed. Not the CAs of the client's certificate, which are the lab's own |
| CFG-3 | M | **Broken certificates on purpose:** expired, not yet valid, the wrong name, an untrusted root, a missing intermediate, the wrong key usage (a client certificate on the server), and a signature that doesn't verify. Each is one choice, not a manual edit. | done: each is a choice in the web application and on the command line, and a wrong usage is two: the server won't send it, or does (`tests/test_run.py`). A revoked one is there too (LES-11) |
| CFG-4 | M | **The server:** the TLS versions, cipher suites and groups it accepts; the certificates it holds, each for the names it serves (SNI); the ALPN protocols it speaks, in its order of preference; whether it asks for a client certificate, and which CAs it trusts for one. | done: all of it (`lab/scenario.py`, `tests/test_run.py`), with up to four hosts of one's own (`tests/test_own.py`) |
| CFG-5 | M | **The client:** the TLS versions, cipher suites and groups it offers; the CAs it trusts; the SNI it sends, or none; the ALPN protocols it offers; its client certificate, if any; and whether it checks the server's name. | done: all of it (`lab/scenario.py`, `tests/test_run.py`), with one TLS version or both (`tests/test_versions.py`) |
| CFG-6 | M | **Presets** for the lessons in section 4.5, which the learner can start from and change. | done: fifty-three, in twelve groups. A run's page says which lesson it was of and links to the next, and a page of its own explains the words that they use (`lab/scenario.py`, `lab/words.py`, `tests/test_lessons.py`, `tests/test_web.py`) |
| CFG-7 | M | A scenario is saved as one readable file (YAML or JSON) that can be shared, put in git, and run without the web application (RUN-4). | done: JSON, checked against the lab's choices (`lab/scenario.py`, `tests/test_scenario.py`) |
| CFG-8 | S | The web application warns about a setup that can't work before running it, such as no cipher suite in common, but still lets the learner run it to see the failure. | done: the page gives each reason above the button, and runs the setup once it has (`lab/forecast.py`, `tests/test_forecast.py`, `tests/test_web.py`). A mistake chosen for the server's certificate gets no warning, as the choice says itself that it fails |
| CFG-9 | C | Session resumption (tickets in 1.3, session IDs and tickets in 1.2), HelloRetryRequest (the client's first key share in a group the server doesn't take), a pre-shared key instead of certificates, and TLS 1.3's early data (0-RTT). | done: HelloRetryRequest, resumption with a ticket or a session ID, a pre-shared key with or without a fresh key exchange, and early data with a ticket (`tests/test_run.py`, `tests/test_resumption.py`, `tests/test_psk.py`, `tests/test_psk_alone.py`, `tests/test_early_data.py`) |

### 4.2 Running it (the containers)

| ID | Pri | Requirement | Status |
|---|---|---|---|
| RUN-1 | M | A run starts a server and a client, each in its own Podman container, on a network of their own with no route outside. The server is a small C program, and so is the client, both on the instrumented Mbed TLS. | done: both on the patched Mbed TLS (`Containerfile`), and all that the two containers share is a loopback of their own (`lab/run.py`, `tests/test_run.py`) |
| RUN-2 | M | **The hello world exchange:** after the handshake, the client sends a request and the server answers it, in the application protocol that ALPN chose: for example `hello/1` answers a line of text and `hello/2` a JSON object. With no ALPN, the server falls back to one of them, or refuses as the scenario says. The answer names the virtual host that SNI chose. So the learner sees what the two extensions are for, not only that they were sent. | done: with no ALPN the server falls back to `hello/1`, or refuses with `no_application_protocol` if the setup says so (`src/server.c`, `tests/test_run.py`) |
| RUN-3 | M | A run ends by itself, successfully or with the failure recorded (an alert, a verification error, a timeout), and the containers are removed. Nothing from a run affects the next one. | done: alerts, errors and timeouts are recorded, and the containers are removed. A run that is killed, or interrupted at a bad moment, can't do that: its containers stop by themselves, and a later run removes them (`tests/test_run.py`) |
| RUN-4 | M | A run can be started from the command line with a scenario file, without the web application, and gives the same records and report. | done: `lab/run.py --setup FILE` (`tests/test_scenario.py`) |
| RUN-5 | S | A run also saves a packet capture (pcap) and the session's keys in the `SSLKEYLOGFILE` format, so the same run can be opened in Wireshark and decrypted. | done: `capture.pcapng`, with the keys in it, and `keys.log` (`lab/wireshark.py`, `tests/test_wireshark.py`). The TLS records and their times are real; the TCP and IP around them are made up, as capturing them takes a privilege that the containers don't have (SEC-4) |
| RUN-6 | S | The certificates and keys are made fresh for each run, by a tool in the containers (Mbed TLS's own programs, or Python's `cryptography`), and are written to the run's records. | done: made for each run in a container of its own, by Python's `cryptography`, and kept in the run's `certs` (`lab/make_certificates.py`, `tests/test_run.py`) |

### 4.3 The instrumented Mbed TLS

| ID | Pri | Requirement | Status |
|---|---|---|---|
| TLS-1 | M | Mbed TLS is pinned to an upstream release. The project's changes to it are a series of patches, applied at build time, each small and explained. Moving to a newer release means rebasing the patches, with the tests run again. | done: pinned, with one patch |
| TLS-2 | M | **Before patching,** the project uses what Mbed TLS already offers: its debug output (`MBEDTLS_DEBUG_C` and `mbedtls_ssl_conf_dbg`), its verification callback, its key export callback (`mbedtls_ssl_set_export_keys_cb`), and the SNI and ALPN callbacks. A patch is added only for what these can't show, and the reason is written with it. | done: [for TLS 1.3 and 1.2](what-mbedtls-shows.md), with mutual TLS, resumption and a pre-shared key |
| TLS-3 | M | **Handshake states:** every step of the handshake state machine, for TLS 1.3 and TLS 1.2, on both sides, is an event with the state left and the state entered. | done: each by its name, and in the diagram with what the side does next (`tests/test_detail.py`) |
| TLS-4 | M | **Messages:** every handshake message sent or received is a step with its decoded fields, such as a ClientHello's versions, cipher suites, groups, key shares, signature algorithms and each extension, and with its bytes. | done: every message of the lab's handshakes, with its fields, the content of each extension that Mbed TLS sends in them, and its bytes (`lab/fields.py`, `tests/test_fields.py`) |
| TLS-5 | M | **Decisions:** where a side chooses, a step says what it chose and from what: the version, the cipher suite, the group, the certificate (by SNI), the ALPN protocol, and the signature algorithm. | done: the certificate by SNI (`tls.sni`), and each other choice in the diagram, with what was offered, what this side takes, those in common and which of them it takes (`lab/choices.py`, `tests/test_choices.py`) |
| TLS-6 | M | **Certificate checks:** each check of the chain is an event: the chain as built, each signature, the validity period, the name against the SNI or the expected host, the key usages, and the result, with Mbed TLS's flags explained in words. | done: each issuer tried, with the signature (`cert.issuer`), each certificate's dates, strength, name, use and, in TLS 1.2, curve (`cert.check`), and the result (`tests/test_certificate_checks.py`). What the peer's key may do is a check too, if its certificate says, and whether it was revoked, if the client has a list. Not the basic constraints or the key usage of an issuer on their own: they are part of `cert.issuer` |
| TLS-7 | M | **Alerts:** every alert sent or received is a step, with its level, its description, and the check or step that caused it. | done: each alert is decoded and explained (`lab/messages.py`, `tests/test_fields.py`), and has the check, choice or record that caused it (`lab/causes.py`, `tests/test_causes.py`) |
| TLS-8 | S | **The key schedule:** each secret derived (for TLS 1.3, the early, handshake and master secrets and the traffic secrets), with the label used. The values are recorded, as the keys are throwaway (SEC-2). | done: for TLS 1.3 and 1.2, with the keys and IVs, each explained in the diagram (`lab/keys.py`); `tests/test_keys.py` derives them again by the RFCs' formulas. Not the key that proves a ticket (the PSK binder's), or the exporter's |
| TLS-9 | S | **Records:** each TLS record sent or received, with its content type, length, and whether it was encrypted and with which keys. | done: in the diagram, each with its type, what it holds, its length, and the keys, the direction's key and the number it was encrypted with (`lab/records.py`); `tests/test_records.py` decrypts them with those |
| TLS-10 | M | The events are written in one structured, machine-readable format, documented with each event's fields. The instrumented library can be built without them, and that build behaves exactly like upstream. | done: JSON lines, [documented](events.md) (`tests/test_events.py`), and a build without the patch's events, which `scripts/check.sh upstream` checks in CI |
| TLS-11 | C | Patches that would help Mbed TLS's own users, such as clearer verification reasons, are offered upstream once they work here. | planned |

### 4.4 The report

| ID | Pri | Requirement | Status |
|---|---|---|---|
| VIS-1 | M | A run's report is a sequence diagram between the client and the server, like tiny-test-harness's: each handshake message is an arrow, and each state change, decision, check and derived key is a note on its side. | done: what is sent in the clear is a dashed arrow in a colour of its own, and below each message is what it says in plain words, with its fields a click away (`lab/report.py`, `tests/test_report.py`) |
| VIS-2 | M | Each step opens to show its decoded fields and its bytes, and a short explanation of what it does, with a link to the RFC section (RFC 8446 for TLS 1.3, RFC 5246 for 1.2, RFC 6066 for SNI, RFC 7301 for ALPN, RFC 5280 for certificates). | done: `lab/explain.py`, on every kind of run (`tests/test_report.py`) |
| VIS-3 | M | The point where a handshake failed is shown as such, with the check that failed and the alert it caused. | done: the failed check in red, before its alert (`tests/test_report.py`). The top of the page says who ended it and why, or if the client got its answer although someone could read or change it, that it isn't safe (`lab/compare.py`, `tests/test_lessons.py`) |
| VIS-4 | M | The report is one self-contained HTML file that opens without a server, and can be shared. | done: it loads nothing (`tests/test_report.py`) |
| VIS-5 | S | Detail can be chosen: the messages only, or with the states, the checks, the key schedule and the records. | done: a diagram starts with the messages and what went wrong, and a checkbox each adds the choices, the checks of the certificates, the keys and secrets, and the records with the library's states (`tests/test_detail.py`). The states and the records share a checkbox, as the diagram has four |
| VIS-6 | S | **Two runs side by side,** to compare them, such as TLS 1.2 against 1.3, or the same scenario with a different SNI. | done: a run beside the one before it, or a setup in both versions of TLS, with a table of what differs (`lab/compare.py`, `tests/test_compare.py`) |
| VIS-7 | S | The report reuses tiny-test-harness's journal and sequence diagram where they fit, rather than building its own. Where they don't fit, what's missing is proposed to tiny-test-harness first. | done: tiny-test-harness's arrows between two programs (0.14.0), explanations on a step (0.15.0), a page in the lab's words (0.16.0), one that loads nothing and keeps a step's details in view (0.16.1), and how a run ended in the lab's words (0.22.0) were proposed for this |
| VIS-8 | C | The web application shows the report of the run it just started. | done: `tests/test_web.py` |
| VIS-9 | C | **The lessons, recorded:** a public site of plain files has each lesson's report, for those who want to see the lab before they install it, or can't. It says that they are recordings. Nobody can start a run there, so SEC-1 holds. | done: [the site](https://mmikki.github.io/tls-handshake-lab/), made by `scripts/record.sh` (`lab/recorded.py`, `tests/test_recorded.py`) and published by `.github/workflows/site.yml`. Added on 2026-12-31, after the owner's acceptance of the rest |

### 4.5 The lessons (presets)

| ID | Pri | Requirement | Status |
|---|---|---|---|
| LES-1 | M | **A TLS 1.3 handshake, the happy path,** with a server certificate from an intermediate. | done: a lesson on the page (`lab/scenario.py`) |
| LES-2 | M | **SNI picks the certificate:** one server, two names, two certificates; and a name it doesn't serve. | done: lessons on the page for another name, one that nobody serves and none at all, and for one certificate with several names (`tests/test_lessons.py`) |
| LES-3 | M | **ALPN picks the protocol:** the client's offer and the server's preference decide the hello world protocol; and no protocol in common (`no_application_protocol`). | done: three lessons on the page, one of them with a client that names no protocol |
| LES-4 | M | **Certificates that fail:** each broken certificate of CFG-3, and the check that refuses it. | done: six lessons on the page, two of them with a client that doesn't check, and the rest as choices (`tests/test_run.py`, `tests/test_lessons.py`) |
| LES-5 | M | **Mutual TLS:** a client certificate asked for and checked; and one missing or untrusted. | done: two lessons on the page, and the untrusted one as a choice (`tests/test_run.py`) |
| LES-6 | S | **TLS 1.2 and TLS 1.3 compared:** the same setup in both, side by side (VIS-6). | done: a button on the page (`tests/test_web.py`) |
| LES-7 | C | **HelloRetryRequest, resumption, and a pre-shared key** (CFG-9). | done: seven lessons on the page (`tests/test_lessons.py`) |
| LES-8 | C | **Early data and its copies:** a request sent before the handshake is over; a server that refuses it; and someone on the path who sends it again, to a server that does it twice and to one that doesn't, or too late for Mbed TLS to take it. The one on the path is a program of its own, without keys. | done: five lessons on the page (`lab/attacker.py`, `tests/test_early_data.py`, `tests/test_lessons.py`) |
| LES-9 | C | **A pre-shared key that leaks:** someone recorded a connection and gets the key later. With a fresh key exchange they can read nothing of it (forward secrecy), and without one all of it. The one who listens is a program of its own, which has only the recording and the key. From then on, whoever has the key can connect as the client, with fresh keys or without; and someone on the path can be each side to the other, and read and change what they say. | done: four lessons on the page (`lab/eavesdropper.py`, `tests/test_psk_alone.py`, `tests/test_impostor.py`, `src/between.c`, `tests/test_between.py`, `tests/test_lessons.py`) |
| LES-10 | C | **A forced older version:** someone on the path, without keys, strikes TLS 1.3 out of the client's offer, and each side that notices says so: the client by the server's mark, by the server's signature if the mark is wiped out too, and the server by the client's `Finished` if it has only TLS 1.2 and leaves no mark. | done: three lessons on the page (`lab/changer.py`, `tests/test_path.py`, `tests/test_lessons.py`) |
| LES-11 | C | **A revoked certificate:** the server's is good in every other way, but its issuer has revoked it. The client doesn't notice without the CA's list (CRL), and refuses it with one. With a list that has run out, it refuses a good certificate too. | done: three lessons on the page (`tests/test_revoked.py`, `tests/test_lessons.py`). An intermediate's can be revoked too (LES-14), and the client's once its key is stolen (LES-13). Not by asking the CA during the handshake (OCSP) |
| LES-12 | C | **A stolen private key:** someone has the key of the server's certificate. On the path, they are the server to the client, which checks everything and notices nothing, and they read and change what the two say. If the certificate was revoked and the client has the CA's list, it refuses them. Someone who only recorded a connection before can read nothing of it with the key. | done: three lessons on the page (`src/between.c`, `lab/eavesdropper.py`, `tests/test_stolen.py`, `tests/test_lessons.py`) |
| LES-13 | C | **A client's stolen key:** someone has the client's certificate and its key, connects after the client, and the server takes them for it. If the CA revokes the certificate and the server gets its list in between, it refuses them. | done: two lessons on the page (`tests/test_stolen_client.py`, `tests/test_lessons.py`). The server gets the list only after the client's own connection |
| LES-14 | C | **A CA's stolen key:** someone on the path has the key of the intermediate or of the root, makes a certificate for the server's host, and is the server to the client, which checks everything and notices nothing. To revoke the server's own certificate doesn't help. If the root revoked the intermediate and the client has its list, it refuses the attacker, and the real server too. Against the root's key no list helps. | done: three lessons on the page (`tests/test_stolen_ca.py`, `tests/test_lessons.py`). A client that no longer trusts the root is a setup of one's own (`--stolen-ca root --broken untrusted-root`). That the attacker can sign lists too is only told |

## 5. Security

| ID | Pri | Requirement | Status |
|---|---|---|---|
| SEC-1 | M | The web application listens on localhost only, and the containers have no network outside their own. | done: it listens on 127.0.0.1, and refuses runs asked for by another site or under another host name (`tests/test_web.py`); the containers have no route outside |
| SEC-2 | M | **Secrets are shown on purpose:** keys and the key schedule's secrets appear in the records and reports. Every key is made for one run and never reused, and the web application, the report and the README say so. The instrumented library is marked as unsafe for any other use, in its name, its build output and the README. | done: said by the web application, the README and each report, and in the image's name (`tests/test_web.py`, `tests/test_report.py`); Podman logs nothing of a run (`tests/test_run.py`) |
| SEC-3 | M | Scenario files are data: loading one never runs code from it, and its values are checked before they reach the containers. | done: only the lab's own choices are accepted, or for a host, a name, a subject or a date a value in one strict form, and a run checks them again (`tests/test_scenario.py`) |
| SEC-4 | S | The containers run unprivileged and rootless, with only the capabilities they need. | done: rootless, as nobody, with no capabilities and no way to get any, and a read-only file system but for temporary files in memory (`lab/run.py`, `Containerfile`, `tests/test_run.py`) |

## 6. Quality

| ID | Pri | Requirement | Status |
|---|---|---|---|
| QUA-1 | M | One command builds the images and starts the web application, on Linux with Podman. No other installation. | done: `scripts/start.sh`; the host needs Podman and Python 3, and no library for it (`tests/test_run.py`) |
| QUA-2 | M | A run takes a few seconds, not minutes, once the images are built, and works offline. | done: two to three seconds for the whole command, on the development computer while it was busy (measured 2026-12-24), and it works where the computer has no network at all (`tests/test_run.py`) |
| QUA-3 | M | Every lesson's preset runs as a test in CI, and checks the events its explanation depends on, so the explanations can't drift from what the library does. | done: `tests/test_lessons.py` |
| QUA-4 | S | The patches are tested on each Mbed TLS release the project moves to, and the events' format is versioned. | done: `scripts/try-mbedtls.sh` runs every test on another release, and [a guide](moving-mbedtls.md) says how to move; the format's version is in each run (`docs/events.md`, `tests/test_events.py`) |

## 7. Decisions

**Decided** (owner, 2026-12-22):
- **The name:** tls-handshake-lab.
- **Public from the start,** under the Apache-2.0 licence, which matches
  Mbed TLS's.
- **The process:** the same rules as the owner's other projects
  (dev-process): pull requests from the agent's account, approved by the
  owner.
- **How Mbed TLS is carried:** patches on a pinned upstream release, as
  TLS-1 says, not a fork.
- **The web application:** a small Python server with plain HTML, like
  tiny-test-harness's reports; no front-end framework.
- **tiny-test-harness:** used as a dependency if it fits as it is
  (VIS-7). Section 8 says where it does, and the one place it doesn't.

**Decided** (owner, 2026-12-24):
- **Mbed TLS's long-term branch,** now 4.1, and not its newest release:
  [moving-mbedtls.md](moving-mbedtls.md) says why.
- **These requirements are accepted,** with the limits that CFG-2, CFG-8, TLS-8,
  VIS-5 and LES-4 name in their statuses.
- **Messages, choices and alerts are steps of the report,** which the lab makes
  from the events, and not events of their own in `events.jsonl` (TLS-4, TLS-5,
  TLS-7).

## 8. tiny-test-harness as it is (0.13.0)

Checked on 2026-12-22, against what the lab needs:

| The lab needs | tiny-test-harness 0.13.0 | Fits as it is |
|---|---|---|
| Starting the client and the server, and recording what each prints | `DutProcess`, one per program, with its stdout and its exit | yes |
| Their structured events as records | The log contract: each JSON line is a `log.event` record, with its fields | yes |
| One timeline of both, kept after the run | The journal (SQLite), with each run's records in order | yes |
| The lessons as tests (QUA-3), with checks on the events | The pytest plugin, `wait_for_log` and `expect_sequence` | yes |
| A self-contained HTML report | The sequence diagram's page, with its fields, bytes and filters | yes |
| **Each TLS message as an arrow from one program to the other** | The diagram draws a `log.event` as a note on its own program's lane, never as an arrow. Its arrows come from records it knows, such as an MQTT packet or an HTTP request, between the device and a channel of the harness. Two programs talking to each other aren't drawn | **no** |
| RFC links and explanations on a step | Not there; the diagram shows a record's fields and body | no, the lab's own |

**What's missing is one addition to tiny-test-harness,** and it isn't
only the lab's: a structured log event that says it is a message sent to
or received from a named peer, drawn as an arrow between the two. A
device talking to a gateway, or two devices, would use it too. It would
be proposed to tiny-test-harness first, as VIS-7 says. With it, the lab
uses the harness as a dependency, and adds only its explanations and RFC
links on top of the report. Without it, the lab would draw its own
diagram from the same journal.

**Since then:** tiny-test-harness 0.14.0 (2026-12-22) draws those arrows, and
0.15.0 (2026-12-22) shows an event's own explanation and links in its panel. The
lab uses both, and its texts are in `lab/explain.py`. The harness stamps a record when it is stored, and two programs'
events can arrive out of order, so the lab writes the journal after the run, in
the order of the events' own times (`lab/report.py`).
