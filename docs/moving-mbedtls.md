# Moving to another release of Mbed TLS

The [Containerfile](../Containerfile) pins one release, with its checksum. The
lab reads that release's debug texts, and has one patch for it, so another
release can break it.

**The lab stays on the long-term branch,** now 4.1. It gets fixes until March
2029 and changes little otherwise, and the lab needs no new features. Tried on
2026-12-24, 4.3.0 passed every test too, but it would show the learner nothing
new: its TLS and certificate code is the same as in 4.1.2, byte for byte.

## Before moving

1. Read the release's change log, and see what differs in `library/ssl_*` and
   `library/x509*`. Fixes can be in both branches: 4.1.2 and 4.3.0 came out on
   the same day.
2. Take the checksum from the release's page, and try it. The lab isn't
   changed by this:

   ```sh
   scripts/try-mbedtls.sh 4.3.0 1c87cba094cb40f097ebe0eba440a74939b71dab4e1d0d566bc90749ff381d18
   ```

## What a failure means

| What fails | What to do |
|---|---|
| The patch doesn't apply exactly | Make it again on the new source: it adds calls only, and changes no decision (TLS-2) |
| The lab's programs don't compile | The API has changed, or a private field that `src/` reads |
| Most of the tests | A debug text has changed. They are read in `lab/messages.py`, `lab/keys.py`, `lab/records.py` and `lab/causes.py` |
| One or two tests | Perhaps the library does something else now. That is worth telling the learner: change the text in `lab/explain.py`, and [what the lab found](what-mbedtls-shows.md), not only the test |

## Moving

Change `MBEDTLS` and `MBEDTLS_SHA256` in the Containerfile, and run
`scripts/check.sh`: it also compares a build without the patch's events with
an unpatched one (TLS-10). Search the repository for the old number: several
texts say what "Mbed TLS 4.1.2" does, and each must be true of the new one.
