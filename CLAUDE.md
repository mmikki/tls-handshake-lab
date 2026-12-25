# Working in tls-handshake-lab

The rules every project shares are in dev-process's
`docs/agent-rules.md`, imported here from a clone beside this one
(`git clone https://github.com/mmikki/dev-process ../dev-process` if it
is missing):

@../dev-process/docs/agent-rules.md

## This repository

- **The requirements** are in `docs/requirements.md`. A change that
  meets one updates its status and evidence there.
- **Its checks:** `scripts/check.sh` runs on the host and starts the
  containers itself; CI runs its steps `lint`, `tests` and `upstream` as
  jobs of those names (`tests` in three parts). Each step's output goes to `build/check-<step>.log`.
- **A patch to Mbed TLS** changes no decision the library makes, compiles
  to nothing without `MBEDTLS_LAB_EVENTS`, and says at its top why the
  library's own output wasn't enough (TLS-2).
- **Never commit** `runs/` or `build/`.
