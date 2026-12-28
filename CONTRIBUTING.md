# Contributing

Thank you for your interest. This is a hobby project, maintained on a best-effort basis: there is no release schedule, and replies to
issues and pull requests may take a while.

New to the code? The [README](README.md) says how to try the lab, [docs/requirements.md](docs/requirements.md) what it must do and what
meets each requirement, and [docs/what-mbedtls-shows.md](docs/what-mbedtls-shows.md) where its events come from.

## Running the checks

They run on Linux, with [Podman](https://podman.io/docs/installation), Python 3 and Python's `cryptography`. `scripts/check.sh` runs
what GitHub runs, in three to five minutes, and `scripts/check.sh lint` only the style. Never run two at once.
[docs/maintaining.md](docs/maintaining.md) says more.

## Pull requests

- **Keep each pull request to one change,** with its tests, and update the documents that it affects. A change that meets a requirement
  updates its status in [docs/requirements.md](docs/requirements.md).
- **A patch to Mbed TLS** changes no decision that the library makes, and says at its top why the library's own output wasn't enough.
- **Begin the description with `Intent:`**, one line on what the change is for, and `Areas:`, the areas of
  [.github/evidence.toml](.github/evidence.toml) that it touches. Then what changed, how you checked it, and any judgement call that you
  made without asking.
- **Read the evidence pack,** a comment that a script writes on each pull request: what the change touches, and what it weakens. Explain
  each of its flags by its ID under `## Explanation` ([how](https://github.com/mmikki/dev-process/blob/main/evidence/README.md)).
- **The checks must pass,** and the owner approves it.

The way of working is described in [dev-process](https://github.com/mmikki/dev-process/blob/main/docs/release-process.md), shared with
the related projects.

## AI-assisted contributions

Most changes here are made by the owner's AI agent, under its own account, `mmikki-agent`, and approved by the owner. Other
AI-assisted contributions are welcome on the same terms as any other:

- **You are responsible for every line.** Review and understand it, run the checks, and be ready to explain it.
- **Say so in the pull request,** and keep any co-author lines in the commits.

## Reporting problems

Report bugs and ideas as GitHub issues. Report security problems privately, as [SECURITY.md](SECURITY.md) describes, not in public
issues.

By contributing, you agree that your contribution is licensed under the project's licence, Apache-2.0 ([LICENSE](LICENSE)).
