# Maintaining the lab

## Checks

`scripts/check.sh` runs what a pull request must pass: the style, every test,
and that the patches change nothing in Mbed TLS but the events. It takes three to
five minutes. The tests need Python's `cryptography` on the host; the lab doesn't.

Tests that look at the same setup share one run of it. A test that changes the
lab (with `monkeypatch`), or asks for `own_run`, gets a run of its own, just as the
lab does it. The others also get their certificates from one container that each
test process keeps, instead of a new one for each run. With `LAB_SHARE_RUNS=no` in
the environment, no test shares anything; that takes at least twice as long.

The tests start about two thousand containers, and Podman writes to its storage
for each. So `scripts/check.sh` gives them a storage of their own in memory, in
`/dev/shm`, with a copy of the image (about 130 MB), and deletes it afterwards. If
that can't be made, they use Podman's ordinary one, and the check says so.
`podman ps` doesn't show the containers of the storage in memory.

CI runs the tests on three machines, a third on each: `LAB_PART=2/3` in the
environment runs the second third. The job `tests` passes only if all three do.

## Versions

Each release is a git tag, `vX.Y.Z`. Before 1.0, a new Y can change anything
below, and [the changelog](../CHANGELOG.md) lists each such change under
"Breaking". A new Z only fixes.

- **The setup files** (`setup.json`): one saved by an older release still loads.
- **The events** (`events.jsonl`): their format has a number of its own, and
  [events.md](events.md) says when it goes up.
- **The options** of `lab/run.py`, `lab/web.py` and `scripts/start.sh`.

What the page looks like and says isn't promised.

## The recorded lessons

`scripts/record.sh` runs every lesson once and writes
[the public site](https://mmikki.github.io/tls-handshake-lab/) in `build/site`: plain
files, which open from the disk too. It takes a minute or two once the image is built. The
workflow `site` does the same on GitHub and publishes the result:

```sh
gh workflow run site.yml --ref main
```

It publishes from `main` only. In the repository's settings, under Pages, the source must be
"GitHub Actions". The site has no server of the lab's, so there is nothing to keep running
or up to date between releases.

## Making a release

1. In a pull request, move the changelog's "Unreleased" entries under the new
   version and today's date. Say in its description which tag it is for.
2. Try the lab from a fresh clone, by the README alone.
   Run the tests there with `LAB_SHARE_RUNS=no scripts/check.sh tests`, so that
   each has a run of its own.
3. The owner's approval of that pull request is the go-ahead. Once it is merged
   and CI has passed on `main`:

   ```sh
   git switch main && git pull
   git tag -a vX.Y.Z -m "tls-handshake-lab X.Y.Z" && git push origin vX.Y.Z
   gh release create vX.Y.Z --title "X.Y.Z" --notes "<the changelog entry>"
   ```
4. Publish the lessons as this release shows them: `gh workflow run site.yml --ref main`.

Moving to another release of Mbed TLS has [a guide of its own](moving-mbedtls.md).
