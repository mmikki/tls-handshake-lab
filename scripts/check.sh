#!/bin/sh
# The lab's checks, the same here and in CI. Run on the host, with Podman
# and Python's cryptography, which only the tests need.
#   scripts/check.sh            all steps, at the same time
#   scripts/check.sh lint       only this
#   lint      ruff, for style and format
#   tests     builds the image, and runs every test on it, one per processor
#             at a time, with Podman's storage in memory if it can be
#   upstream  Mbed TLS with the lab's patches but without its events is, byte
#             for byte, Mbed TLS without the patches (TLS-10)
# Each step's output is in build/check-<step>.log.
set -eu
cd "$(dirname "$0")/.."
tools=$PWD/build/tools

step_lint() {
    "$tools/bin/ruff" check --no-cache lab tests && "$tools/bin/ruff" format --no-cache --check lab tests
}

# Podman writes to its storage for each container, and the tests start about two
# thousand: on a disk, most of their time can go to that. So they get a storage
# of their own in memory, with only the lab's image (some 130 MB).
image=tls-handshake-lab-unsafe
# One for each clone. Its name is short, as Podman 4 takes no more than 50 letters for "$memory/run".
memory=/dev/shm/tls-lab-$(id -u)-$(pwd | cksum | cut -d ' ' -f 1)

in_memory() { # whether it is there and a container starts from it
    forget && mkdir -m 700 "$memory" || return 1
    printf '[storage]\ndriver = "overlay"\ngraphroot = "%s/root"\nrunroot = "%s/run"\n' "$memory" "$memory" >"$memory/storage.conf"
    podman save --quiet "$image" | CONTAINERS_STORAGE_CONF=$memory/storage.conf podman load --quiet &&
        CONTAINERS_STORAGE_CONF=$memory/storage.conf podman run --rm --pull never --network none --log-driver none "$image" true
}

forget() { # as root of Podman's user namespace, whose users own some of the files
    [ ! -e "$memory" ] || env -u CONTAINERS_STORAGE_CONF podman unshare rm -rf "$memory"
}

step_tests() {
    scripts/setup.sh || return 1
    trap forget EXIT
    trap 'exit 130' INT TERM
    if in_memory 2>build/in-memory.log; then
        export CONTAINERS_STORAGE_CONF="$memory/storage.conf"
    else
        echo "No storage in memory, so the tests use Podman's ordinary one: $(tail -n 1 build/in-memory.log)"
    fi
    PYTHONPATH=$tools PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -n auto
}

# The checksums of the libraries and headers of one build.
library() { # patches: yes or no
    podman build --target mbedtls --build-arg LAB_EVENTS= --build-arg "LAB_PATCHES=$1" --iidfile "build/upstream-$1.id" . &&
        podman run --rm "$(cat "build/upstream-$1.id")" \
            sh -c 'cd /opt/mbedtls && find . -type f | sort | xargs sha256sum' >"build/upstream-$1.txt"
}

step_upstream() {
    library no && library yes || return 1
    grep -c '\.a$' build/upstream-no.txt || { echo "no library was built"; return 1; }
    diff build/upstream-no.txt build/upstream-yes.txt && echo "the same files"
}

steps=${*:-lint tests upstream}
for s in $steps; do
    case "$s" in lint | tests | upstream) ;; *) echo "unknown step $s" >&2; exit 2 ;; esac
done
mkdir -p build
scripts/setup.sh tools
for s in $steps; do
    rm -f "build/check-$s.ok"
    { "step_$s" >"build/check-$s.log" 2>&1 && : >"build/check-$s.ok"; } &
done
wait
failed=0
for s in $steps; do
    if [ -f "build/check-$s.ok" ]; then
        printf '%-9s passed  %s\n' "$s" "$(tail -n 1 "build/check-$s.log")"
        grep "^No storage in memory" "build/check-$s.log" || true
    else
        printf '%-9s FAILED  (build/check-%s.log)\n' "$s" "$s"
        tail -n 40 "build/check-$s.log" | sed 's/^/    | /'
        failed=1
    fi
done
exit "$failed"
