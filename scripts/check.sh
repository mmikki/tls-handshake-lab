#!/bin/sh
# The lab's checks, the same here and in CI. Run on the host, with Podman
# and Python's cryptography.
#   scripts/check.sh            all steps, at the same time
#   scripts/check.sh lint       only this
#   lint      ruff, for style and format
#   tests     builds the image, and runs every test on it
#   upstream  Mbed TLS with the lab's patches but without its events is, byte
#             for byte, Mbed TLS without the patches (TLS-10)
# Each step's output is in build/check-<step>.log.
set -eu
cd "$(dirname "$0")/.."
python_image=docker.io/library/python:3.13-slim
tools=$PWD/build/tools

# pytest and ruff, installed by a container's pip: the host needs none.
install_tools() {
    [ -f "$tools/.done" ] && cmp -s scripts/requirements.txt "$tools/.done" && return
    rm -rf "$tools" && mkdir -p "$tools"
    podman run --rm --volume "$PWD/scripts/requirements.txt:/r.txt:ro,Z" --volume "$tools:/tools:Z" "$python_image" \
        pip install --quiet --root-user-action=ignore --require-hashes --only-binary :all: --target /tools -r /r.txt
    cp scripts/requirements.txt "$tools/.done"
}

step_lint() {
    "$tools/bin/ruff" check --no-cache lab tests && "$tools/bin/ruff" format --no-cache --check lab tests
}

step_tests() {
    podman build --tag tls-handshake-lab-unsafe . &&
        PYTHONPATH=$tools PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q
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
install_tools
for s in $steps; do
    rm -f "build/check-$s.ok"
    { "step_$s" >"build/check-$s.log" 2>&1 && : >"build/check-$s.ok"; } &
done
wait
failed=0
for s in $steps; do
    if [ -f "build/check-$s.ok" ]; then
        printf '%-9s passed  %s\n' "$s" "$(tail -n 1 "build/check-$s.log")"
    else
        printf '%-9s FAILED  (build/check-%s.log)\n' "$s" "$s"
        tail -n 40 "build/check-$s.log" | sed 's/^/    | /'
        failed=1
    fi
done
exit "$failed"
