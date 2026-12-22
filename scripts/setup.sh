#!/bin/sh
# Prepares the lab, on a host with Podman and Python's cryptography: builds
# the image, and puts the Python tools in build/tools. Nothing is installed
# on the host. Quick when nothing has changed.
#   scripts/setup.sh          both
#   scripts/setup.sh tools    only the tools
set -eu
cd "$(dirname "$0")/.."
# tiny-test-harness 0.14.0 (the tag v0.14.0), from its source: it is plain Python.
harness=88323fc8c6b4503e41639b7634d65bdc38ce6c7c3354410b9aa97f539f5b458a
harness_sha256=c080ad267257459bf8cd57f281e7d9007b7abdd459ff6002b98f0836ce0411ee
python_image=docker.io/library/python:3.13-slim
tools=$PWD/build/tools

wanted=$(cat scripts/requirements.txt scripts/setup.sh | sha256sum)
if [ "$(cat "$tools/.done" 2>/dev/null)" != "$wanted" ]; then
    rm -rf "$tools" && mkdir -p "$tools"
    # A container's pip, as the host may have none.
    podman run --rm --volume "$PWD/scripts/requirements.txt:/r.txt:ro,Z" --volume "$tools:/tools:Z" "$python_image" \
        pip install --quiet --root-user-action=ignore --disable-pip-version-check --require-hashes \
        --only-binary :all: --target /tools -r /r.txt
    python3 -c 'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])' \
        "https://github.com/mmikki/tiny-test-harness/archive/$harness.tar.gz" build/harness.tar.gz
    echo "$harness_sha256  build/harness.tar.gz" | sha256sum --check --quiet
    tar -xzf build/harness.tar.gz -C "$tools" --strip-components=2 "tiny-test-harness-$harness/src/tiny_test_harness"
    rm build/harness.tar.gz
    echo "$wanted" >"$tools/.done"
fi
[ "${1:-}" = tools ] || podman build --tag tls-handshake-lab-unsafe .
