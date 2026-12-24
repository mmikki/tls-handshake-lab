#!/bin/sh
# Tries the lab on another release of Mbed TLS (QUA-4): builds it under a name
# of its own, with the lab's patches, and runs every test on it. The lab itself
# stays on the release in the Containerfile. docs/moving-mbedtls.md says what
# to do with the result. Not at the same time as scripts/check.sh: both use
# build/test-runs.
#   scripts/try-mbedtls.sh 4.3.0 SHA256
# SHA256 is that of mbedtls-4.3.0.tar.bz2, from the release's page.
set -eu
[ $# -eq 2 ] || { sed -n 's/^#   /usage: /p' "$0" >&2; exit 2; }
cd "$(dirname "$0")/.."
image=tls-handshake-lab-unsafe-try
scripts/setup.sh tools
trap 'podman rmi --force --ignore "$image" >/dev/null' EXIT
podman build --tag "$image" --build-arg "MBEDTLS=$1" --build-arg "MBEDTLS_SHA256=$2" .
# LAB_MBEDTLS: a test checks that the programs really have this release.
LAB_IMAGE=$image LAB_MBEDTLS=$1 PYTHONPATH=$PWD/build/tools PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -n auto
