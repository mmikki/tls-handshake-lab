#!/bin/sh
# Prepares the lab and starts its web application (QUA-1): open
# http://localhost:8600. The first time takes a few minutes, as it builds
# Mbed TLS. Options go to lab/web.py, such as --port 9000.
set -eu
cd "$(dirname "$0")/.."
scripts/setup.sh
exec python3 -B lab/web.py "$@"
