#!/bin/sh
# Records every lesson, and writes a site of plain files with them, in
# build/site (VIS-9): open its index.html. It takes a few minutes.
# .github/workflows/site.yml publishes it.
set -eu
cd "$(dirname "$0")/.."
scripts/setup.sh
# The site has copies of what it shows of a run, so the runs aren't kept, unless one goes wrong.
runs=$PWD/build/site-runs
rm -rf "$runs"
LAB_RUNS=$runs python3 -B lab/recorded.py
rm -rf "$runs"
