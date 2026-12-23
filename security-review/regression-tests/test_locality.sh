#!/bin/sh
# Interface assignment refresh, v5 bytes, replay and optional client round trip.
set -eu
cd "$(dirname "$0")/../.."
. security-review/regression-tests/lib.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-locality.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
run_sensor_fixture locality "$tmp"
python3 security-review/regression-tests/fixtures/locality.py "$tmp"
