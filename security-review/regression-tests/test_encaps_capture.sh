#!/bin/sh
# F-41: verify capture-buffer ownership through the output and retry paths.
set -eu
cd "$(dirname "$0")/../.."
. security-review/regression-tests/lib.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-encaps.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
run_sensor_fixture encaps_capture "$tmp"
