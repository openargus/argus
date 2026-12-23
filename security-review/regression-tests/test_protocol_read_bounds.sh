#!/bin/sh
# Link the boundary checks against the configured sensor objects. Use the same
# compiler/link flags as the daemon (including sanitizer and optional libraries).
set -eu
cd "$(dirname "$0")/../.."
. security-review/regression-tests/lib.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-bounds-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
run_sensor_fixture protocol_read_bounds "$tmp"
