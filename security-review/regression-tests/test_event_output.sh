#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. security-review/regression-tests/lib.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-event.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
run_sensor_fixture event_output "$tmp"
