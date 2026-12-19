#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. security-review/regression-tests/lib.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-fragment-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
run_sensor_fixture ipv4_fragment_ranges "$tmp"
