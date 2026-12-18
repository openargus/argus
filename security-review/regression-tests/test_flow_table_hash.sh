#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. security-review/regression-tests/lib.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-flow-hash.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
run_sensor_fixture flow_table_hash "$tmp"
first=$("$tmp/check" --startup-hash)
second=$("$tmp/check" --startup-hash)
[ "$first" != "$second" ] || { echo 'FAIL: independent sensors used the same table hash'; exit 1; }
echo 'PASS: independent sensor starts hash the same key differently'
