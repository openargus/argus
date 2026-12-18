#!/bin/sh
# Exercise the configured listener against private libwrap policy tables.
set -eu
cd "$(dirname "$0")/../.."
. security-review/regression-tests/lib.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-wrappers-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
export ARGUS_TEST_POLICY_DIR="$tmp"
run_sensor_fixture tcp_wrappers "$tmp"
