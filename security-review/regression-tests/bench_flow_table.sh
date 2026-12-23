#!/bin/sh
# Optional steady-state benchmark against the configured daemon objects. Use
# the same optimized build flags for both revisions. Each CSV row is one
# window: window number, new flows, total insert CPU ns, total hit CPU ns.
# BENCH_WINDOWS=60 BENCH_MODE=create sh security-review/regression-tests/bench_flow_table.sh
# table: build key + miss + insert, reusing storage. create: also allocate and
# initialize the real flow and enqueue it. Expiry and generation of synthetic
# tuples are outside the timers. One initial window is discarded.
# 32,768 resident flows; BENCH_BUCKETS defaults to 65,536.
set -eu
cd "$(dirname "$0")/../.."
. security-review/regression-tests/lib.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-flow-churn.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
run_sensor_fixture flow_table_churn "$tmp"
