#!/bin/sh
# Best-effort stress/race regression test for F-37, F-43, and F-46.
#
# F-37: DLT_LINUX_SLL ("Linux cooked capture") packet-dispatch bounds bugs
#   in ArgusSllPacket().
# F-43: a single process-wide global scratch buffer (ArgusSllPkt) used by
#   ArgusSllPacket() to synthesize a fake Ethernet header, written by every
#   concurrent SLL-capturing source's own capture thread with no
#   synchronization -- an unsynchronized data race across threads.
# F-46: the global allocation-tracking mutex (memory.lock, common/argus_util.c)
#   was never pthread_mutex_init()'d, so ArgusMalloc/ArgusCalloc/ArgusFree's
#   locking around a shared allocation-tracking list provided no actual
#   mutual exclusion -- corrupting that list, and from there the heap
#   allocator's own metadata, across concurrent per-source threads.
#
# F-37 concerns the bounds of each individual capture. These fixtures
# exercise SLL dispatch without checking every boundary. F-43 and F-46
# depend on thread scheduling. This test detects crashes and sanitizer
# diagnostics; it cannot rule out races or establish record completeness.
#
# This script builds a scratch, ASan/UBSan-instrumented copy of the real
# multi-threaded bin/argus (NOT the fuzz_process_packet harness, which has
# no real pthread concurrency) in a temp directory, then runs it against
# every DLT_LINUX_SLL pcap fixture in this directory simultaneously (as
# "-r file1 file2 ... fileN", which argus opens as independent concurrent
# per-source capture threads) for several iterations, checking each run's
# output for any ASan/UBSan error report. Set RUN_NETFLOW_REGRESSION=1,
# RUN_ERF_REGRESSION=1, or RUN_SFLOW_EXPORTER_REGRESSION=1 to also run the
# corresponding targeted suite against that instrumented binary.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib.sh"

REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

REGRESSION_FAIL_MARKER="$(mktemp -t argus_regress_stress.XXXXXX)"
trap 'rm -f "$REGRESSION_FAIL_MARKER"' EXIT

ITERATIONS="${STRESS_ITERATIONS:-20}"

SLL_FIXTURES="$SCRIPT_DIR/fixtures/babel.pcap \
$SCRIPT_DIR/fixtures/bgp-infinite-loop.pcap \
$SCRIPT_DIR/fixtures/forces1.pcap \
$SCRIPT_DIR/fixtures/icmp-cksum-oobr-1.pcap \
$SCRIPT_DIR/fixtures/isis-infinite-loop.pcap \
$SCRIPT_DIR/fixtures/ldp-infinite-loop.pcap \
$SCRIPT_DIR/fixtures/lsp-ping-timestamp.pcap \
$SCRIPT_DIR/fixtures/mptcp-aa-echo.pcap"

for f in $SLL_FIXTURES; do
   if [ ! -f "$f" ]; then
      echo "error: fixture $f not found" >&2
      exit 2
   fi
done

BUILD_DIR="$(mktemp -d -t argus_regress_stress_build.XXXXXX)"
trap 'rm -f "$REGRESSION_FAIL_MARKER"; rm -rf "$BUILD_DIR"' EXIT

echo "Building scratch ASan/UBSan bin/argus in $BUILD_DIR (this takes a few seconds)..."
cp -R "$REPO_ROOT/." "$BUILD_DIR/src" 2>/dev/null
cd "$BUILD_DIR/src"
make distclean >/dev/null 2>&1

if ! CC=clang \
   CFLAGS="-fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all -g -O1" \
   LDFLAGS="-fsanitize=address,undefined" \
   ./configure >"$BUILD_DIR/configure.log" 2>&1; then
   echo "error: ASan configure failed" >&2
   cat "$BUILD_DIR/configure.log" >&2
   exit 2
fi

for feature in ARGUS_THREADS ARGUSMEMDEBUG; do
   if ! grep -Eq "^#define $feature([[:space:]]|$)" include/argus_config.h; then
      echo "error: SLL stress test requires $feature" >&2
      exit 2
   fi
done
echo "Confirmed thread support and allocation tracking in the stress build."

if ! make -j4 >"$BUILD_DIR/build.log" 2>&1; then
   echo "error: ASan build failed" >&2
   cat "$BUILD_DIR/build.log" >&2
   exit 2
fi

ASAN_ARGUS="$BUILD_DIR/src/bin/argus"
if [ ! -x "$ASAN_ARGUS" ]; then
   echo "error: expected ASan binary not found at $ASAN_ARGUS" >&2
   exit 2
fi

if [ "${RUN_NETFLOW_REGRESSION:-0}" = "1" ]; then
   echo "Running NetFlow datagram-bounds regression under ASan/UBSan..."
   if ! ARGUS_BIN="$ASAN_ARGUS" sh "$SCRIPT_DIR/test_netflow_datagram_bounds.sh"; then
      fail "NetFlow datagram-bounds regression failed under ASan/UBSan"
   fi
fi

if [ "${RUN_ERF_REGRESSION:-0}" = "1" ]; then
   echo "Running ERF/DAG bounds regression under ASan/UBSan..."
   if ! ARGUS_BIN="$ASAN_ARGUS" sh "$SCRIPT_DIR/test_erf_dag_bounds.sh"; then
      fail "ERF/DAG bounds regression failed under ASan/UBSan"
   fi
fi

if [ "${RUN_SFLOW_EXPORTER_REGRESSION:-0}" = "1" ]; then
   echo "Running sFlow exporter-registry regression under ASan/UBSan..."
   if ! ARGUS_BIN="$ASAN_ARGUS" sh "$SCRIPT_DIR/test_sflow_exporter_registry.sh"; then
      fail "sFlow exporter-registry regression failed under ASan/UBSan"
   fi
fi

echo "Running $ITERATIONS iterations of an $(echo $SLL_FIXTURES | wc -w | tr -d ' ')-source concurrent SLL playback..."

# Exercise monitor ID expansion under LeakSanitizer without loading /etc/argus.conf.
echo 'ARGUS_MONITOR_ID=`hostname`' >"$BUILD_DIR/stress.conf" || exit 2
crash_count=0
for i in $(seq 1 "$ITERATIONS"); do
   OUT="$(mktemp -t argus_regress_stress_out.XXXXXX)"
   LOG="$(mktemp -t argus_regress_stress_log.XXXXXX)"

   HOME=/tmp "$ASAN_ARGUS" -F "$BUILD_DIR/stress.conf" -r $SLL_FIXTURES -w "$OUT" -P 0 -D 0 >"$LOG" 2>&1
   RC=$?

   if [ "$RC" -ne 0 ] || grep -qE "ERROR: AddressSanitizer|ERROR: UndefinedBehaviorSanitizer|runtime error:|SUMMARY: (Address|Undefined)Sanitizer" "$LOG"; then
      crash_count=$((crash_count + 1))
      echo "  iteration $i: FAILURE (exit $RC) -- log saved at $LOG"
      cat "$LOG"
   else
      rm -f "$LOG"
   fi
   rm -f "$OUT"
done

if [ "$crash_count" -gt 0 ]; then
   fail "$crash_count/$ITERATIONS iterations crashed or reported an ASan/UBSan error -- possible F-37/F-43/F-46 regression"
else
   pass "$ITERATIONS/$ITERATIONS iterations completed cleanly, no ASan/UBSan errors (best-effort race check -- see this script's header comment)"
fi

if [ -s "$REGRESSION_FAIL_MARKER" ]; then
   exit 1
fi
exit 0
