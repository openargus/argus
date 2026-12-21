#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. security-review/regression-tests/lib.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-output-filter.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
# Only the compiler's pipe reads are substituted for fault injection.
make -s -C common -f Makefile -f - TEST_DIR="$tmp" filter-object <<'MAKE'
filter-object:
	$(CC) $(CFLAGS) -include ../security-review/regression-tests/fixtures/filter_read.h -c argus_code.c -o "$(TEST_DIR)/filter.o"
MAKE
run_sensor_fixture output_filter_lifetime "$tmp" "$tmp/filter.o"
