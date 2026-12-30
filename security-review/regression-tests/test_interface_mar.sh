#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-ifmar.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
make -C argus -f Makefile -f ../tests/interface-mar.mk fixture_dir="$tmp" interface-mar-fixture
touch "$tmp/off.conf"
echo 'ARGUS_MAR_INTERFACE_INTERVAL=0.5' > "$tmp/status.conf"
echo 'ARGUS_MAR_INTERFACE_REPORTING=yes' > "$tmp/transitions.conf"
cat "$tmp/transitions.conf" "$tmp/status.conf" > "$tmp/both.conf"
echo 'ARGUS_GENERATE_LOCALITY=yes' >> "$tmp/both.conf"
"$tmp/fixture" "$tmp/off.argus" "$tmp/ordered-off.argus" "$tmp/off.conf" 0 0
"$tmp/fixture" "$tmp/status.argus" "$tmp/ordered-status.argus" "$tmp/status.conf" 1 0
"$tmp/fixture" "$tmp/transitions.argus" "$tmp/ordered-transitions.argus" "$tmp/transitions.conf" 0 1
"$tmp/fixture" "${1:-$tmp/observations.argus}" "${2:-$tmp/ordered.argus}" "$tmp/both.conf" 1 1
echo 'PASS: independent status/transition settings, timed MAR/FAR ordering, unsplit flows and multipart shutdown'
