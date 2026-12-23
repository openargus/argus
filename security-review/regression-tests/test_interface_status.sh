#!/bin/sh
# Check native inventory and notifications without changing host interfaces.
set -eu
case "$(uname -s)" in
    Darwin|Linux) ;;
    *) echo "SKIP: no native interface notification fixture for this platform"; exit 0 ;;
esac
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-ifstatus.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
${CC:-cc} ${CPPFLAGS:-} -Iargus tests/interface-status.c argus/ArgusInterfaceStatus.c -o "$tmp/check"
"$tmp/check"
