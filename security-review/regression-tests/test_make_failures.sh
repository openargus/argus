#!/bin/sh
# F-49: a failed recursive build or install must stop before the next directory.
set -eu
cd "$(dirname "$0")/../.."
root=$PWD
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-make.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/first" "$tmp/second"
cat >"$tmp/first/Makefile" <<'MAKE'
all install:
	@touch attempted
	@false
MAKE
cat >"$tmp/second/Makefile" <<'MAKE'
all install:
	@touch attempted
MAKE

# Run the configured top-level recipes with disposable subdirectories. Stub
# the recursive installdirs prerequisite and stage everything under the scratch dir.
(
   cd "$tmp"
   echo 'installdirs:' >Makefile
   for target in all install; do
      rm -f first/attempted second/attempted
      if make -s -f "$root/Makefile" "$target" DIRS="first second" DESTDIR="$PWD/stage" >log 2>&1 ||
         [ ! -f first/attempted ] || [ -e second/attempted ]; then
         cat log >&2
         echo "FAIL: make $target did not stop at the first failed sub-make" >&2
         exit 1
      fi
      echo "PASS: make $target propagates a sub-make failure and stops"
   done
)
