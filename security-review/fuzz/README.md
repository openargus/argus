# security-review/fuzz

Fuzzing harness and regression corpus from the 2026-09-02 security review.
The saved inputs exercise packet processing. They have no per-finding mapping.
See the [fix and evidence index](../EVIDENCE.md) for the available source
references and separate sensor tests.

## Contents

- `fuzz_process_packet.c` — a standalone harness that calls
  `ArgusProcessPacket()` directly on a raw packet buffer, without needing a
  live capture interface or PCAP file. Both build modes use ASan and UBSan
  with alignment checks disabled and stop on detected errors. MAC output is
  enabled in the harness so PRP-1 seeds also execute MAC-v2 accounting.
- `build.sh` — builds the harness against the real sensor object files.
  Requires `./configure` to have already been run (needs
  `include/argus_config.h`). Two modes:
  - `build.sh` (default) — AFL++-instrumented build, for running new fuzzing
    campaigns (`afl-fuzz`) if you have `afl-clang-fast` installed.
  - `build.sh plain` — plain clang build, no AFL instrumentation. This is
    what CI uses to replay saved inputs quickly.
- `corpus/` — a small set of hand-crafted, valid and boundary-oriented protocol packets (ARP,
  ICMP, TCP SYN, UDP/DNS, GRE, IPv6, NetFlow v9, VLAN, PRP-1 RCT variants,
  IP fragment, etc.)
  used both as an initial AFL seed corpus and as a basic smoke-test set.
  `prp_valid.bin`, `prp_vlan_fcs.bin`, `prp_malformed_rct.bin`,
  `prp_truncated_rct.bin`, and `prp_ambiguous_rct.bin` specifically exercise
  PRP-1 normal, VLAN/FCS, malformed, truncated, and dual-framing paths.
- `crashes/` — a handful of specific hand-minimized reproducers for early
  findings, kept for readability/documentation purposes.
- `regression-corpus/` — the deduplicated, accumulated set of every unique
  crashing input saved across every AFL campaign run during the review
  (spanning multiple pre-fix/post-fix snapshots). CI replays it on the
  branches and pull requests selected by [the workflow](../../.github/workflows/ci.yml).

## Running locally

```sh
./configure
sh security-review/fuzz/build.sh plain
failed=0
for f in security-review/fuzz/corpus/* \
         security-review/fuzz/crashes/* \
         security-review/fuzz/regression-corpus/*; do
  ./security-review/fuzz/fuzz_process_packet "$f" || { echo "FAILED: $f"; failed=1; }
done
test "$failed" -eq 0
```

## Running a new AFL campaign

```sh
./configure
sh security-review/fuzz/build.sh          # afl-clang-fast build
afl-fuzz -i security-review/fuzz/corpus -o /tmp/afl-out \
  -- security-review/fuzz/fuzz_process_packet @@
```

Any new crashes found should be minimized (`afl-tmin`), triaged, fixed
upstream in the sensor code, and — once confirmed to reproduce the bug
pre-fix and not reproduce post-fix — added to `regression-corpus/` so CI
guards against a regression going forward.
