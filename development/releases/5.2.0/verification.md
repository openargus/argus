# Argus 5.2.0 verification

[Readiness](readiness.md) · [Findings](findings.md) · [Client handoff](client-handoff.md)

Append a numbered entry per review or test run. Include date, contributor,
commit and local changes, platform, build flags, commands, inputs, expected
behavior, observed results, skipped checks and related finding IDs. Reference
earlier entries when superseding them. Only credit results to the tested code.

## V001

**2026-12-21 · Codex · Static baseline review**

- Sensor branch `argus-5.2.0.rc`, HEAD `625875f3544474f922a16e61b7b0b4a27c1ac349`,
  [VERSION](../../../VERSION) `5.2.0.rc`. Comparison tag `v5.0.4` resolves to
  `93dd8296cb374a70a07e65537647c3fe17dc5889`.
- Reviewed on macOS arm64. Local configuration showed threads, nanosecond
  timestamps, debug and memory tracking enabled, SASL and TCP wrappers disabled.
  This describes the generated header only.
- Inspected `git status -sb`, `git rev-parse HEAD`, `git diff --stat`, source,
  test scripts, [CI](../../../.github/workflows/ci.yml) and
  [distribution rules](../../../Makefile.in). The working tree included 18
  modified tracked files and untracked event-output tests. The pending changes
  are outside the identified commit.
- Observed the parser, signal-mask and workflow differences in
  [001–005](findings.md). Reviewed flow reset, record transfer, retry copies
  and cleanup paths. The source archive list excludes `development/`.
- **Limitations** No sensor build, runtime tests, client decoding, benchmarks,
  archive build or CI run inspection in this review.

## V002

**2026-12-21 · Codex · Documentation checks**

On macOS arm64 at the V001 baseline with the new records, a local Python
check resolved relative Markdown links and anchors in `AGENTS.md` and the six
development files. All five finding IDs were unique and linked from the
dashboard. The script paths below existed and `sh -n` accepted the command
block. These checks cover the documentation only.

## V003

**2026-12-21 · OpenCode · Interface-status integration · `0b10a1b`**

- macOS arm64, default threaded nanosecond build with allocation tracking:
  `./configure`, `make -j4`, `sh security-review/regression-tests/run_all.sh`.
  All 34 scripts passed, including 20/20 concurrent replay iterations in the
  scratch ASan/UBSan build. An initial integration build caught an obsolete
  `ArgusStat` reference in the managed-interface path; this revision publishes
  the libpcap drop count through the RC's `ArgusTotalDrop` field.
- `bin/argus -X -l` listed 23 devices including `lo0` once. The
  [notification fixture](../../../tests/interface-status.c) checked the
  host inventory and synthetic address/link/deletion/reappearance messages.
  [Flow-cache replay](../../../security-review/regression-tests/test_flow_cache_limit.sh)
  checked fixed-length MARs, final STOP and absence of the cache supplement;
  [multi-source replay](../../../security-review/regression-tests/test_replay_batches.sh)
  retained the retiring sources' counts.
- A paced synthetic Ethernet/UDP replay with 128-byte capture data, one
  compressed program event per second, a regular file and a paused local
  socket produced byte-identical output after the reader resumed. Both
  outputs contained 1,034 unique flows, 1,034 packets, 76,516 bytes,
  nine intact events, nine status MARs and one final STOP; exit zero.
- Separately configured `--without-threads --without-nanoseconds`, rebuilt
  and passed `test_flow_cache_limit.sh` and `test_sensor_configuration.sh`.
  The standalone packet harness also built with the new interface module.
- No Linux or physical interface churn test, sustained soak, client
  qualification or release-wide performance run in this entry. The suite does
  not close the specific acceptance cases in [findings 001–005](findings.md).

## V004

**2026-12-21 · OpenCode · New sensor capability: interface-relative locality · `aacbb89`**

- Base `2507d13`, branch `feature/sensor-locality`. macOS arm64, default
  threaded/nanosecond build (`./configure && make -j6`). Run
  `sh security-review/regression-tests/test_locality.sh`; set `RA_BIN` and
  `RALABEL_BIN` to the client executables for the numeric interop check.
  The same test passed in a clean `--without-threads --without-nanoseconds`
  build, including the client round trip with record correction disabled.
- The [inventory fixture](../../../security-review/regression-tests/fixtures/locality.c)
  checks independent and grouped sources, per-family fallback, address removal,
  retained reports and deferred copies. The [replay fixture](../../../security-review/regression-tests/fixtures/locality.py)
  checks v5 bytes, reversed endpoints, IPv4/IPv6, ARP requests and replies,
  non-IP omission, sFlow/NetFlow imports, and `-X`. A live `lo0` capture of
  UDP from `127.0.0.1` to itself scored `0,0` despite a different configured IPv4
  fallback. A loopback sFlow listener with an explicit full-URI assignment
  scored the sampled inner endpoints `0,1`.
- Locality off, matched replay against `2507d13` with `-X -H 16 -e 99 -S 1
  -P 0 -M 0`: five non-ARP FARs were byte-identical. The compact ARP request
  changed only in the flow DSR and total record length (six to seven flow words).
  `test_interface_status.sh`, `test_replay_timing.sh`, `test_event_output.sh`,
  `test_sflow_exporter_registry.sh`, `test_prp_mac_v2.sh` and
  `test_flow_cache_limit.sh` also passed during development.
- ASan/UBSan locality tests passed using the CI exclusions
  (`-fno-sanitize=alignment`, `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1`).
  With alignment checks enabled the standalone inventory fixture passed, but
  Ethernet replay stopped in the existing `struct ip` access in
  `ArgusModeler.c:954`, before locality classification.
- Short timing comparison: 40,000 one-packet IPv4 UDP flows to distinct
  destinations, `-H 65536 -S 60`, stdout to `/dev/null`, five interleaved
  replays per configuration. Median elapsed: baseline 0.086 s, feature off
  0.088 s, on with one configured prefix 0.089 s. Not a sustained-load result.
- **Client follow-up:** default direction correction during `ralabel` rewrite
  produced misplaced IPv4 scores. The [handoff](client-handoff.md#endpoint-locality-client-release-action)
  includes exact expected values and reproduction. No clients were changed.
- **Pending:** independent Codex review, Linux, real interface renumbering,
  full regression/stress run on the combined RC and downstream qualification.

## V013

**2026-12-21 · Codex · Linux CI coverage and flow-table measurement · `1316f3a2f04e54a24d89869b9fd1bb6ee3a4c1ed`**

**Scope.** Local and upstream `argus-5.2.0.rc` resolved to the SHA above.
The public GitHub Actions runs API for `openargus/argus`, queried with
`head_sha` equal to that SHA, returned `total_count: 0`. This checkout contains
V001–V004 and findings 001–005. V013 uses the requested handoff number to avoid
reusing V005–V012; those records and the acceptance criteria for ARGUS-520-006
were not available. No result here is credited to 006 or a newer candidate.

**Builds.** Ubuntu 24.04.5 LTS, Linux 7.0.0-34-generic x86_64, AMD EPYC
(16 logical CPUs visible), GCC 13.3.0 (`13.3.0-6ubuntu2~24.04.2`), libpcap
1.10.4, zlib 1.3, Flex 2.6.4, Bison 3.8.2. For each variant extract a fresh
`git archive 1316f3a2` and run `CC=gcc CFLAGS='-O2 -g' ./configure` with the
options below, then `make -j4`. Only the tracked `.threads` marker was present;
all three generated headers enabled `ARGUSMEMDEBUG` and `ARGUS_NANOSECONDS`,
not `ARGUSDEBUG`. No local sensor changes. Test names below are scripts run
with `sh` from `security-review/regression-tests/` (paths relative to that directory).

| Configure options | Expected and observed Linux results |
| --- | --- |
| `--with-sasl` | Initially configure failed (`Could not find sasl2`). After staging the missing development packages, build passed with both `ARGUS_SASL` and `HAVE_TCP_WRAPPER` defined and threads enabled. `test_sasl_authentication.sh` and `test_tcp_wrappers.sh` both exited 0: valid login accepted, failed/incomplete login rejected, listener survived interruption; wrapper deny before initial MAR, allow, and Unix socket exemption passed. |
| `--without-threads` | Build passed; `ARGUS_THREADS` undefined. `test_sflow_exporter_registry.sh` passed offline and loopback cases. `test_replay_batches.sh` exited 1 at the file-limit assertion (below). |
| No additional options | Threaded build passed. `test_replay_batches.sh` failed at the same assertion. `test_sensor_configuration.sh` exited 1 in the C fixture: `0x10` was rejected rather than setting a 16-second interface scan interval. Later Python timeout/interval/MAR checks were not reached. |

For the optional build, use `apt-get download libsasl2-dev libsasl2-2 libwrap0-dev libwrap0`,
extract each deb with `dpkg-deb -x` to one staging root, and export
`CPATH=$stage/usr/include` and `LIBRARY_PATH=$stage/usr/lib/x86_64-linux-gnu`
for configure, make and fixture linking. SASL packages and installed mechanism
modules were `2.1.28+dfsg1-5ubuntu3.2`; wrappers `7.6.q-33`. Unlike hosted CI,
no packages were installed system-wide. Loopback/interface queries were allowed
for the reported host tests; the initial sandboxed threaded replay stopped at an
interface socket permission error and was not used as the host result.

**Replay discrepancy ([002](findings.md#argus-520-002)).** Both variants
passed the pending STOP fixture and the 8,209-flow file/pipe ordering checks.
With default `SIGXFSZ` disposition and an 8,193-byte file limit, Python saw
return code `-25` (SIGXFSZ) and empty stderr, not controlled exit 1. The script
stopped there: healthy-pipe drain, exact file prefix and subsequent subcases
were not verified. This is a failed Linux CI job, not a passing partial replay.

**Performance.** On the default optimized build, ran
`BENCH_MODE=create BENCH_WINDOWS=64 sh security-review/regression-tests/bench_flow_table.sh`.
The fixture maintained 32,768 resident flows in 65,536 buckets (mixed family,
75% IPv4); after warm-up, 64 windows × 1,048,576 insertions and as many hits.
Exit 0, identity/count assertions passed. Mean process CPU **332.85 ns/insert,
130.41 ns/hit**. GNU time for the whole script including fixture compilation:
41.35 s elapsed, 36.75 s user, 1.34 s system, 73,680 KiB max RSS (not sensor
RSS). Single run on a shared host, partly concurrent with other checks; not a
baseline comparison, packet throughput, drain-time measurement or soak result.

**Disposition.** [005](findings.md#argus-520-005) remains open for qualification:
one of the two Linux workflow jobs failed and no matching macOS run is linked.
[V003](#v003) and [V004](#v004) cover other revisions. No new macOS, full suite,
stress, sanitizer/corpus, microsecond build, `v5.0.4` comparison or packaging
checks in this focused run. Obtain the missing shared records, reconcile the
candidate, and rerun failed checks on the agreed SHA before consolidated review.

## Planned checks

Use a clean checkout of the chosen candidate. Run commands from its root.
Keep separate builds for the comparison tag and feature variants.

```sh
git rev-parse HEAD
git status --short
./configure
make -j4
sh security-review/regression-tests/test_sensor_configuration.sh
sh security-review/regression-tests/test_replay_batches.sh
sh security-review/regression-tests/run_all.sh
```

Add the missing [acceptance cases](findings.md) before claiming coverage.
Repeat relevant checks with `--without-threads` and `--without-nanoseconds`.
Use the [CI configurations](../../../.github/workflows/ci.yml) for optional
libraries and sanitizers. Follow the [regression guide](../../../security-review/regression-tests/README.md)
for stress and benchmark procedures and the [saved corpus guide](../../../security-review/fuzz/README.md)
for replay.

Compare equivalent configurations and identical captures on both versions.
Record the input, expected changes and unexplained differences. Use fresh
output files. Run `make dist` only in a disposable configured checkout because
it invokes `distclean`. Verify the unpacked archive builds and installs into a
staging destination.
