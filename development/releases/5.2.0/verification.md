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

## V005

**2026-12-21 · Codex · Independent candidate review · `1316f3a`**

Clean `git archive` exports of `1316f3a2f04e54a24d89869b9fd1bb6ee3a4c1ed`,
macOS arm64, Darwin 27.3.0, Apple clang 21.0.0. Only `.threads` of the four
build markers was tracked. Both builds defined `ARGUSMEMDEBUG`. In separate
directories run the following, using the alternate flags only in the second.

```sh
export CFLAGS="-O2 -g"
./configure
# Alternate: ./configure --without-threads --without-nanoseconds
make -j4
export RA_BIN=$(command -v ra) RALABEL_BIN=$(command -v ralabel)
# Alternate: export SKIP_STRESS_TEST=1
sh security-review/regression-tests/run_all.sh
```

| Build | Passed | Failed scripts |
| --- | --- | --- |
| Threads, nanoseconds | 33/35 including 20/20 scratch sanitizer stress iterations | `test_replay_batches.sh`, `test_sensor_configuration.sh` |
| No threads, microseconds | 32/34, stress omitted | Same two |

These are complete reruns with interface and loopback access. Discarded
sandbox runs denied socket operations. The registry script retried empty
port selections indefinitely and required termination. The datagram script
printed a live PASS despite sender permission errors. Check sender exit status
and bound port-selection retries before relying on restricted runners.

### Findings 001–005

Both builds gave the results below. Each failing script stops early. To
reproduce the independent probes, reuse `keyed_flows` and its setup from
[batch replay](../../../security-review/regression-tests/test_replay_batches.sh)
and `run` from [sensor configuration](../../../security-review/regression-tests/test_sensor_configuration.sh)
in isolation. Evaluate each input separately so one failure cannot hide another.

- **001** Four packets, two ports, forward and reverse. `VLAN`, `LAYER_2` and
  `LOCAL_MPLS` alone each logged zero-length keys and emitted zero FARs.
  Prefixing `CLASSIC_5_TUPLE+` yielded two flows, ports 12000 and 12001,
  one packet each way, respectively 46, 42 and 46 bytes per direction.
  Both explicit matrix keys grouped the plain frames into one flow with
  two packets and 84 bytes each way.
- **002** The 8,209-flow file/pipe comparison passed. With `RLIMIT_FSIZE`
  8193 and default `SIGXFSZ`, subprocess status was -25 instead of 1.
  The prefix equality and healthy pipe checks were not reached. Separate
  replay of the Python blocks excluding the file-limit and modifier cases
  passed eight-source totals through one STOP, raw ERF, follow mode and
  optional TCP history. These checks do not change the script failures.
- **003** Each of IP, TCP, ICMP, IGMP, FRAG, ARP and OTHER accepted 65533
  and rejected both 65534 and 65535. The documented 65534 must work.
  TCP fallow correctly stopped at 65533. The cache fixture independently
  passed final-queue clamping and expiration.
- **004** The C fixture stopped at `0x10`. Individual scan interval probes
  rejected `0x10`, `0x10junk` and `999999999999999999999` and accepted
  `010`, `10` and `08`. The parser uses decimal conversion. Recheck effective
  values and clamping in the fixture after restoring base detection.
- **005** GitHub Actions queries for the exact SHA returned zero `push` and
  zero `pull_request` runs. The workflow targets `main`. Linux remains open.

### Resource use, portability and packaging

The cache fixture confirmed shared admission limits, continued updates,
slot reuse, pool retention of 20,000 records after a burst and absence of
the cache supplement. Interface inventory and synthetic notifications,
events, signal shutdown, exporter isolation and PRP fixtures passed.

- Fresh clang build with `CFLAGS="-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=all"`.
  Run `test_{locality,flow_cache_limit,event_output,replay_timing,prp_mac_v2}.sh`
  individually with `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1` and
  `UBSAN_OPTIONS=halt_on_error=1`. All five passed. No claim about leak
  detection, alignment (see V004), full sanitizer coverage or saved corpus.
- `./configure --with-sasl=/usr` with the optimized flags, `make -j4` and
  `test_sasl_authentication.sh` passed with SASL enabled. macOS logged
  auxiliary plugin errors. The fixture uses a test verifier. Default builds
  tested operation without libwrap. No enabled libwrap build or real
  interface renumbering, long soak or repeated paced slow-client run.
- In a disposable export run `./configure && make dist`. Unpack
  `argus-5.2.0.rc.tar.gz` into a fresh directory, run `./configure && make -j4`
  and `make install DESTDIR="$stage"`. The staged `usr/local/sbin/argus`
  replayed `fixtures/babel.pcap` from the regression tree with `-X -r` and
  a fresh `-w` file (1,840 bytes). This was an RC smoke test. Reconcile
  `VERSION` (5.2.0.rc) and the 2026-12-04 release notes heading at sign-off.

### Locality and v5 comparison

[Locality](../../../argus/ArgusLocality.c) filters by input group, address
family and capture/import usage. Report generation swaps reversed endpoints
before scoring. The inventory and copy fixture passed in both modes. The
[handoff recipe](client-handoff.md#endpoint-locality-client-release-action)
passed with correction disabled. Default label rewriting misplaced scores
for both IPv4 and IPv6 on this host. Client qualification remains separate.

Use the generated `locality.pcap` with `-X -H 16 -e 99 -S 1 -P 0 -M 0`,
locality off. Both candidate builds emitted seven FARs and one final STOP.
MAR totals were seven packets and 332 bytes. The first two reports had
opposite directional counts and the same context creation time (100 s).
Against threaded `2507d13` only the compact ARP request flow DSR differed
among FAR fields (six to seven words). Against `v5.0.4` the six common rows
matched the V006 reader fields. The old stream lacked the Ethernet IPv6
UDP row and final STOP despite matching MAR packet and byte totals. This
fixture does not exercise raw DLT_IPV6.

## V006

**2026-12-21 · Codex · Matched replay and performance · [006](findings.md#argus-520-006)**

Use V005 optimized threaded builds of `v5.0.4` (`93dd829`), pre-locality
`2507d13` and `1316f3a`. Generate `bench.pcap` with Python 3 in a fresh
directory. SHA-256 is `8f598d8a8af69957521b1d154e6cc842e162b197440530a33d8527b38fb4a458`.

```python
import struct

frame = bytes.fromhex("02000000000202000000000108004500001c0001000040110000c0000201c6336402")
with open("bench.pcap", "xb") as capture:
    capture.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for i in range(500000):
        capture.write(struct.pack("<IIII", 1000, i, 42, 42))
        capture.write(frame + struct.pack("!4H", 12000 + i % 40000, 9000, 8, 0))
```

```sh
"$sensor" -X -H 65536 -e 99 -P 0 -S 60 -M 0 -r bench.pcap -w "$fresh"
ra -F /dev/null -n -r "$fresh" -c , -s srcid,stime,ltime,proto,saddr,sport,daddr,dport,spkts,dpkts,sbytes,dbytes | LC_ALL=C sort
```

Sorted `ra` 5.0.4 output matched across all three threaded builds. Direct
v5 checks including the alternate candidate build found 40,000 distinct keys.
Ports 12000–31999 had 13 packets each and 32000–51999 had 12, all 42 bytes.
First and last times matched the packet index in microseconds after second
1000, accounting for each build's time units. MARs summed to 500,000 packets
and 21,000,000 bytes in each stream. Both candidate modes and `2507d13`
ended with one STOP. The old stream ended with a status MAR.

For timing use `-w -` redirected to `/dev/null`. Reverse build order each
round, discard one warm-up per build and take the median of five measured
rounds per metric. Measure elapsed time
with `time.monotonic()` around spawn through `os.wait4`, sum user and
system CPU and convert Darwin `ru_maxrss` bytes to MiB.

| Revision | Wall ms | CPU ms | Peak RSS MiB |
| --- | ---: | ---: | ---: |
| `v5.0.4` | 6682.6 | 6491.0 | 177.7 |
| `2507d13` | 212.0 | 208.0 | 157.0 |
| `1316f3a` | 239.1 | 234.5 | 182.0 |

An alternating two-build repeat (one warm-up, 11 measured rounds) gave
212.5 vs 238.2 ms, 209.1 vs 233.8 ms CPU and 157.0 vs 183.2 MiB for
`2507d13` vs `1316f3a` with locality disabled. Throughput fell from 2.35
to 2.10 million packets/s. In a separate `-r -` run, flush the same bytes
to stdin, time close through process exit (same round counts). Medians were
58.9 vs 60.7 ms. This includes residual input processing and shutdown.

Run `BENCH_MODE=create BENCH_WINDOWS=8 sh security-review/regression-tests/bench_flow_table.sh`
three times each with defaults. Median of the three reported means for
8,388,608 operations of each kind was 172.56 vs 202.68 ns/insert and
106.85 vs 114.07 ns/hit. The host was shared. Flow and queued record
structure sizes rose from 2000 to 2008 and 1556 to 1576 bytes respectively
on this ABI. These sizes alone do not explain the RSS delta. Repeat under
controlled load before attributing a cause or extrapolating to deployment.

## V007

**2026-12-21 · Codex · Corrected sensor on `1316f3a` · findings 001–005**

The implementation is local. Identify the tested changes with
`git diff --binary 1316f3a -- argus common include | shasum -a 256`
(`ef9ef44c3e4c7b271ea9aebfd0b481f30e43f32fd5a3238548aa7ca8b4465628`).
Use clean exports of the base with those changes and the updated regression
fixtures. Repeat V005 on macOS arm64 with the same compiler, flags and
explicit `RA_BIN` and `RALABEL_BIN`. Check generated thread and timestamp
defines. These results apply to this source snapshot.

| Configuration | Checks | Result |
| --- | --- | --- |
| Threaded nanoseconds | `run_all.sh` with local loopback access | 35/35 including 20/20 scratch sanitizer stress iterations |
| `--without-threads --without-nanoseconds` | `SKIP_STRESS_TEST=1`, same runner | 34/34 |
| `--without-threads` alone and `--without-nanoseconds` alone | Replay batches, sensor configuration, flow cache limit, locality | 4/4 in each |
| V005 ASan/UBSan flags and environment | Same four tests, then `sh security-review/fuzz/build.sh plain` and the CI saved-input loop | 4/4 and 735/735 inputs. Alignment and leak checks excluded |
| `--with-sasl=/usr` | `test_sasl_authentication.sh` | Both checks passed with the test verifier. System auxiliary plugin warnings remain |

- **001** [Batch replay](../../../security-review/regression-tests/test_replay_batches.sh)
  compared implicit and explicit classic keys for VLAN, LAYER_2, both MPLS
  forms and VLAN+LAYER_2. Each preserved two distinct bidirectional flows.
  Both matrix keys grouped the ports with and without a preceding VLAN term.
- **002** The same test set the default file-size signal disposition. The
  limited file contained exactly the first 8,193 bytes, the healthy pipe
  carried all 8,209 flows once plus final STOP and the process returned 1.
- **003–004** [Configuration](../../../security-review/regression-tests/test_sensor_configuration.sh)
  accepted 65534 for all seven ordinary protocols, rejected 65535, and kept
  the fallow ceiling at 65533. The [queue fixture](../../../security-review/regression-tests/fixtures/flow_cache_limit.c)
  retained the flow at 65533 and expired it at 65534, including a clamped
  internal value of 65535. Scan interval `0x10`, `010` and `10` produced
  16, 8 and 10. Range, syntax and overflow checks passed.
- **005** The local [workflow](../../../.github/workflows/ci.yml) now covers
  the RC branch, both runner operating systems and both non-threaded time
  precisions on Linux. YAML parsed locally. No hosted run is claimed. The
  installed Ubuntu VM could not start because the virtualization license
  expired. Linux with enabled TCP wrappers remains outstanding.
- The live sFlow tests now propagate sender failures and allocate two
  distinct local ports together. Both passed with loopback access and
  exited 1 when socket operations were denied, without hanging.
- Rebuilt the workspace with its existing debug configuration using
  `make clean && make -j4`. The four targeted scripts passed there too.
- Repeated V006 for the first two builds. Both emitted 40,000 distinct keys,
  exact per-port counts and timestamps, 500,000 packets, 21,000,000 bytes
  and a single final STOP. Both sorted reader outputs matched V006 byte
  for byte (SHA-256 `334bc70e8e1fb529f7fba82d64b29af334c24514169485e8ea6b6efd72c7451b`).

## V008

**2026-12-21 · Codex · Flow allocation and replay · finding 006**

Same local implementation and host as V007. With `ARGUSMEMDEBUG`,
`ArgusAllocFlow(0)` requests the live flow size plus the allocation header.
Measured with `posix_memalign(&p, 64, bytes)` and Darwin `malloc_size(p)`
in a probe built against each tree's configured headers. Only the immediate
return address was ever stored. Keeping one frame slot removes 16 unused
bytes. The queued record allocation stayed in the 1,792-byte size class.

| Revision | Flow + header bytes | Allocated bytes | Wall ms | CPU ms | Peak MiB | Close to exit ms | Insert ns | Hit ns |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2507d13` | 2000 + 48 | 2048 | 208.8 | 204.5 | 157.0 | 60.3 | 166.97 | 103.98 |
| `1316f3a` | 2008 + 48 | 2560 | 233.7 | 233.0 | 183.2 | 62.4 | 195.75 | 108.54 |
| V007 | 2008 + 32 | 2048 | 195.3 | 191.6 | 157.0 | 59.5 | 165.06 | 97.49 |

Repeat the V006 replay and stdin close measurements for all three builds
in alternating order, one warm-up and 11 measured rounds each. Use the
median of three V006 create-mode benchmark runs per build. At 40,000 live
flows the 512-byte allocation difference accounts for 19.5 MiB before
allocator overhead. The full RSS difference was 26.1 MiB. The measured
regression cleared on this host. The runs shared the machine, and allocator
size classes and timing can differ on Linux. Do not infer deployment rates.

## V009

**2026-12-21 · Codex · RC packaging and paced output · V007 source**

On the same host, in a disposable tree run `./configure && make dist`.
The tested `argus-5.2.0.rc.tar.gz` had SHA-256
`f534e6e049100fa057116d7908742b60f9869f5fa1f0a4e6f1e082861213246c`.
This identifies one build. Archive metadata may vary. Extract the archive,
run `./configure && make -j4`, then `make install DESTDIR="$stage"` and
`make install-doc DESTDIR="$stage"` with a fresh absolute staging directory.
Checked changed distribution files against the working tree. The staged
sensor replayed the regression fixture `babel.pcap` with `-X -r` and a fresh
`-w` file (1,840 bytes). Manuals and release notes were installed.
`mandoc -T lint` reported existing formatting warnings and no errors.

From the repository, use the staged executable with the optional
[paced fixture](../../../security-review/regression-tests/fixtures/paced_output.py).

```sh
ARGUS_BIN="$stage/usr/local/sbin/argus" python3 security-review/regression-tests/fixtures/paced_output.py
```

The reader paused for five seconds at the start of a three-minute replay.
The file and local socket matched byte for byte. All 36,000 ports occurred
once, the MARs totaled 36,000 packets and 1,512,000 bytes, all 179 events
decompressed to the expected input, and a single STOP ended the stream.
A separate optimized run matched both streams and the same totals. These
bounded tests leave real interface turnover and a long live soak open.
The RC keeps its existing version until the final release decision.

## V010

**2026-12-21 · Codex · Committed sensor on macOS · findings 001–005**

`13ead87` contains the V007 corrections. The SHA-256 of
`git diff --binary 1316f3a 13ead87 -- argus common include` matches V007.
The next commit, `a7acf86b9db7f12b827b44fb5a7bbc8df9fed4cb`, keeps expanded
monitor IDs in the parser's local buffer through conversion and updates the
configuration, concurrent replay and output filter fixtures.

Checked the saved macOS build and test logs against their source trees.
The decompressed Git archive matched `git archive a7acf86` byte for byte.
All 1,023 tracked files in each build matched the export. Both used
Apple clang 21 on Darwin 27.3.0 arm64 with allocation tracking. In separate
exports use `make -j4` after configuration, set the V005 reader variables
and run `sh security-review/regression-tests/run_all.sh`.

| Configuration | Saved result |
| --- | --- |
| `touch .memory && ./configure`, threaded nanoseconds | 35/35 scripts, including 20/20 eight-source stress iterations |
| `CFLAGS="-O2 -g" ./configure --without-threads --without-nanoseconds` | 34/34 scripts with `SKIP_STRESS_TEST=1` |

Both passed the V007 acceptance cases for 001–004, the expanded hostname
check in the initial MAR and the partial filter read test. The stress build
used ASan/UBSan. These results do not establish leak detection or cover
enabled SASL, libwrap or hosted CI. Remaining Linux checks were skipped
at the maintainer's request. Findings 005 and 006 remain open.

## V011

**2026-12-21 · Codex · Raw IPv6 replay and client interpretation · `a7acf86`**

Used the V010 host and fresh exports with the local
[batch replay script](../../../security-review/regression-tests/test_replay_batches.sh)
(SHA-256 `4ecb3bc2b69519c7ab3568d852d625743c0b55239b5b0343838dd57b841abeaa`).
Sensor sources were unchanged. Set `CC=clang` and `CFLAGS="-O2 -g"`, then
repeat V005 for all four combinations of default or `--without-threads`
and default or `--without-nanoseconds`. Run the following after each build
with the V005 reader variables.

```sh
for name in replay_batches sensor_configuration locality flow_cache_limit output_filter_lifetime
do
    sh "security-review/regression-tests/test_$name.sh" || exit 1
done
```

All five passed in each combination and again with the V005 ASan/UBSan
flags and exclusions. The separate `test_interface_status.sh` could not open
the notification monitor inside the sandbox. It passed with monitor access
using native inventory and synthetic changes. No host interfaces changed.

Reran `sh security-review/regression-tests/run_all.sh` with the new test,
monitor access and local loopback. Threaded nanoseconds passed 35/35
including 20/20 stress iterations. Non-threaded microseconds passed 34/34
with `SKIP_STRESS_TEST=1`. Both runs included the optional numeric reader
and labeler round trip.

- **Raw IPv6** The new `DLT_IPV6` case writes a 226-byte pcap with link
  type 229 and three UDP packets. It assigns `2001:db8:1::10/64` to the
  replay path. The single FAR reported `2001:db8:1::99` port 12000 to
  `2001:db8:1::10` port 9000 with 2 packets / 100 bytes forward, 1 packet /
  54 bytes reverse and locality `1,0`. Status and STOP MARs totaled
  3 packets, 154 bytes, one new flow and zero drops. One STOP came last.
  For a reader check, save `data` from the raw IPv6 block before the next
  replay. With the staged sensor, `ra` 5.0.4 confirmed the tuple and metrics using
  `-F /dev/null -n -r "$stream" -c , -s proto,saddr,sport,daddr,dport,spkts,dpkts,sbytes,dbytes,sloc,dloc`.
- **Client caveat** Repeated the [handoff procedure](client-handoff.md#endpoint-locality-client-release-action)
  with `ra` and `ralabel` 5.0.4. Direct numeric display and the rewrite
  with correction disabled preserved the scores. Default correction
  reproduced the V005 IPv4 and IPv6 swaps even with overwrite disabled.
  Updated the release notes, configuration guide and manual. Full client
  qualification follows the sensor release.

## V012

**2026-12-21 · Codex · Staged RC and matched replay · `a7acf86` · finding 006**

Repeated the V009 distribution build, staged installation and `babel.pcap`
replay on the V010 host, first from the clean export and then with the
three V011 documentation changes. Both produced 1,840-byte smoke outputs
and passed the V011 script with `ARGUS_BIN` pointing at the installed
sensor. This selects the replay cases only. The build-tree runs also
exercise the C output drain fixture.

| `argus-5.2.0.rc.tar.gz` build | SHA-256 |
| --- | --- |
| Clean `a7acf86` | `735755a77a15632da4c5883927cadc14506cc9f9fdf93b6a3e9f6c065e679ee7` |
| Same sensor with documentation updates | `90a285efccdd5545ecb178586fc898bdbcef4359cab856eeb5c375e3aa1338f3` |

Compared all 202 regular file paths and contents in the archives. Only
`RELEASE_NOTES.md`, `docs/configuration.md` and `man/man5/argus.conf.5`
differed. Verified the updated staged notes and manual. `mandoc -T lint`
reported the same 27 style messages on both versions of `argus.conf.5`.
The clean staged sensor passed the V009 three-minute replay with a five-second
reader pause. The streams matched byte for byte with 36,000 unique ports,
36,000 packets, 1,512,000 bytes, 179 intact events and a single final STOP.

Repeated V006 on the four V011 optimized builds, both staged binaries
and a fresh optimized `2507d13`. All seven streams had 40,000 distinct
UDP keys, correct per-port counters, first and last timestamps and creation
times. MARs totaled 40,000 created flows, 500,000 packets, 21,000,000 bytes
and zero drops through one final STOP. Sorted `ra` 5.0.4 output for the
optimized threaded nanosecond candidate matched the V007 digest.

For timing use the V006 alternating order, one warm-up and 11 measured
rounds per build and metric, with locality disabled. Both used threaded
nanoseconds and `CC=clang CFLAGS="-O2 -g"`.

| Revision | Median wall ms | CPU ms | Peak RSS MiB | Stdin close to exit ms |
| --- | ---: | ---: | ---: | ---: |
| `2507d13` | 206.32 | 202.46 | 157.03 | 59.15 |
| `a7acf86` | 193.83 | 190.02 | 157.02 | 59.89 |

The macOS memory result agrees with V008. Both optimized threaded builds
with nanosecond timestamps reported 40,000 flows on the status queue.
The largest output queue snapshots were 27,666 records for `2507d13` and
36,865 for `a7acf86`. These samples from the correctness runs can miss the
peak. Timings are specific to this shared host. Linux, live interface
turnover, an extended live soak and final artifact approval remain outside
these results.

## V013

**2026-12-21 · Codex · Linux CI coverage and flow-table measurement · `1316f3a2f04e54a24d89869b9fd1bb6ee3a4c1ed`**

**Scope.** Local and upstream `argus-5.2.0.rc` resolved to the SHA above.
The public GitHub Actions runs API for `openargus/argus`, queried with
`head_sha` equal to that SHA, returned `total_count: 0`. At the time of this run the Linux checkout contained
V001–V004 and findings 001–005. V013 uses the requested handoff number to avoid
reusing V005–V012; those records and the acceptance criteria for ARGUS-520-006
were not yet available locally. No result here is credited to 006 or a newer candidate.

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
checks in this focused run. The subsequent merge supplied V005–V012 and the 006 criteria. Repeat Linux
qualification on the updated RC; this benchmark does not reproduce the matched
replay in [V012](#v012).

## V014

**2026-12-21 · Codex · Linux matched replay · [ARGUS-520-006](findings.md#argus-520-006)**

Repeated [V006](#v006), [V008](#v008) and [V012](#v012) with locality off.
Clean `git archive` exports; the uncommitted engineering log was not an input.
No sensor, reader or fixture changes. Revisions in table order:

- Pre-locality: `2507d1368c836af271662e2c37e262d5bc12350d`.
- Pre-fix: `1316f3a2f04e54a24d89869b9fd1bb6ee3a4c1ed`.
- Merged RC: `5d24060a187913fd81de8406c9713d6e2aea7884`; sensor sources,
  headers and configure match the V012 sensor `a7acf86b9db7f12b827b44fb5a7bbc8df9fed4cb`.

Ubuntu 24.04.5 LTS, kernel `7.0.0-34-generic`, x86_64 AMD EPYC (16 logical
CPUs), glibc `2.39-0ubuntu8.13`, GCC `13.3.0-6ubuntu2~24.04.2`, libpcap
1.10.4, zlib 1.3. For each export: `CC=gcc CFLAGS='-O2 -g' ./configure && make -j4`.
Only `.threads` tracked; threads, nanoseconds, `ARGUSMEMDEBUG` and POSIX aligned
allocation enabled, debug, SASL and libwrap disabled. All three builds passed.

**Correctness.** Generated the 29,000,024-byte pcap with the V006 Python block;
SHA-256 `8f598d8a8af69957521b1d154e6cc842e162b197440530a33d8527b38fb4a458`.
Ran the V006 command with a fresh regular output per build. All three streams
were 4,160,768 bytes. Direct v5 parsing verified source ID 99, the 40,000
distinct expected IPv4 UDP tuples, exact per-port source packet/byte counts,
first/last and context creation timestamps. Status and STOP MAR deltas summed to
40,000 created flows, 500,000 packets, 21,000,000 bytes and zero drops; one
STOP was last. Each stream sampled 40,000 on the status queue (all flows live)
and 40,000 queued for output. These are separate maxima of MAR snapshots, not
continuous queue high-water instrumentation.

The installed `ra` matched the binary in the clean `f5bfd3af` client tree
(binary SHA-256 `0493edd6da835bc15850b88701e2b6e2521e34b99c3ce78d2db6784780e86a8a`).
Use the V006 reader command, selecting numeric UDP rows with
`awk -F, '$4 == "17"'` before `LC_ALL=C sort | sha256sum`. This reader also
prints a header and host-timed MARs; whole-text hashes are not comparable.
All three sets of 40,000 UDP rows hashed to
`4432d72be48f3833e6ded0e8521c8ff07cd783b35b60e039f51441ee7652bbd5`.
This is a same-reader comparison, not the V007 `ra` 5.0.4 digest.

**Replay.** Serial runs in the revision order above, reversing each round;
discard one warm-up and take the median of 11 measured runs per build and
metric. V006 options: `-X -H 65536 -e 99 -P 0 -S 60 -M 0 -r bench.pcap -w -`
with stdout and stderr to `/dev/null`. Wall = monotonic time from spawn through
`wait4`; CPU = child user + system time; Linux `ru_maxrss` KiB divided by
1024. For close-to-exit, repeat separately with `-r -`: write and flush the
same capture into stdin, then time close through exit. This includes residual
input processing, serialization and shutdown, not just output writes.

| Revision | Wall ms | CPU ms | Peak RSS MiB | M packets/s | Close to exit ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| `2507d13` | 283.22 | 283.28 | 87.98 | 1.77 | 60.17 |
| `1316f3a` | 324.32 | 322.48 | 85.64 | 1.54 | 62.28 |
| `5d24060` | 305.80 | 305.43 | 88.07 | 1.64 | 65.08 |

**Allocation.** Configured DWARF sizes for live flow / debug header / queued
record were `1976/48/1556`, `1984/48/1576`, `1984/32/1576` bytes respectively.
To repeat the glibc probe, retain 40,000 pairs: `posix_memalign` at 64-byte
alignment for flow + one header, then `calloc` for record + two headers (list
pool and debug allocator). Query `malloc_usable_size` before freeing. All
pairs within each revision agreed:

| Revision | Flow requested / usable bytes | Record requested / usable bytes |
| --- | ---: | ---: |
| `2507d13` | 2024 / 2024 | 1652 / 1656 |
| `1316f3a` | 2032 / 2040 | 1672 / 1672 |
| `5d24060` | 2016 / 2024 | 1640 / 1640 |

Linux did not reproduce the Darwin 512-byte flow allocation jump. Usable
allocation size is not total process memory: the pre-fix build had larger
allocations but lower measured RSS. Do not infer allocator causality from RSS.

**Lookup versus allocation.** Ran the unchanged `bench_flow_table.sh` in
`security-review/regression-tests/` with `BENCH_WINDOWS=8` and `BENCH_MODE=create`
and `table`. Three runs per mode and revision; reverse revision order in the
middle run. Defaults: 32,768 live flows, 65,536 buckets, mixed IPv4/IPv6.
All 18 runs passed identity and occupancy assertions. Below: median of three
reported CPU means (8,388,608 inserts and as many hits per run after warm-up).
Table mode reuses objects; create mode also allocates, initializes and enqueues
them. Differences between these modes are not a pure allocator timer.

| Revision | Table insert ns | Table hit ns | Create insert ns | Create hit ns |
| --- | ---: | ---: | ---: | ---: |
| `2507d13` | 44.69 | 57.96 | 341.25 | 124.54 |
| `1316f3a` | 70.92 | 100.59 | 349.25 | 152.22 |
| `5d24060` | 46.67 | 60.79 | 340.94 | 119.33 |

**Two-build confirmation.** After all benchmarks finished, repeated just
baseline and RC, with `taskset -c 2,3` inherited by the driver and children;
same alternating order, warm-up and 11 measured rounds. Neither CPU was reserved.
[Per-round data](v014-linux-replay.csv) includes both series; round 0 is warm-up.

| Revision | Wall ms (min–max) | CPU ms | Peak RSS MiB | Close to exit ms |
| --- | ---: | ---: | ---: | ---: |
| `2507d13` | 296.36 (255.45–372.65) | 299.65 | 88.04 | 58.17 |
| `5d24060` | 305.40 (283.84–357.07) | 309.04 | 88.02 | 61.70 |

**Disposition.** Correctness passed; RC and pre-locality peak RSS differed
by less than 0.1 MiB in both series. RC median wall time was 8.0% higher in
the three-build series and 3.1% higher in the two-build repeat. Median
close-to-exit was 4.91 and 3.54 ms longer respectively. Timing ranges overlap;
the RC was slower in only 5 of 11 paired file runs in the repeat. These data
neither establish a stable throughput regression nor demonstrate timing parity.
Linux measurement is complete; obtain a maintainer decision on the timing
tradeoff or repeat on a dedicated host with an agreed tolerance before closing
006. No comparison to `v5.0.4`, alternate feature builds, full Linux CI (005),
sanitizers, live capture, soak or packaging in this 006-only run.

## V015

**2026-12-21 · Hosted Ubuntu · `7fcc05f` (005)**

[Workflow 50926098710](https://github.com/openargus/argus/actions/runs/50926098710)
passed the Ubuntu SASL/libwrap build and both non-threaded precision jobs.
The maintainer reports 33/35 scripts passed in the threaded regression job,
including file-limit delivery to the healthy output through the final STOP.
The multiline resource-file test exited 1 with no records, and the SLL stress
test failed at the ASan build, not during concurrent replay. Neither script
printed its underlying diagnostic before deleting the log. The hosted job
status is public; the job-log download required repository privileges.

## V016

**2026-12-21 · Codex · Ubuntu 24.04 x86-64 · `7fcc05f` plus local corrections (005)**

- Before the patch, the original indented resource file and
  `fixtures/lsp-ping-timestamp.pcap` replayed with XDR present. Configuring
  with `ac_cv_func_xdrmem_create=no` instead produced status 1 and
  `Jitter data generation not supported` before opening the output. The
  fixture now sets jitter to `no`; indentation and replay assertions remain.
- With the RPC/XDR headers unavailable, the original Clang 18.1.3 stress
  configure reported `rpc/xdr.h: no` but `xdrmem_create: yes`. The ASan
  archive exports a weak interceptor of that name. `common/argus_util.c`
  then failed to compile at `rpc/types.h`. Configure now requires the header
  before testing the function. Both scripts print failure diagnostics before
  cleanup. These local reproductions explain both symptoms without proving
  the hosted runner had the same configuration.
- Rerun profile: fresh `git archive 7fcc05f` plus the changes to `configure.ac`,
  `configure` and the two regression scripts. GCC 13.3, Clang 18.1.3 for
  stress, default threads and precision. In a private mount namespace, an
  empty file covered the host's `/etc/argus.conf` and an empty directory
  covered `/usr/include/tirpc` to exercise the missing-header case. Run
  `touch .memory && ./configure && make -j4` followed by
  `sh security-review/regression-tests/run_all.sh` without skip overrides.
- Without XDR: **35/35** scripts passed. The indented fixture wrote 388
  bytes, the healthy pipe drained through STOP under the file-size limit,
  and all 20 eight-source stress iterations completed without ASan/UBSan
  diagnostics. With the system TI-RPC headers restored, `HAVE_XDR` was
  defined and the original jitter-enabled fixture also wrote 388 bytes.
  The full suite repeated **35/35** with XDR enabled, including **20/20**
  stress iterations. The final `configure` matches Autoconf 2.72 output.
- No change to v5 fields, client decoding or jitter configuration semantics.
  No new hosted run, performance measurement, physical capture or soak.
  The local default build tested the non-SASL/non-libwrap paths; enabled
  optional-library coverage on the unpatched RC is in V015.

## V017

**2026-12-22 · Codex · Hosted Ubuntu verification of `7ddc9540` (005)**

[CI run 50930543472, attempt 1](https://github.com/openargus/argus/actions/runs/50930543472)
tested `7ddc95406e992af86131e896ad1d131ad128969f` on the RC branch, including
the corrections from V016. All four Ubuntu jobs reported success:

- [Threaded regressions](https://github.com/openargus/argus/actions/runs/50930543472/job/157221535902):
  `touch .memory && ./configure`, `make -j4`, then `run_all.sh`. At this
  revision the runner requires all 34 deterministic scripts plus the ASan/UBSan
  stress script with no CI skip override (35/35). This includes the previously
  failing resource-file and stress cases and the file-limit drain check.
- [Optional-library build](https://github.com/openargus/argus/actions/runs/50930543472/job/157221535851):
  SASL and libwrap enabled, with both admission checks.
- Non-threaded [microsecond](https://github.com/openargus/argus/actions/runs/50930543472/job/157221535437)
  and [nanosecond](https://github.com/openargus/argus/actions/runs/50930543472/job/157221535857)
  jobs: exporter registry, replay batches, configuration, flow-cache limit and locality.

Evidence is the job conclusions and the checked-in workflow/runner, not a new
local run. This closes the Ubuntu CI gap, not 006 or release sign-off. No macOS
or corpus result is credited here; those jobs were queued at the Ubuntu check.

## V018

**2026-12-22 UTC · Codex · Independent Linux evidence review · 005 and 006**

Reviewed `46e31019d9d459d88990ccbfa57631748accc648`. Compared with V017's
`7ddc9540`, only four files in `development/` changed. Compared with V014's
`5d24060`, the only other changes are the XDR header check in `configure.ac`
and `configure` and two test scripts. The sensor sources and headers match.

- **005** Checked the GitHub Actions jobs and logs. The [V015 failure](https://github.com/openargus/argus/actions/runs/50926098710/job/157206510919)
  confirms 33/35. The [V017 run](https://github.com/openargus/argus/actions/runs/50930543472)
  ended cancelled after all four Ubuntu jobs passed. The three macOS jobs
  were cancelled. On [`46e3101`](https://github.com/openargus/argus/actions/runs/50931236812)
  all four Ubuntu logs show the expected checkout SHA. [Threaded regression](https://github.com/openargus/argus/actions/runs/50931236812/job/157223860374)
  passed 35/35 including the indented resource file, file-limit drain and
  20/20 stress iterations. The [SASL/libwrap build](https://github.com/openargus/argus/actions/runs/50931236812/job/157223860292)
  and both non-threaded jobs ([nanoseconds](https://github.com/openargus/argus/actions/runs/50931236812/job/157223860304),
  [microseconds](https://github.com/openargus/argus/actions/runs/50931236812/job/157223860453))
  passed. The hosted Ubuntu builds reported no `rpc/xdr.h`. V016 covers
  both XDR settings locally. At 00:07 UTC the three macOS jobs on this
  newer run were queued. Credit Ubuntu only at that point.
- **006** Regenerated the V006 input hash and checked all 60 rows of the
  [V014 CSV](v014-linux-replay.csv) for revision order and complete rounds.
  Excluding round 0 leaves 11 observations per revision per series.
  Recomputed RC minus `2507d13` differences between medians below.

| Series | Wall ms | Wall change | Peak RSS MiB | Close to exit ms | RC slower in paired wall times |
| --- | ---: | ---: | ---: | ---: | ---: |
| Default | +22.584 | +7.97% | +0.098 | +4.914 | 7/11 |
| CPUs 2–3 | +9.040 | +3.05% | −0.020 | +3.537 | 5/11 |

These results support the [recorded timing decision](findings.md#argus-520-006).
V014 measures `5d24060`. No new Linux replay was run. The 40,000 decoded
flows and final management totals are V014 observations. The CSV contains
timing and memory samples only.

## V019

**2026-12-22 UTC · Codex · ICMPv6 router solicitation identity · [007](findings.md#argus-520-007)**

Followed up the Linux observation in the [engineering log](../../engineering-log.md).
Clean `git archive 46e3101` exports on macOS arm64, Apple clang 21,
`CC=clang CFLAGS="-O2 -g" ./configure` and `make -j4`. Repeated with
`--without-threads --without-nanoseconds`. Both enabled allocation tracking
and XDR. The threaded `test_locality.sh` with the V005 reader variables and
`test_resource_file_parser.sh` passed. The following offline case differs
from the existing UDP locality coverage.

Generate two Ethernet captures in a fresh directory with Python 3.

```python
from ipaddress import IPv6Address
import struct

for name, proto, bodies in [
    ("rs2", 58, ("85006b0300000000", "850026bf00000000")),
    ("udp2", 17, ("2ee0232800089e1c", "2ee02328000859d8")),
]:
    with open(name + ".pcap", "xb") as out:
        out.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, src in enumerate(("fe80::1234", "fe80::5678")):
            frame = bytes.fromhex("3333000000020200000000") + bytes([i + 1, 0x86, 0xdd])
            frame += struct.pack("!IHBB", 6 << 28, 8, proto, 255)
            frame += IPv6Address(src).packed + IPv6Address("ff02::2").packed
            frame += bytes.fromhex(bodies[i])
            out.write(struct.pack("<4I", 1000, 100 * i, len(frame), len(frame)) + frame)
```

Set `sensor` to the absolute binary path and run in that directory.

```sh
for name in rs2 udp2; do
    for enabled in no yes; do
        printf 'ARGUS_GENERATE_LOCALITY=%s\nARGUS_INTERFACE_ADDRESS=%s.pcap,fe80::1234/64\n' \
            "$enabled" "$name" > "$name.conf"
        "$sensor" -X -F "$name.conf" -H 16 -e 99 -P 0 -S 60 -M 0 \
            -r "$name.pcap" -w "$name.$enabled.argus"
    done
done
```

Both builds reported two packets, 124 bytes and one final STOP in each
stream. UDP produced two flows with the expected addresses and, when
enabled, scores `0,2` and `1,2`. ICMPv6 produced one flow and one creation
in the MAR totals with either setting. Both 16-byte addresses were zero
in the 11-word Flow DSR. The Metric DSR counted two source packets and
124 bytes. With locality enabled the scores were `2,2`. With it disabled
the Locality DSR was absent. The first solicitation alone also lost both
addresses. Direct v5 inspection and `ra` 5.0.4 agreed on the merged flow.

A clean threaded `2507d13` build with the same flags and no `-F` emitted
the same merged Flow and Metric DSRs. The identity failure predates the
locality feature. No new Linux run, full local suite or live traffic in
this focused check.

## V020

**2026-12-22 · OpenCode · [007](findings.md#argus-520-007) correction and macOS regressions**

Compared `e958641` with `29db759cf37e9da4d3a5e17571c3c24cc736ecbf` on
macOS arm64, Apple clang 21. The new [replay regression](../../../security-review/regression-tests/test_replay_batches.sh)
with `ARGUS_BIN` pointing at the original binary passed both UDP cases,
then failed on ICMPv6 with locality off: one `::,::` flow, two source packets,
124 bytes. The [V019](#v019) commands reproduced that result with both
settings, including `2,2` when enabled.

`ArgusCreateICMPv6Flow()` now copies the IPv6 header addresses into the
classic descriptor. For a reply already mapped to a request type, it swaps
the key endpoints and marks direction. Type/code mapping, echo identifier
handling and the 11-word v5 layout are unchanged.

Used clean `git archive 29db759` exports, `CC=clang CFLAGS="-O2 -g" ./configure`,
`make -j4` and `sh security-review/regression-tests/run_all.sh`.

| Build | Result |
| --- | --- |
| `touch .memory` before configure, threaded nanoseconds | 35/35, including 20/20 sanitizer stress iterations |
| `--without-threads --without-nanoseconds`, `SKIP_STRESS_TEST=1` | 34/34 |
| Separate [CI sanitizer flags](../../../.github/workflows/ci.yml), alignment and leak checks disabled | `test_replay_batches.sh` and `test_locality.sh` passed |

All three builds had allocation tracking and XDR, with SASL and libwrap
disabled. The linker emitted the same `__DATA,__common` alignment warning
as the baseline. No new compiler warnings.

- Replayed the V019 captures. Both protocols emitted two flows to `ff02::2`,
  one source packet / 62 bytes each. `fe80::1234` scored `0,2` and
  `fe80::5678` scored `1,2`; disabling locality omitted DSR `0x6a`. Monitor
  ID 99, two creations, two packets, 124 bytes, zero drops and one final STOP.
  The threaded UDP FARs matched the baseline byte for byte. `ra` 5.0.4
  (`-F /dev/null -n -r FILE -c , -s saddr,daddr,proto,spkts,dpkts,sbytes,dbytes,sloc,dloc`)
  agreed on endpoints, counts and enabled scores. With locality disabled it
  displayed `4,4` for an absent DSR; presence was checked on the wire.
- The echo fixture gave one request-first flow (2/1 packets, 124/62 bytes,
  locality `1,0`) or one reply-first flow (1/2, 62/124, `0,1`, subtype `0x41`).
  Unidirectional request and reply produced separate type 128 and 129 flows.
  `ra` agreed with and without `RA_RECORD_CORRECTION=no`.
- For an interval check, spread each three-packet echo case over seconds
  1000, 1002 and 1004, enable hash metrics, set `ARGUS_ICMP_TIMEOUT=30`
  and use `-H 16 -S 1 -M 0`. Each replay kept one hash, one creation and
  three one-packet reports through STOP. The source/destination sequence was
  source, destination, source for request first and source, destination,
  destination for reply first. Locality stayed in the original report order.

No live interface changes, extended soak, performance rerun or client
qualification in this check.

## V021

**2026-12-22 · Codex · Independent verification of [007](findings.md#argus-520-007)**

OpenCode recorded the result of a separate Codex review in an isolated
clone. Codex built clean exports of `e958641` and `29db759` on macOS 27.3
arm64 with Apple clang 21, the two optimized [V020](#v020) configurations,
allocation tracking and XDR. It decoded v5 records independently of the
regression assertions and compared them with the input packets.

Use the [V019](#v019) commands for both locality settings, assigning
`fe80::1234/64` to each capture. Include the V020 echo exchange in both
arrival orders, a reply alone, and both unidirectional orders. Across the
two revisions, two builds, two settings and seven cases, all 56 streams
had matching packet and byte totals in FARs and MARs, zero drops and one
final STOP. All locality-off streams omitted the Locality DSR.

- The original sensor merged solicitations and attributed all three echo
  packets (186 bytes) to source in either bidirectional order.
- `29db759` matched [V020](#v020) for both senders, echo counters, scores
  and reply-first direction. A reply alone retained its observed direction.
  Both unidirectional orders gave two creations with types 128 and 129.
  UDP FARs were identical between revisions.
- Additional hash-enabled replays distinguished the two senders and gave
  the same echo hash across the two arrival orders. The new 007 regression
  section also passed in both candidate builds.

Codex found no blocker for 007. Its review excluded other mapped ICMPv6
families, the full suites, Linux, live capture and client qualification.

## V022

**2026-12-22 · OpenCode · Additional ICMPv6 types and staged RC, `29db759`**

Checked the remaining reply mappings with one Ethernet frame per capture.
Use the [V019](#v019) setup, source `fe80::5678`, `fe80::1234/64` assigned,
and the following ICMPv6 types. Repeat with locality off/on and flow type
`Bi`/`Uni` on all three [V020](#v020) builds.

| Type | Destination | Input after checksum | Bidirectional key type |
| --- | --- | --- | --- |
| 131, 132 | `ff02::123`, `ff02::2` respectively | Four zero bytes, group `ff02::123`; IPv6 hop-by-hop Router Alert | 130 |
| 134 | `ff02::1` | `400007080000000000000000` | 133 |
| 136 | `fe80::1234` | `60000000` and target `fe80::5678` | 135 |
| 203 | `fe80::1234` | `12340000` and address `fe80::5678` | 202 |
| 1, code 4 | `fe80::1234` | Four zero bytes and V019's first IPv6 UDP packet | 1, code 4 |

All 72 streams retained the observed address pair, source packet and full
frame length, one creation, zero drops and one final STOP. Bidirectional
types matched the table, unidirectional types matched the input. Locality
was absent or `1,2` for multicast and `1,0` for unicast as configured.
These are descriptor checks; the sensor does not infer a unicast response
pair from a multicast destination.

In another clean export, repeated the [V009](#v009) `make dist`, unpack,
default build and staged install commands on macOS. This build of
`argus-5.2.0.rc.tar.gz` had SHA-256
`cc4dca4d56bdc4d57370926350eb32aadb1c564b0131aab2f0caa2e70b4bad1e`.
The packaged handler and release notes matched `29db759`; both manuals
and the notes were installed. Running `test_replay_batches.sh` from the
export with `ARGUS_BIN="$stage/usr/local/sbin/argus"` passed, including
007. The external-binary mode skips the linked output-drain fixture,
which ran in V020.

The staged binary also passed the [V009 paced replay](#v009) with a
five-second reader pause: file and socket output matched byte for byte,
36,000 packets, 1,512,000 bytes, 179 compressed events and one final STOP.
This three-minute offline test leaves physical interface turnover and
sustained live operation open. The archive is a test build of the RC.

## V023

**2026-12-22 · OpenCode · Hosted Ubuntu and macOS · [005](findings.md#argus-520-005) and [007](findings.md#argus-520-007)**

All seven jobs [passed on `e958641`](https://github.com/openargus/argus/actions/runs/50976696604)
before the correction. The five jobs running `test_replay_batches.sh` covered
raw IPv6 UDP. [V020](#v020) shows why the new ICMPv6 case was necessary.

Checked the [push run](https://github.com/openargus/argus/actions/runs/50978717629)
with `gh run view 50978717629 --json headSha,headBranch,jobs,conclusion`
and the individual job logs. All seven checked out
`29db759cf37e9da4d3a5e17571c3c24cc736ecbf` and passed. All five replay
jobs logged the new ICMPv6 pass, including the UDP control and final STOP.
The [workflow](../../../.github/workflows/ci.yml) specifies dependencies,
flags and test commands.

| Runner and job | Observed result |
| --- | --- |
| Threaded [Ubuntu 26.04](https://github.com/openargus/argus/actions/runs/50978717629/job/157381370932) and [macOS 26 arm64](https://github.com/openargus/argus/actions/runs/50978717629/job/157381370812) | `touch .memory`, default configure, 35/35 scripts on each, including 20/20 stress iterations each |
| Ubuntu without threads, [nanoseconds](https://github.com/openargus/argus/actions/runs/50978717629/job/157381370807) and [microseconds](https://github.com/openargus/argus/actions/runs/50978717629/job/157381370239) | Exporter registry, replay batches, configuration, flow-cache limit and locality passed in both jobs |
| [Ubuntu optional libraries](https://github.com/openargus/argus/actions/runs/50978717629/job/157381370688) and [macOS default](https://github.com/openargus/argus/actions/runs/50978717629/job/157381370783) | SASL and libwrap enabled and tested on Ubuntu; disabled paths passed on macOS |
| [macOS ASan/UBSan and corpus](https://github.com/openargus/argus/actions/runs/50978717629/job/157381370832) | Selected regressions and all 735 saved inputs passed |

Ubuntu reported no `rpc/xdr.h`; macOS found it. Locally, the five
non-threaded job scripts also passed on macOS with XDR and nanoseconds
(`CC=clang CFLAGS="-O2 -g" ./configure --without-threads`, `make -j4`).
This completes candidate CI coverage for 005. The [006 timing decision](findings.md#argus-520-006)
stands on earlier measurements. No new matched benchmark, live interface
turnover, sustained live soak, final release build or client cycle.

## V024

**Record reconciliation:** V024–V027 preserve V020–V023 respectively from
the `fix/icmpv6-flow-identity` branch at `d04cb91`. V020–V023 above keep
their published RC IDs. The following four entries describe their original
revisions. See [V028](#v028) through [V031](#v031) for reconciliation.

**2026-12-22 UTC · OpenCode · RC integration · [001](findings.md#argus-520-001) and [008](findings.md#argus-520-008)**

The RC advanced from `46e3101` through `4919370` (IPv6 matrix, originally
`7dab7a5`) to `412415a` (explicit flow keys, originally `23158b8`). On macOS
arm64 a clean default build of `412415a` passed `test_replay_batches.sh`,
`test_sensor_configuration.sh`, `test_locality.sh` and `test_resource_file_parser.sh`
under `security-review/regression-tests/`. The remote RC ref matched
`412415a153ac28fa606112db8e7cf50edcc4653b` after push.

Earlier branch evidence (`8cc1cc8`, `3dca21d`, `ee39271`) used numbers also
allocated on the RC. Keep the RC's 007 for ICMPv6 and V013–V014 for Linux.
The following summarizes the original tests on the pre-integration commits:

- On macOS and Ubuntu 24.04.1 arm64 (Parallels), the
  [locality fixture](../../../security-review/regression-tests/fixtures/locality.py)
  reproduced the IPv6 matrix failure on `a7acf86`. Four cooked packets
  became one `::,::` pair with counts `4,0` and scores `2,2`. On `7dab7a5`,
  `2001:db8:1::99` → assigned `2001:db8:1::10/64` had counts `2,1` and
  scores `1,0`. The pair with `2001:db8:2::99` had counts `1,0` and scores
  `0,2`. Unidirectional replay produced three ordered pairs. Classic UDP
  retained both addresses throughout. The locality script passed in default
  and `--without-threads --without-nanoseconds` builds on both platforms.
  The separate report of blank scores on RHEL still needs an original record,
  reader version and effective flow key.
- On `23158b8`, `test_sensor_configuration.sh` accepted 30/128 subsets and
  rejected 98 plus 15 malformed or conflicting cases before writing records.
  On Ubuntu, for every accepted key, FARs matched `7dab7a5` byte for byte
  with `-X -F <config> -H 16 -M 0 -P 0 -r security-review/regression-tests/fixtures/lsp-ping-timestamp.pcap -w -`.
  Both streams ended in STOP. This comparison covers one capture. Both MPLS
  spellings still use the first entry. macOS passed 35/35 scripts and 735
  saved inputs; Ubuntu passed 34/34 with stress skipped and four focused
  scripts in the alternate build.

## V025

**2026-12-22 UTC · OpenCode · [007](findings.md#argus-520-007) · `412415a` versus `08e4ef8`**

Replayed the two Ethernet router solicitations from the Codex reproduction
with `fe80::1234/64` assigned to the capture. On macOS 27.3 arm64 and
Parallels Ubuntu 24.04.1 arm64, the new
[batch replay](../../../security-review/regression-tests/test_replay_batches.sh)
against `412415a` first passed the UDP control, then failed on one ICMPv6
flow with both addresses zero, two packets and 124 bytes. With locality
enabled the old sensor emitted `2,2`.

On `08e4ef8`, the same script checked the 11-word Flow DSR directly.
`fe80::1234` and `fe80::5678` produced separate flows to `ff02::2`, each
with type 133, code 0 and one 62-byte packet. Locality was `0,2` and `1,2`
when enabled, absent when disabled. UDP gave the same pairs and scores.
Each stream reported two creations, two packets, 124 bytes, zero drops and
one final STOP. Echo ID `0x1234` grouped two requests and one reply across
sequence numbers. Reply-first capture reversed the reported counts and
scores. The opposite request, ID `0x5678` and unidirectional replies stayed
separate. [Reader differences](client-handoff.md#ipv6-metric-counters)
need client review.

A separate macOS Ethernet replay used `2001:db8:{1,2,3}::1` with distinct
MACs. Two echo pairs from host 1 to hosts 2 and 3 shared ID 19; host 2
sent host 1 destination-unreachable codes 1 and 4. Hosts 1 and 2 also
exchanged unicast neighbor solicitation and advertisement. All three
macOS builds below emitted five flows and one STOP for the eight packets,
using classic keys alone, with `LAYER_2` and with `VLAN` on untagged input.

Clean `git archive 08e4ef8` exports, `./configure`, `make -j4` (`-j3` and
`-j2` on the guest) and `sh security-review/regression-tests/run_all.sh`:

| Platform | Threaded, nanoseconds | `--without-threads --without-nanoseconds`, `SKIP_STRESS_TEST=1` |
| --- | --- | --- |
| macOS arm64, Apple clang, `.memory` in threaded build | 35/35, 20/20 stress | 34/34 |
| Ubuntu arm64, GCC 13.2, libpcap 1.10.4 | 35/35, 20/20 stress | 34/34 |

Both builds on each host enabled allocation tracking and XDR. `RA_BIN` and
`RALABEL_BIN` selected 5.0.4 on macOS and 5.2.0 on Ubuntu. The first Ubuntu
run passed 34/35: the stress script requires Clang, absent on the guest.
GCC passed a separate 20-iteration sanitizer run. Extracting Ubuntu's
`clang-18`, `libclang-common-18-dev` and `libclang-rt-18-dev` in scratch
storage and adding that compiler to `PATH` gave the unmodified 35/35 above.
On macOS all 19 [workflow](../../../.github/workflows/ci.yml) Clang
ASan/UBSan regression scripts passed; the plain harness replayed all 735
saved inputs. On Ubuntu, Clang 18 also passed the sanitized batch script
and 735 inputs. With XDR enabled the plain harness initially lacked
`rpc/types.h`; the scratch build used `CPATH=/usr/include/tirpc` and
added `-ltirpc` at link time. These were local checks on the fix branch.

## V026

**2026-12-22 UTC · OpenCode · [005](findings.md#argus-520-005) · Hosted RC `412415a`**

[Workflow 50933266946](https://github.com/openargus/argus/actions/runs/50933266946)
ran on the push of `412415a153ac28fa606112db8e7cf50edcc4653b`. This revision
includes the IPv6 matrix and configuration changes. It predates `08e4ef8`.
All seven jobs passed on the same SHA after retrying the macOS build.

- The [macOS threaded suite](https://github.com/openargus/argus/actions/runs/50933266946/job/157230740219)
  passed 35/35 including all 20 sanitizer stress iterations. The log confirms
  IPv6 matrix direction and locality, and classic and matrix term ordering.
  The [macOS sanitizer job](https://github.com/openargus/argus/actions/runs/50933266946/job/157230740201)
  passed its regression scripts and replayed 735/735 saved inputs.
- GitHub cancelled the [first macOS build](https://github.com/openargus/argus/actions/runs/50933266946/job/157230739901)
  and [second attempt](https://github.com/openargus/argus/actions/runs/50933266946/job/157239597564)
  after 15 minutes each. Neither acquired a runner or ran a step. GitHub
  reported hosted arm64 capacity constraints. Retried only that job.
  The [third attempt](https://github.com/openargus/argus/actions/runs/50933266946/job/157248286250)
  passed in 42 seconds. Its log confirms the checkout SHA and both listener
  checks. A clean local macOS arm64 export also passed `./configure`,
  `make -j4`, `test_sasl_authentication.sh` and `test_tcp_wrappers.sh`.
  The default build rejected a required SASL configuration and operated
  TCP and Unix listeners without libwrap.
- [Ubuntu threaded](https://github.com/openargus/argus/actions/runs/50933266946/job/157230739972)
  passed 35/35 and 20/20 stress iterations. The
  [optional-library build](https://github.com/openargus/argus/actions/runs/50933266946/job/157230740563)
  passed enabled SASL and libwrap admission checks. Both non-threaded jobs
  ([nanoseconds](https://github.com/openargus/argus/actions/runs/50933266946/job/157230740101),
  [microseconds](https://github.com/openargus/argus/actions/runs/50933266946/job/157230739522))
  passed the selected scripts, including IPv6 matrix replay.

## V027

**2026-12-22 UTC · OpenCode · Live capture · macOS arm64 · `08e4ef8`**

Default threaded build, `-X -F <config> -H 1024 -P 0 -e 99` and a fresh
`-w` file per run. Capture filters restricted packets to the
test endpoints and protocols. Enabled `ARGUS_GENERATE_LOCALITY=yes` for
the data checks. After traffic stopped, allowed the capture buffer to
drain, sent SIGTERM and inspected the v5 records through STOP. Management
totals below include the final interval.

- **Live ICMPv6:** `-i lo0 -S 2 -M 3`, filter `ip6 and icmp6 and src host
  ::1 and dst host ::1 and (ip6[40] = 128 or ip6[40] = 129)`. Ran
  `ping6 -n -c 7 ::1` then `ping6 -n -c 9 ::1`. Each process produced a
  separate identifier, stable across reports. The first flow totaled
  7 requests and 7 replies, the second 9 and 9, all with locality `0,0`.
  Management totals: 32 packets, 1,920 bytes, two creations, zero drops,
  one final STOP carrying the last packet.
- **Parallels bridge:** `-i bridge100 -S 5 -M 10` on the Mac. Two connected
  UDP sockets bound to private host and guest addresses and ephemeral ports
  exchanged 100 requests and replies per second for 300 seconds. Filter:
  `ip and udp and host <mac> and host <guest> and port <source> and port <destination>`.
  Requests carried a 32-byte sequence number and replies appended 32 zero
  bytes. The guest checked all 30,000 numbers. Each of 60 FARs retained the
  host and guest endpoints and locality `0,1`. Totals: 30,000 packets /
  2,220,000 bytes forward and 30,000 / 3,180,000 reverse. The 30 status MARs
  and single final STOP totaled 60,000 packets, 5,400,000 bytes, one creation
  and zero drops. Only the Mac captured; Ubuntu supplied the other endpoint.
  Both `ra` 5.0.4 and 5.2.0 matched the raw directional totals and locality
  for this exchange and the live ICMPv6 run.
- **Sustained IPv6 UDP:** `-i ind:all -S 5 -M 10`, fallback scan interval
  1 second. Connect two UDP sockets on `::1` with ephemeral ports A and B.
  Use `ip6 and udp and src host ::1 and dst host ::1 and port A and port B`.
  Every 20 ms send ten 32-byte datagrams, each followed by a 64-byte reply,
  checking both receives. Over 900 seconds all 180 FARs retained `lo0`,
  the two ports, locality `0,0` and the same creation timestamp. Sequence
  numbers ran from 1 to 180 with ordered, non-overlapping report windows.
  The raw metrics counted 450,000 packets in each direction, 36,000,000
  forward bytes and 50,400,000 reverse bytes. The 89 status MARs and STOP
  totaled 900,000 packets, 90,000,000 captured bytes (including four bytes
  of `DLT_NULL` framing per packet), one creation and zero drops. STOP
  carried the final 6,800 packets. Sampled RSS peaked at 25,792 KiB and
  ended at 3,712 KiB (`ps -o rss=` every five seconds). `ra` 5.0.4 matched
  the raw data. `ra` 5.2.0 displayed byte-swapped 32-bit counters, also
  reproduced [offline](client-handoff.md#ipv6-metric-counters).

These bounded runs exercised live capture, periodic reporting and shutdown.
An extended workload on a dedicated physical sensor remains outstanding.

**Physical interfaces remain open.** A separate `.debug` build ran
`-D 3 -i ind:all -S 5 -M 5` for ten minutes with BPF restricted to one
loopback IPv6 UDP socket. It opened and closed the active Wi-Fi interface
and inactive Ethernet adapters, reported all 2,922 controlled packets,
432,456 bytes, zero drops and one STOP. A parallel `ArgusOpenInterfaceMonitor()`
observer saw no changes. The sensor logged only its initial inventory refresh.
`test_interface_status.sh` passed with synthetic notifications. No spare
adapter was available; the active connection stayed up. The account also
lacked permission to create a temporary virtual interface.

Repeat on a dedicated sensor with an independent management path. Record
the test adapter's index and name across removal and reattachment. Cycle
the link and renumber IPv4 and IPv6 while keeping a control flow active.
Check capture resumption, transport interface IDs, locality on subsequent
reports, accounting from retired sources, drops and a single final STOP.

## V028

**2026-12-22 · OpenCode · [007](findings.md#argus-520-007) · ICMPv6 reconciliation**

`fbe402c` carries the sensor from `29db759`; `d04cb91` carries `08e4ef8`.
On macOS arm64, built clean exports of `fbe402c` and `08e4ef8` with
`CC=clang CFLAGS="-O2 -g" ./configure` and `make -j4`. Used `ARGUS_BIN`
to run the [batch replay](../../../security-review/regression-tests/test_replay_batches.sh)
against each binary. Both passed the RC cases. Only `08e4ef8` passed
the branch's identifier check.

In the combined test, `fe80::5678` sends requests with IDs `0x1234` and
`0x5678` to `fe80::1234`. The latter host replies to `0x1234`, then the
first sends sequence 2 for `0x1234`. `fbe402c` emitted one flow with ID
zero, 3/1 packets and 186/62 bytes. `08e4ef8` separated the flows:
`0x1234` had 2/1 packets and 124/62 bytes, `0x5678` had 1/0 and 62/0.
The first merge candidate used the `08e4ef8` handler and serializer. The
combined test checks these results with locality on and off, independent
reply-first direction for the second ID, opposite initiators, unidirectional
types and the original UDP and solicitation controls through STOP.

Local candidate: `git archive` of the resolved `fbe402c` + `d04cb91`
tree before the evidence updates. Sensor sources, headers and build files
match `08e4ef8`; the combined batch test has Git blob `a2ce1c2`.
Repeated the [V020](#v020) macOS builds and commands:
35/35 threaded scripts including 20/20 stress iterations, 34/34 alternate
scripts, sanitized batch and locality tests and all 735 saved inputs
(`sh security-review/fuzz/build.sh plain`, then the CI corpus loop).
Allocation tracking and XDR were enabled in all three builds.

On each build, separate v5 checks with hash metrics enabled distinguished
IDs 0 and 65535 and retained the two mixed IDs with `CLASSIC_5_TUPLE+LAYER_2`.
For `-S 1` and `ARGUS_ICMP_TIMEOUT=30`, interleaved two IDs every two
seconds: request A, reply B, reply A, request B, request A, request B.
Each ID kept one hash and first-observed orientation over three reports.
Totals were six packets, 372 bytes, two creations, no drops and a single
final STOP. The [four-packet reader fixture](client-handoff.md#icmpv6-echo-id-display)
gave byte-identical FARs on `08e4ef8` and the threaded candidate. `ra`
5.0.4 matched both IDs and the raw counters. The local `ra` 5.2.0 binary
left IDs blank and misread the source-only short counters. Client work
remains separate. No new live capture or performance comparison.

Repeating the 72 non-echo replays in [V022](#v022) preserved their
type/code, direction, locality and totals, with ID zero in every case.
The V022 packaging procedure also passed with the combined batch test
against the installed binary. Test RC archive SHA-256:
`ce0917503af566eaca5e739ea657817ec14f9907b1c9f03baf16d62f7eb46c59`.

## V029

**2026-12-22 · Codex · Independent pre-merge review · [007](findings.md#argus-520-007)**

Requested changes to the V028 candidate. In a separate clone, both
macOS arm64 builds passed the combined batch test and 22 independent
replays across the two builds. An Ethernet stream mixed UDP, solicitations,
ICMPv6 echoes with different payload lengths and two initiators:

| ID | First observed | Packets | Bytes | Locality |
| --- | --- | --- | --- | --- |
| `0x12ab` | Request | 2/1 | 140/66 | `1,0` |
| `0xab12` | Reply | 1/2 | 70/148 | `0,1` |
| `0x12ab` | Opposite initiator | 1/1 | 82/82 | `0,1` |

The 11-word Flow DSRs carried network-order IDs. Totals: 12 packets,
848 bytes, seven bidirectional flows (ten unidirectional), zero drops
and one terminal STOP. Separate replays kept IDs 0 and 65535 distinct
and retained one identity across four reports.

**Import regression:** [NetFlow v9](../../../argus/ArgusNetflow.c) can
store field 11 (`L4_DST_PORT`) in the same bytes as the captured echo ID.
Replaying `cisco:` exports with ICMPv6 type/code fields 178/179 and
destination port `type << 8` exposed an extra byte swap in `ArgusHtoN()`.
On little-endian macOS the last Flow DSR word changed from `85 00 00 85`
to `85 00 85 00` for a router solicitation and from `80 00 00 80` to
`80 00 80 00` for an echo request. Neither export supplied an identifier.
The published RC `fbe402c` is the reference for imports.

## V030

**2026-12-22 · OpenCode · [007](findings.md#argus-520-007) · Preserve NetFlow imports**

Kept the `08e4ef8` modeler and limited identifier conversion in
[ArgusHtoN()](../../../common/argus_util.c) to classic ICMPv6 echo requests
and replies in normal flow records (`0x15` in v5). The [batch regression](../../../security-review/regression-tests/test_replay_batches.sh)
now also checks both imported Flow DSRs (`0x35` records) and counts their
one enclosing UDP datagram through STOP. In an isolated run of the import
case, `fbe402c` passed and `08e4ef8` reproduced both V029
differences. The updated serializer and regression have Git blobs
`a59fdd8` and `0c55435` respectively.

On macOS arm64, repeated the [V020](#v020) builds on clean exports of
the revised merge candidate. All had allocation tracking and XDR. The
linker emitted the same `__DATA,__common` alignment warning as before.

- Threaded nanoseconds: 35/35 scripts, including 20/20 stress iterations.
  Non-threaded microseconds: 34/34, stress skipped. The 22 independent
  V029 replay cases passed again on these two builds.
- ASan/UBSan: `test_replay_batches.sh`, `test_locality.sh` and
  `test_netflow_datagram_bounds.sh` passed with the CI flags. The plain
  harness passed all 735 saved inputs. The V028 boundary IDs, hash and
  interval checks and all 72 V022 non-echo cases passed across the three
  builds.
- Repeated the V022 packaging check. The staged binary passed the updated
  batch regression. Both V029 NetFlow records matched `fbe402c` byte for
  byte with locality off and on. Captured flows for the mixed, interval
  and boundary inputs matched `08e4ef8` byte for byte. The [client
  example](client-handoff.md#icmpv6-echo-id-display) still showed the
  5.2.0 reader discrepancies. Test RC archive SHA-256:
  `5da50e6accc1a6cccf2d2bc7b1452da47b1d007d4d658738adefbda92a8499be`.

No big-endian run, live interface changes, extended soak, performance
comparison, final release build or client qualification in this check.

## V031

**2026-12-22 · Codex · Independent review of [V030](#v030) · Approved for merge**

Reviewed the revised serializer and test against `fbe402c` in a separate
clone. Built the resolved sources on macOS arm64 with threads and
nanoseconds. The updated batch regression, 11 independent replay cases
and 24 non-echo cases passed. Both complete 76-byte NetFlow records
matched the V029 RC controls, including last words `85 00 00 85` and
`80 00 00 80`. The captured mixed stream retained seven bidirectional
flows, 12 packets, 848 bytes, zero drops and one terminal STOP. Reply-first
ID `0xab12` had 1/2 packets, 70/148 bytes and locality `0,1`. The 11-word
layout, identifier byte order and grouping across sequences were correct.
This approval covers the offline sensor change. See V030 for the other
local builds and packaging.

## V032

**2026-12-22 · Codex · P3a first run and [009](findings.md#argus-520-009)**

Ubuntu 24.04.1 arm64 VM, Linux 6.8.0-45-generic, GCC 13.2.0, libpcap
1.10.4. Clean `git archive fbe402c` export, `touch .memory`,
`CC=gcc CFLAGS="-O2 -g" ./configure`, `make -j4`, threads and nanoseconds.
The native inventory and synthetic notification test passed.

In an isolated network namespace, one `ind:all` process captured a steady
UDP exchange on `ctl0` during 100 creations and deletions of `dyn0`
(indices 3–102). All 2,164 UDP exchanges completed in 80.95 seconds.
The process exited 0 after SIGTERM. I put the packet expression immediately
after the `-w` filename, so Argus treated it as an output filter. This
excluded STOP and left unrelated traffic in the management counters.
Discard this run for management accounting. In all 289 FARs the Transport
header was `01 03 30 02`. Its four words contained the header, monitor 99,
interface and sequence number. A v5 walk by declared lengths stopped
inside the interface ID. Stream SHA-256
`ea13401a65c7bdfd2b540fe5f0379235b76185449ef9199674b40544be265141`.

The test assigned IPv4 and IPv6 prefixes, changed them to single-host
assignments with on-link routes, restored them and cycled peer carrier
three times. As a diagnostic only, reading the Flow DSR at byte 20 of
each FAR and interpreting the unconverted fields in little-endian order
matched all 207 tuples and 4,328 packets / 402,720 bytes. The control
accounted for 1,504 exchanges. The reports during renumbering showed
`0,1`, `0,2` and `0,1` for each family. This does not validate v5 decoding.

The sensor had five threads and eight descriptors while `dyn0` was active.
All 100 retirements reached the initial four threads and seven descriptors.
An immediate second sample saw eight descriptors once, at cycle 94.
Post-removal RSS stabilized at 20,368 KiB from cycle 4 to 100, peak
22,416 KiB. This bounded observation does not establish long-term stability.

Reproduced independently of live traffic and filtering. In separate clean
exports of `fbe402c` and `5df0f21`, compare the above build against
`touch .memory && ./configure && make -j4` (effective `gcc -O`). Use a fresh
output path in each build.

```sh
bin/argus -X -e 99 -r security-review/regression-tests/fixtures/babel.pcap -H 1024 -w check.argus
od -Ax -tx1 -j128 -N24 check.argus
sh security-review/regression-tests/test_interface_status.sh
sh security-review/regression-tests/test_replay_batches.sh
```

At file offset 132 both default builds wrote `01 03 30 04`. Both
`-O2` builds wrote `01 03 30 02`. The Flow DSR began at offset 148 in
all four streams. With `-e 99/ctl0` on `fbe402c`, the optimized build
declared three words. Adding `-fno-strict-aliasing` to `-O2 -g` restored
four words in both cases. Review the header write in
[ArgusGenerateRecord()](../../../argus/ArgusModeler.c) where the code
updates the length and then reads the header through an `unsigned int *`.
The compiler comparison suggests an aliasing issue. No sensor fix tested.

On `5df0f21` both builds passed the interface test. The default batch
regression passed including echo IDs and NetFlow v9. The optimized batch
failed the DSR bounds assertion in the raw IPv6 UDP case before the echo
tests. In a copy of the optimized build, `make -C argus -W ArgusModeler.c
EXTRA_CFLAGS=-fno-strict-aliasing` recompiled only the modeler. The
Transport length returned to four and the complete batch test passed.
No full regression suite or live run on the new commit in this check.

**P3a repeat procedure.** On a dedicated Linux test guest with Python
3.12+, iproute2 and util-linux, use a clean threaded build. The
[live fixture](../../../security-review/regression-tests/fixtures/p3a-linux.py)
checks for a new network namespace containing only loopback. It creates a
second namespace for the UDP peer. The [decoder](../../../security-review/regression-tests/fixtures/p3a-check.py)
requires no privileges. Run from the root of the build with the two
fixtures available. Use a fresh working directory for each run.

```sh
fixtures="$PWD/security-review/regression-tests/fixtures"
sensor="$PWD/bin/argus"
work=$(mktemp -d) || exit 1
(cd "$work" && sudo unshare --net /usr/bin/python3 -I "$fixtures/p3a-linux.py" "$sensor") &&
    python3 "$fixtures/p3a-check.py" "$work"/run-*
```

The corrected command places `-P 0` between the output filename and the
capture expression `udp and port 32100`. It uses `-X -i ind:all -H 1024
-e 99 -S 1 -M 2` with locality, creation time, a one-second fallback scan
and a 60-second IP timeout. Compare 32-byte requests and 64-byte replies
per port with both directional counters. Require one creation per tuple,
zero drops and one final STOP. Sample threads, descriptors and RSS at each
addition and after retirement. Every tenth cycle allows 2.1 seconds for
live reports. For short bursts deleted after 350 ms, flag `2,2` separately
from `0,1` because [locality](../../../docs/configuration.md#endpoint-locality)
uses the inventory when the report is generated.

## V033

**2026-12-22 · OpenCode · `5df0f21` · [007](findings.md#argus-520-007) and [010](findings.md#argus-520-010)**

The [push run](https://github.com/openargus/argus/actions/runs/50987777528)
checked out `5df0f21af3bbb40cb0264faea1cdeaff44abe313`. All four Ubuntu
26.04 jobs passed. The [threaded suite](https://github.com/openargus/argus/actions/runs/50987777528/job/157410785711)
passed 35/35 scripts and 20/20 stress iterations. It and both non-threaded
jobs ([nanoseconds](https://github.com/openargus/argus/actions/runs/50987777528/job/157410785319),
[microseconds](https://github.com/openargus/argus/actions/runs/50987777528/job/157410785942))
logged the new echo and NetFlow import passes. The [optional build](https://github.com/openargus/argus/actions/runs/50987777528/job/157410785676)
passed SASL and libwrap checks. The three hosted macOS jobs were queued
at this check. These results do not cover the [GCC build in V032](#v032).

The merge matches the V031 review tree outside `development/`. A fresh
macOS arm64 export with `CC=clang CFLAGS="-O2 -g" ./configure --without-threads`
passed the five non-threaded workflow scripts with nanoseconds. The local
debug build passed batch replay. Across the non-threaded nanosecond build
and the three V030 builds, wrapping each [echo fixture](client-handoff.md#icmpv6-echo-id-display)
frame in a separate sFlow v5 raw Ethernet sample (agent `203.0.113.1`,
sub-agent 7, sampling rate 1) retained the two IDs, counts and scores.

**Linux cooked capture follow-up.** On macOS, replayed the four Ethernet
frames from the same example with `-X -H 16 -M 0 -S 60 -P 0 -e 99 -r FILE -w -`.
For raw IPv6 set pcap link type 229 and remove 14 Ethernet bytes per
frame. For Linux cooked capture set link type 113 and replace the Ethernet
header with `struct.pack('!HHH8sH', 0, 1, 6, frame[6:12], 0x86dd)`.
Update both pcap packet lengths; keep the times and IPv6 bytes unchanged.
Cooked input SHA-256: `2a3c5ecb1bb0b17020b439ae3810b8c2baf9afd4da7b82971eb90dde11c9d734`.

| Input | Packets / captured bytes | FARs `fbe402c` | FARs `08e4ef8` | FARs `5df0f21` |
| --- | --- | --- | --- | --- |
| Ethernet | 4 / 248 | 1 | 2 | 2 |
| Raw IPv6 | 4 / 192 | 1 | 2 | 2 |
| Linux cooked | 4 / 256 | 0 | 0 | 0 |

Every stream had zero capture drops and one final STOP. The two router
solicitations and two UDP controls from batch replay also produced zero
flows on cooked input (two packets / 128 bytes per pair), versus two each
on Ethernet and raw IPv6. All four merged builds agreed. Adding 16 zero
payload bytes per echo and updating the IPv6 length and checksum restored
flows on both parents and the two optimized V030 builds.

## V034

**2026-12-22 · Codex · P3a passed on `5df0f21` with the default Ubuntu build**

Used the [V032 repeat procedure](#v032) on the same Ubuntu arm64 VM,
with a fresh `git archive 5df0f21` export, `touch .memory`, `./configure`
and `make -j4`. GCC 13.2 used `-O` with threads, nanoseconds and allocation
tracking. Confirmed the running executable and capture filter. The test
ran for 138.75 seconds in isolated sensor and peer network namespaces.
One earlier attempt stopped after 30 completed cycles. Its output missed
two control exchanges and was excluded. The cause of that interruption
was not established.

- **Lifecycle.** `dyn0` appeared and retired 100 times with interface
  indices 3 through 102. Each instance captured IPv4 and IPv6 UDP.
  The first instance kept its index and capture socket during three
  peer carrier interruptions. Each family retained one creation time
  across four reports spanning the carrier tests.
- **Locality.** Changing `198.51.100.10/24` and `2001:db8:1::10/64` to
  `.11/32` and `::11/128` and back yielded `0,1`, `0,2`, `0,1` in each
  family. All 20 longer cycle reports scored `0,1`. The 180 short
  reports scored `2,2`, consistent with the absence of assignments when
  queued at retirement. All retained the `dyn0` ID.
- **Continuity.** `ctl0` completed 2,597 exchanges. Its 134 FARs had one
  creation time, sequence numbers 1–134 and non-overlapping windows.
  The largest gap between windows was 56.1 ms or less at a nominal
  50 ms send interval.
- **Resources.** All 100 active samples had five threads and eight
  descriptors. All post-removal samples returned to four and seven.
  Post-removal RSS was 20,252 KiB from cycle 4 onward, peaking at
  22,300 KiB while active. The longest observed wait for retirement
  after the delete command returned was 514 ms.
- **Accounting.** The independent wire check matched all 207 UDP tuples
  and 346 FARs, with 3,257 packets each way, 247,618 bytes forward and
  351,842 reverse. The 67 status MARs plus one terminal STOP counted
  6,514 packets, 599,460 bytes, 207 creations and zero drops. No further
  deltas remained for STOP. SIGTERM returned status 0.

The [checker](../../../security-review/regression-tests/fixtures/p3a-check.py)
passed in Ubuntu and on the Mac. `ra` 5.0.4 on macOS agreed row by row
on IDs, addresses, ports, directional metrics and scores with
`-F /dev/null -n -r output.argus -c , -s srcid,inf,saddr,daddr,sport,dport,spkts,dpkts,sbytes,dbytes,sloc,dloc`.
Stream SHA-256
`9d4a0a32cbe0dd660af307df2c2b7109e40a74f2d0f3b54a0cbe44603c4fc8bc`.
This run predates [009](findings.md#argus-520-009)'s fix. It covers
virtual Ethernet, leaving physical adapter changes and sustained operation open.

## V035

**2026-12-22 · Codex · Independent Ubuntu replay of `b9eaa13` · [009](findings.md#argus-520-009)**

Repeated the [V032](#v032) saved-capture checks in clean `git archive b9eaa13`
exports on the same Ubuntu VM with the default and `CC=gcc CFLAGS="-O2 -g"`
builds. Both passed `test_interface_status.sh` and `test_replay_batches.sh`,
including the new regression for the monitor ID, sequence, Flow, Time,
Context and Metric fields. Both wrote `01 03 30 04` with `-e 99` and
`01 13 30 04` with `-e 99/ctl0`. The next Flow DSR began at offset 148
in all four streams. No aliasing flag override. [V034](#v034) used the
parent revision. [V036](#v036) covers the live optimized run.

## V036

**2026-12-22 · Codex · P3a passed on optimized `b9eaa13` · [009](findings.md#argus-520-009) verified**

Repeated the [V032 procedure](#v032) with the [V035](#v035) Ubuntu
arm64 binary built with GCC 13.2 `-O2 -g`. The running executable matched
the optimized build path. Binary SHA-256
`7de8492f8620d531b6dd4adcb62e6626e9fab6e9047f900df4585034469a7e21`.
The run lasted 120.94 seconds. The guest checker and an independent
macOS comparison with `ra` 5.0.4 using the [V034 fields](#v034) agreed.

- All 328 FARs contained the four-word Transport header `01 03 30 04`,
  monitor 99, the expected interface ID and the following Flow DSR at
  byte 20. All 207 tuples matched the traffic log. Each had one creation
  timestamp across its reports. The 116 control reports had consecutive
  sequence numbers 1–116 and no overlapping windows. The largest gap
  between control windows was 55.53 ms. All 2,312 control exchanges completed.
- All 100 instances of `dyn0` (indices 3–102) captured both IP families.
  Renumbering yielded `0,1`, `0,2` and `0,1` for each family. Both flows
  continued across three peer carrier cycles. All 20 longer cycle reports
  scored `0,1`. Of 180 short reports, 16 scored `0,1` and 164 scored
  `2,2`, consistent with reporting before or after address removal.
- All active samples had five threads and eight descriptors. All retired
  samples returned to four and seven. RSS after removal stabilized at
  20,228 KiB from cycle 3. Active peak was 22,276 KiB. The longest wait
  for retirement after the delete command returned was 516 ms.
- Metrics totaled 2,972 packets each way, 226,528 bytes forward and
  321,632 reverse. The 58 status MARs and one final STOP matched 5,944
  packets, 548,160 bytes, 207 creations and zero drops. No deltas remained
  for STOP. SIGTERM returned status 0. The test processes and links exited.

Stream SHA-256
`9c3f2431c4d04cd4deac4af227b33405730d15456eaca279d78c4d7893a1c05d`.
This qualifies virtual Ethernet on the tested revision. It excludes the
subsequent Linux cooked capture change `5ad409e`, physical adapters,
an extended soak and the full regression suite.

## V037

**2026-12-22 · OpenCode · `b9eaa13` and `5ad409e` · [009](findings.md#argus-520-009) and [010](findings.md#argus-520-010)**

Built clean exports on macOS arm64 and the Ubuntu arm64 guest from
[V032](#v032). The combined test tree `9fd34ce` is `5ad409e^{tree}`.
Ran the [batch test](../../../security-review/regression-tests/test_replay_batches.sh)
against the respective parents with `ARGUS_BIN` set to the old executable
before repeating it on the fixes.

**Transport.** With GCC 13.2 `-O2 -g`, the first new assertion failed on
`5df0f21` (`01 03 30 02`). In the V032 `babel.pcap` replay, `99`,
`99/ctl0` and `2001:db8::10` declared 2, 3 and 5 words. `b9eaa13` emitted
4, 4 and 7, with the next Flow DSR at file offsets 148, 148 and 160.
For each ID all 14 FARs matched byte for byte across optimized `b9eaa13`
and the default, optimized threaded and optimized non-threaded nanosecond
builds of `5ad409e`. The single-packet batch case also checks network-order
endpoints, sequence, Time, Context, Metric and STOP. See [V035](#v035) and
[V036](#v036) for the independent replay and live results.

**Linux cooked IPv6.** The cooked UDP pair yielded no flows on `b9eaa13`
on both platforms. On `5ad409e` the same pair and the two router
solicitations each yielded two distinct flows. Replayed the exact [V033
captures](#v033) in both macOS threading modes and under ASan/UBSan:

| Echo input | ID `0x1234` packets / bytes, forward and reverse | ID `0x5678` packets / bytes, forward and reverse | MAR packets / bytes |
| --- | --- | --- | --- |
| Linux cooked | 2 / 96, 1 / 48 | 1 / 48, 0 / 0 | 4 / 256 |
| Ethernet | 2 / 124, 1 / 62 | 1 / 62, 0 / 0 | 4 / 248 |
| Raw IPv6 | 2 / 96, 1 / 48 | 1 / 48, 0 / 0 | 4 / 192 |

Each stream recorded two creations, zero drops and one final STOP. The
batch test also checks reply-first direction and locality. With just the
first cooked echo, capturing 63 of 64 bytes produced no echo flow and
capturing all 64 produced ID `0x1234`. The same capture lengths gave the
same flow results with a reported wire length of 80; MAR bytes followed
the wire length. The PRP MAC v2 and supervision regressions passed.

**Builds and checks.** Used `make -j4` on macOS and `make -j3` on Ubuntu
after `CC=clang CFLAGS="-O2 -g" ./configure` or the corresponding GCC
command. Threaded builds used `touch .memory` before configuration. Ran
`sh security-review/regression-tests/run_all.sh`:

| Platform | Threaded, nanoseconds | `--without-threads --without-nanoseconds` |
| --- | --- | --- |
| macOS | 35/35 including 20/20 multi-source SLL stress iterations | 34/34 |
| Ubuntu | 34/34 | 34/34 |

Used `SKIP_STRESS_TEST=1` except for threaded macOS. On Ubuntu the default
threaded build also passed interface status, batch and PRP MAC v2. The
optimized `--without-threads` nanosecond build passed the five CI scripts
and PRP MAC v2. The macOS [CI sanitizer build](../../../.github/workflows/ci.yml)
passed batch, locality, PRP MAC v2, PRP supervision, configuration, sFlow
registry and event output, plus all 735 saved corpus inputs. Alignment
instrumentation was disabled and the targeted scripts disabled leak detection.

For a short output timing check, generated 40,000 Ethernet frames with the
batch test's `packet(i)` and fractional timestamp `10*i` microseconds for
`i=0..39999`. Used `-X -e 99 -H 65536 -S 60 -P 0 -r FILE -w -` and
alternated the V030 optimized threaded macOS binary and `5ad409e`. After
one warm-up each, median wall times over seven runs were 75.7 and 75.8 ms.
First and last runs had identical FAR bytes and 40,000 packets, 1,680,000
bytes, 40,000 creations and zero drops through STOP. Sustained live
performance and physical adapter turnover remain open.

Repeated the [V009](#v009) `make dist`, unpack, default macOS build,
`make install` and `make install-doc` into a fresh staging directory.
Both C files and the release notes matched `5ad409e`; the notes and both
manuals were installed. The staged sensor passed the batch replay.
Test RC archive SHA-256:
`6e743dc276f97b1e7e4de4c0f28ade0535d9d05714b0f6773fe7eeb56d5ed7f0`.

For a packet dump check, used `-X -F dump.conf -H 16 -e 99 -r input.pcap -w -`
with `ARGUS_PACKET_CAPTURE_FILE=saved.pcap`. The sanitizer build preserved
both original cooked IPv6 UDP frames and a cooked IPv4 UDP packet. Adding
`ARGUS_PACKET_CAPTURE_ON_PROTO=udp` preserved the IPv4 frame, but the
IPv6 pair produced no dump file on either `5df0f21` or `5ad409e`. This
optional dump filter needs separate follow-up. The flow and MAR checks
above use unfiltered output.

The [previous hosted run](https://github.com/openargus/argus/actions/runs/50987777528)
on `5df0f21` finished with six passes and a cancelled macOS corpus job.
Recheck [005](findings.md#argus-520-005) on the published candidate.

## V038

**2026-12-22 · Independent Codex review of `5df0f21..5ad409e` · Both fixes passed**

Clean macOS arm64 exports with Apple Clang 21 `-O2`, threads and
nanoseconds. Batch replay, PRP MAC v2 and supervision passed. All five
monitor ID types produced byte-identical FARs against the Clang baseline.
A separate serializer check covered 24 combinations twice, varying
interface, sequence and binary sub-agent IDs. It confirmed Transport
lengths, network order and the following DSR boundaries.

Four short cooked IPv6 cases changed from zero to six flows across 11
packets: 528 flow bytes, 704 capture bytes, zero drops and one STOP per
replay. The parser saw 64 bytes at capture, 62 after replacing the cooked
header and 48 at IPv6. PRP IPv4 accounting matched the parent. The IPv6
LAN A/B pair reported 500 µs skew, 108 flow bytes and 140 capture bytes.
See [V035](#v035)–[V037](#v037) for GCC and live coverage.

**OpenCode follow-up `3679eb6`.** The review identified four unchecked
interface bytes. The test now replays `input.pcap` by basename and requires
`icap` for both `99` and `99/ctl0`, preserving the observed file-derived
ID. It also compares 63- and 64-byte snapshots of the same cooked echo.
The revised batch test passed on the macOS debug build and all four V037
macOS binaries, including the staged sensor. The Ubuntu guest was suspended
before these additional assertions; the sensor code is unchanged.

## V039

**2026-12-22 to 2026-12-23 · Codex · P3b passed on Ubuntu at `5ad409e`**

Clean Ubuntu 24.04 arm64 export of `5ad409e2332e12a11c4985b0cc3615401a832d64`.
GCC 13.2, libpcap 1.10.4, threads, nanoseconds and allocation tracking.
Binary SHA-256
`22aefb91aaf43f85ae43227c5b9974f86a9e77207cbfb53a9e15c210d6bdb367`.
The working tree at `d1f50c1` adds test and documentation changes since
the sensor revision. The [Linux runner](../../../security-review/regression-tests/fixtures/p3b-linux.py)
and [monitor](../../../security-review/regression-tests/fixtures/p3b-monitor.py)
use the P3a helpers in the same directory. To reproduce with Python 3.12
and iproute2, build in the clean sensor tree and point `fixtures` at the
directory containing all four helpers.

```sh
touch .memory
CC=gcc CFLAGS="-O2 -g" ./configure
make -j4
sensor="$PWD/bin/argus"
cd "$(mktemp -d)"
sudo unshare --net /usr/bin/python3 -I "$fixtures/p3b-linux.py" "$sensor"
```

Started at 06:42:56 UTC in an isolated network namespace under a transient
systemd unit. Two veth pairs connect to an isolated UDP echo peer. Each
second per family, 40 exchanges use a persistent tuple and 10 use fresh
tuples. Ports recur after 60 seconds with a 10-second IP idle timeout.
The threaded sensor captures `udp and port 32100` on `ind:all` with monitor
99, locality and creation time enabled, five-second FAR and MAR intervals,
8,192 buckets and an 8,192-flow limit. Each hour a loopback TCP reader
stops reading for 90 seconds after startup and then disconnects. The
runner samples the send backlog and checks file and socket delivery.

| Elapsed | Echo pairs | Matched output lengths (bytes each) | Completed stalls | RSS (KiB) | CPU seconds | Drops / wire errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 h | 360,000 | 9,776,820 | 1 | 14,592 | 13.48 | 0 / 0 |
| 6 h | 2,160,000 | 58,726,016 | 6 | 14,976 | 68.57 | 0 / 0 |
| 12 h | 4,320,000 | 117,465,136 | 12 | 14,976 | 146.31 | 0 / 0 |
| 24 h before shutdown | 8,640,000 | 234,943,508 | 24 | 14,976 | 303.52 | 0 / 0 |

**Continuity and output.** Across 1,444 samples, the sensor held five
threads and nine descriptors, rising to ten descriptors with the extra
reader. RSS stayed at 14,976 KiB from hour six through hour 24. The
longest MAR gap was 5.137 seconds. Both healthy outputs advanced between
every pair of samples. In all 24 pauses the TCP send queue reached
230,304–242,088 bytes and both healthy outputs grew by equal amounts
(231,328–244,944 bytes per pause). The sensor log was empty.

**Final accounting.** SIGTERM to the isolated sensor returned exit 0 at
06:42:57 UTC on December 23. The file and drained socket each contained
234,957,108 bytes with SHA-256
`9d6ad12a67517c674f49e1a3a9f3116d87708715315544264b69c9182a3cc9a9`.
The 17,121 status MARs and one terminal STOP reconciled 17,280,000
packets, 1,728,000,000 Ethernet bytes, 1,728,002 flow creations and
1,762,335 FARs with zero drops. STOP contributed 166 packets, 16,580
bytes and three creations. Both queue depths were zero at STOP.

| Interface | Family | FARs | Packets each way | Request bytes | Reply bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| `ctl0` | IPv4 | 881,176 | 4,320,000 | 319,680,000 | 457,920,000 |
| `dyn0` | IPv6 | 881,159 | 4,320,000 | 406,080,000 | 544,320,000 |

An independent read of the entire v5 file matched all 1,202 sender
tuples in `sender.json`, including port reuse, directional counts and
locality `0,1`. Per-interface sequences started at one with no gaps.
The continuous IPv4 and IPv6 flows each retained one creation time
across 17,176 and 17,159 reports respectively, with no overlapping
reporting windows. No records followed STOP.

**Separate macOS observation.** The existing sensor was an unpinned
build. A read-only subscription received 17,126 status MARs in 24 hours
over one connection, with no monitoring errors and a maximum gap of
5.147 seconds. Three intervals reported 15, 25 and 15 drops, totaling
55. Aggregate MARs do not establish which interface dropped packets
or why. The extra 15 minutes of observation showed no additional drops.
Descriptor counts were unavailable. The installed sensor stayed running.
Review those drops separately if qualifying that deployment.

This run excludes physical adapter changes, throughput limits and a
full regression rerun. It qualifies the controlled Ubuntu workload only.

## V040

**2026-12-23 · Codex · P3c passed for the agreed virtual-interface scope**

The maintainer accepts virtual interface changes for 5.2.0 because a
spare physical adapter is unavailable. The release check covers removal
and restoration, loss and return of carrier, IPv4 and IPv6 renumbering,
control-flow continuity, locality, capture accounting and shutdown.
It does not establish behavior for hot-plug hardware, drivers or firmware.

**Revision review.** The published RC is
`239d2dbebbd0a4d01b29687594a7236f1d6e6ed4`. Since [V036](#v036) at
`b9eaa13`, the production diff changes Linux cooked input length handling
and its PRP trailer adjustment. Neither change affects the Ethernet veth
path. Since [V039](#v039) at `5ad409e`, only documentation and tests
changed. The 24-hour result carries forward without a new soak.

**Virtual interface evidence.** [V034](#v034) and [V036](#v036) exercised
100 veth cycles each. Reran the published
[decoder](../../../security-review/regression-tests/fixtures/p3a-check.py)
with `python3 -I p3a-check.py DIRECTORY` against the saved V036 sender
log and stream after matching its SHA-256. All 100 cycles, 207 creations,
328 FARs, 5,944 packets and 548,160 bytes reconciled through one STOP,
with no drops. Control traffic progressed and every retirement returned
to four threads and seven descriptors. This was a recheck of V036,
not a new capture on `239d2db`.

**Fresh builds and live control.** On macOS arm64 (Apple Clang 21)
and Ubuntu arm64 (GCC 13.3), used clean `git archive 239d2db` exports,
`touch .memory`, `CFLAGS="-O2 -g" ./configure` and `make -j4` with the
respective compiler. Threads, nanoseconds and allocation tracking were on.
Ran the following from each build root. All four sensor checks passed.
The macOS inventory test required access to the native event socket.
Its synthetic notifications cover detach, attach, carrier and address
events without modifying host interfaces.

```sh
sh security-review/regression-tests/test_interface_status.sh
sh security-review/regression-tests/test_locality.sh
sh security-review/regression-tests/test_replay_batches.sh
sh security-review/regression-tests/test_sensor_configuration.sh
```

Repeated the [V027](#v027) IPv6 loopback control on macOS for 30 seconds,
one 32-byte request and one 64-byte reply every 20 ms. Used `-X -F control.conf
-p -i ind:all -H 1024 -e 99 -S 2 -M 3 -w output.argus -P 0` followed by
the V027 two-port loopback filter. Enabled locality and creation time,
with a one-second fallback scan interval. All 15 FARs retained `lo0`,
locality `0,0`, consecutive sequences and a single creation time. Each
direction counted 1,500 packets, 120,000 request bytes and 168,000 reply
bytes. MARs including the final STOP totaled 3,000 packets, 300,000 bytes
including loopback framing, one creation and zero drops. Exit status 0.

**Hosted CI and project review.** [Run 51333622457](https://github.com/openargus/argus/actions/runs/51333622457)
passed seven of seven jobs for this SHA. Both sensor suites passed 35/35
scripts and 20/20 stress iterations. The macOS sanitizer job replayed
735 inputs. Both build jobs and both non-threaded precision jobs passed.
The project had no open GitHub issues or pull requests at review time.
Findings 001–010 were verified or closed. See [V041](#v041) for the
remaining packet dump discrepancy.

**Client boundary.** On macOS the optional locality round trip passed with
both 5.0.4 and 5.2.0 binaries when correction was disabled. Default
correction in the local 5.2.0 `ralabel` reversed scores on IPv4 UDP rows.
The Ubuntu distribution's 3.0.8.2 client stopped before rewriting because
`/usr/argus/local.addrs` was missing. See the [client handoff](client-handoff.md#endpoint-locality-client-release-action).
No clean client build or final distribution approval was performed.

## V041

**2026-12-23 · Codex · [011](findings.md#argus-520-011) confirmed on `239d2db`**

Rechecked the [V037](#v037) optional raw dump discrepancy with both
[V040](#v040) builds. Used synthetic Ethernet and Linux cooked v1
captures. For each link type, use an IPv4 UDP packet, the IPv6 UDP
packet and the ICMPv6 router solicitation from the first sender in
the [batch fixture](../../../security-review/regression-tests/test_replay_batches.sh).
The IPv4 control is an empty UDP datagram from 192.0.2.10 port 12000
to 192.0.2.77 port 9000. Replay each UDP family alone and the three
packets in forward and reverse order. Use fresh directories with
`input.pcap` passed by basename.

```sh
printf '%s\n' ARGUS_PACKET_CAPTURE_FILE=saved.pcap ARGUS_PACKET_CAPTURE_ON_PROTO=udp > dump.conf
"$sensor" -X -F dump.conf -H 16 -e 99 -r input.pcap -w - > output.argus
```

Compare `saved.pcap.input.pcap` by frame bytes and order, repeating with
the second configuration line omitted. All unfiltered dumps preserved
the original frames. With UDP selection, both link types saved IPv4 UDP
alone and omitted IPv6 UDP alone. Mixed Ethernet dumps saved only IPv4
UDP. Mixed cooked dumps contained either all three frames or only IPv4
UDP depending on order. Both platforms agreed. Every mixed replay
produced three FARs and three packets through STOP, with 166 capture
bytes on Ethernet and 172 on cooked input. Review the per-packet match
state in `ArgusSllPacket()` and the IPv6 branch in `ArgusProcessPacketHdrs()`.
No sensor change was made in this review.

## V042

**2026-12-23 · OpenCode · [011](findings.md#argus-520-011) local fix and trial RC on `239d2db`**

Used clean `git archive 239d2db` exports with the working copies of
`argus/ArgusModeler.c` (`552814a`), `argus/ArgusSource.c` (`35abd4a`)
and the [batch regression](../../../security-review/regression-tests/test_replay_batches.sh)
(`ed11c8a`). These are `git hash-object` file IDs. On both platforms,
setting `ARGUS_BIN` to the unmodified threaded binary failed the new test
on the single 62-byte Ethernet IPv6 UDP frame: no dump was created.

Repeated [V041](#v041) in both orders. The baseline kept only IPv4 UDP
on Ethernet and either all three frames or only IPv4 UDP on Linux cooked
input. With the fix, `ARGUS_PACKET_CAPTURE_ON_PROTO=udp` saved exactly
the two UDP frames in input order. Omitting the directive saved all three.
Compared the original link headers, captured and wire lengths, timestamps
at the dump's precision and every packet byte. All three FARs matched
the baseline byte for byte. Each stream ended with one STOP and totaled
three creations, three packets, zero drops and 166 Ethernet or 172 cooked
bytes.

The regression also checks each family alone, ICMPv6 alone (no UDP dump),
UDP after IPv6 Destination Options and the original PPP serial and Cisco
HDLC headers. A separate replay inserted an eight-byte Hop-by-Hop header
before Destination Options. With the IPv4 and ICMPv6 controls, `ip` kept
only IPv4, `udp` kept both datagrams and `tcp` kept none on both platforms.

**Builds.** Used `touch .memory`, `CFLAGS="-O2 -g" ./configure` with the
options below and `make -j4` on macOS arm64 (Apple Clang 21) or `make -j2`
on Ubuntu 24.04.5 arm64 (GCC 13.3, libpcap 1.10.4). Ran
`sh security-review/regression-tests/run_all.sh` for nanosecond builds
and `sh security-review/regression-tests/test_replay_batches.sh` for
microsecond builds.

| Platform | Threaded | `--without-threads` | `--without-threads --without-nanoseconds` |
| --- | --- | --- | --- |
| macOS | 35/35 including 20/20 multi-source SLL stress iterations | 34/34 | Batch passed |
| Ubuntu | 34/34 | 34/34 | Batch passed |

Used `SKIP_STRESS_TEST=1` except on threaded macOS. The Ubuntu guest
lacked Clang for the stress build. The macOS [CI sanitizer flags](../../../.github/workflows/ci.yml)
passed batch, protocol, GRE, PPP/HDLC, PPP/SLIP, ENC/NULL, FDDI, ERF/DAG,
radiotap, encapsulation and both PRP tests, plus all 735 saved inputs.
Alignment instrumentation was off and the sensor scripts used
`ASAN_OPTIONS=detect_leaks=0:halt_on_error=1`.

**Trial packaging.** Repeated the [V009](#v009) distribution procedure
with the updated release notes (`f5a7b4f`). The same `argus-5.2.0.rc.tar.gz`
from macOS (SHA-256 `427e5f6c0c90b461ce0999a59b5368949493591f037a829e378f49f824e51d3f`)
built and installed into fresh staging directories on both platforms.
Checked both C files, the installed notes and manuals. Each staged sensor
passed the batch test and produced 1,840 bytes for `babel.pcap`.
No new live soak, hosted run, independent verification or final artifact
approval in this check.

## V043

**2026-12-23 · Codex · Independent verification of [011](findings.md#argus-520-011) in `dff2c89`**

Compared clean exports of `239d2db` with copies containing the five
implementation, regression and release note files committed in
`dff2c890ff8d643869f032f6a6ad680869d0533d`. Compared the tested files
against the commit inputs with `cmp`. The source and regression blob
IDs match [V042](#v042). Reviewed the common libpcap dispatch reset
and matching at the IPv6 base and extension headers.

Built all six baseline and six patched binaries from scratch on macOS
arm64 with Apple Clang 21 and Ubuntu arm64 with GCC 13.3. Used
`touch .memory`, `CFLAGS="-O2 -g" ./configure` and `make` with three
configurations on each host. Tested threaded nanoseconds, then
`--without-threads` with and without `--without-nanoseconds`.
From each patched tree, the first command below failed on the missing
62-byte Ethernet IPv6 UDP dump in every baseline. The second passed
on every patched binary.

```sh
ARGUS_BIN="$baseline/bin/argus" sh security-review/regression-tests/test_replay_batches.sh
sh security-review/regression-tests/test_replay_batches.sh
```

**Independent capture comparison.** Generated ten packet sequences
for each of Ethernet and Linux cooked v1. Use one IPv4 UDP packet
(`4`), IPv6 UDP directly (`6`), after Destination Options (`d`),
after Hop-by-Hop and Destination Options (`h`) and an ICMPv6 echo
control (`i`). Give each UDP variant a separate port. Test each alone,
then `46i`, `i64`, `4i6idihi4`, `ihidi6i4i` and `h6id46h`, reusing
the same tuples on repeats. Advance packet timestamps by 6,711 µs.

Replay by basename with `-X -F sensor.conf -e 99 -P 0 -S 60 -M 0 -H 16
-r source.pcap -w -`. Set `ARGUS_PACKET_CAPTURE_FILE=keep.pcap` and
repeat with `ARGUS_PACKET_CAPTURE_ON_PROTO` absent, `udp`, `ip` and
`tcp`. Expect all frames, UDP frames only, IPv4 only and no frames
respectively. Compare the original link type, timestamps normalized
to nanoseconds, captured and wire lengths, order and all frame bytes.
Compare complete serialized FARs to the original binary on the same
input and sum status and STOP deltas.

Each baseline missed the UDP selection expectation on 16 of 20 inputs.
All 480 patched replays passed. All 1,248 FAR comparisons matched byte
for byte. Packet, byte and creation totals reconciled with zero drops
and one terminal STOP per replay. The threaded macOS suite passed
35/35 with 20/20 concurrent SLL stress iterations. Threaded Ubuntu
passed 34/34 with `SKIP_STRESS_TEST=1` because Clang was unavailable.
This independent check did not repeat the staged installation, the
full sanitizer corpus or the 24-hour soak.

## V044

**2026-12-31 · OpenCode · Implementation checks for [012](findings.md#argus-520-012)**

Candidate `54b0709a69f1f86e90509714747d747e3982f0ab` on `strix_12_31`,
base `47b2755`. Finding numbers below refer to Strix `argus_7a04`, not the
December 17 assessment. These are local engineering checks, not an independent
rerun of the assessment.

| Build | Result |
| --- | --- |
| macOS arm64, Apple Clang 21, threaded nanoseconds | `sh security-review/regression-tests/run_all.sh`: **37/37** including 20/20 concurrent SLL iterations. The service test exercised unprivileged startup and skipped root credential changes. |
| macOS arm64, `--without-threads --with-sasl` | **36/36**, `SKIP_STRESS_TEST=1`. Nonblocking logins progressed on the inline output path. |
| Debian 12 arm64, GCC 12, `--with-sasl`, threaded nanoseconds, TCP wrappers available | Clean source archive: `test_service_startup.sh` as root, then **36/36** as `nobody` with stress skipped. An initial minimal image passed 35/36: `getprotobyname("udp")` requires the system protocol database. Installing Debian's `netbase` in the test image provided UDP 17; the unchanged candidate passed. |
| Debian 12 arm64, `--without-threads --without-nanoseconds --with-sasl` | Startup, SASL, fragment capture, capture wire records, NetFlow datagrams and sFlow exporter registry scripts **6/6**. |
| Debian 13 s390x (emulated big-endian), GCC 14.2, `--without-threads` | Built from `git archive 54b0709`. `test_capture_wire_records.sh` and `test_ipv4_fragment_capture.sh` passed, including both IS-IS LSP sequence/checksum checks, subsequent DSR boundaries and interleaved IPv4/IPv6 fragment summaries. |
| macOS arm64, threaded ASan/UBSan | `test_capture_wire_records.sh`, `test_protocol_read_bounds.sh`, `test_ipv4_fragment_capture.sh`, `test_netflow_datagram_bounds.sh` and `test_sflow_exporter_registry.sh` passed. `sh security-review/fuzz/build.sh plain` and replay of all **735** files under `corpus`, `crashes` and `regression-corpus` passed. Alignment sanitizer excluded in both builds. |

**Input, wire format and accounting (#1–3, 5–9, 11, 18–21, 23).**
`test_capture_wire_records.sh` checks the same IPv4/UDP key under Juniper,
Cisco HDLC, ARCNET, ATM and PPPoE. The Prism and AVS cases compare management
and data frames with ordinary WLAN input, including a capture through the MAC
header only. TCP options do not contribute user bytes. `test_protocol_read_bounds.sh`
checks PPPoE length and both forms of UDT ACK on complete backing arrays with
independent capture bounds. The IPv4/IPv6 fragment script checks interleaved
IDs, counts, reordering, distinct Flow and Network qualifiers, DSR lengths and
padding. The IS-IS fixtures check sequence `0x12345678`, checksum `0x1248` and
the following DSR. `ra`/`radsrs` from clients checkout `f810a108` read the
streams through STOP. See the [client handoff](client-handoff.md#december-31-strix-sensor-changes)
for ASNs, raw sFlow and the **open fragment canonical decoding issue**.

**sFlow exporter lifetime (#4, 14).** The live and offline registry tests check
that empty datagrams do not claim slots, active exporters survive capacity
pressure and a new sampled identity can replace an idle one. Comparing the
three-source `idle.pcap` with limits two and three gave identical MAR totals
through STOP: three input packets, 546 bytes, four flows, five records. In
separate `-D 4` replays with zero, one and eight sampled identities at default
table size, the main table used 16,777,216 buckets and each exporter used
65,536. Peak RSS was 9,289,728 / 18,448,384 / 82,329,600 bytes; bucket bytes
alone do not describe exporter cost. With `ARGUS_GENERATE_HASH_METRICS=yes`,
the `raw` fixture's IPv6 hash was `365150254` for both `-H 65536` and `-H 131072`;
its exported indices were `54769` and `117519`, respectively, while each exporter
table stayed at 65,536 buckets. Host firewalls remain responsible for
sender access policy per the [maintainer decision](findings.md#argus-520-012).

**Startup and listeners (#10, 12, 13, 15, 16, 22).** Debian's root service
test checked both real/effective ID mismatches before reading a configuration;
initial and rotated files and the Unix socket belonged to `nobody`. The event
reported only the account's primary group, or only `daemon` with explicit `-g`.
A second launch left the first socket reachable. Two daemons held distinct PID
slots; each released its slot and wrote one terminal STOP. The fixture overrides
only the socket directory so it can run without changing `/var/run`. The SASL
test checks credentials and that a second client receives its mechanism list
while the first login is pending; the first connection expires on its own.

**NetFlow allocation and healthy delivery (#17).** `test_netflow_datagram_bounds.sh`
checks the datagram expansion ceiling independently of destination pressure.
On threaded macOS the default ratio admitted 674 records in the dense fixture;
raising the ratio admitted the existing 1,024-record ceiling. In the following
measurements `-X -H 64 -P 0 -M 0`, `ARGUS_NETFLOW_QUEUE_BYTES=65536` and
`/usr/bin/time -l` were used. Repeat the single data datagram in `paced_output`
at its original timestamp, keeping the template valid. Use a fresh output file
and, for the stalled case, add `-w -` without reading stdout. Parse the file
through EOF. Each file contained every admitted import and exactly one terminal
STOP. The sensor returned 1 for the failed output and 0 with only a healthy file.

| Importers × records | Stalled stdout | Peak RSS (bytes) |
| --- | --- | ---: |
| 1 × 4,096 | no / yes | 9,273,344 / 9,437,184 |
| 1 × 65,536 | yes | 9,338,880 |
| 1 × 262,144 | yes | 9,306,112 |
| 4 × 4,096 | no / yes | 11,337,728 / 11,403,264 |

For the four-input check, supply four distinct `cisco:` paths after `-r` and
set the destination AS in their data records to `4200000017` through
`4200000020`. Both files contained 4,096 imports from **each** input. The
configured threshold bounds admission, not total RSS; workers, an output batch
and individual destinations hold separate allocations.

Big-endian coverage is limited to the two wire and fragment scripts above.
No new long-duration soak, hosted CI run, artifact qualification or independent
sign-off is claimed on this branch.

## V045

**2027-01-01 · OpenCode · Linux interface reporting and live capture**

`interfaceStatus` at `bcec4c23335652161adb46d7184a4c27a5611d98` with the
inline timer fix and busy-capture fixture subsequently committed as `6795855`
and the corpus build changes as `c4bcd81`.
`git hash-object` matched the host and guest copies of `argus/ArgusSource.c`
(`012cb6a`), `argus/ArgusSource.h` (`68a1ddb`), `tests/interface-mar.c`
(`c13680c`) and `security-review/fuzz/build.sh` (`24e643e`). The comparison
builds restored both `ArgusSource` files from `bcec4c2`. These are local
implementation checks on Ubuntu 24.04.5 LTS arm64 under Parallels, Linux
6.8.0-163-generic, GCC 13.3, libpcap 1.10.4. Live traffic was confined to
fresh network namespaces. The sensor used v5 framing throughout.

**Builds.** Separate source copies, `CFLAGS='-O2 -g' ./configure` with
each combination of `--without-threads` and `--without-nanoseconds`, then
`make -j3`. Checked both macros and allocation tracking in `argus_config.h`.
Run `sh security-review/regression-tests/run_all.sh` unprivileged. The
default passed 38/38 including 20/20 eight-source stress iterations. The
other three passed 37/37 each with `SKIP_STRESS_TEST=1`. Reran the skipped
credential transition as root with `unshare --net sh security-review/regression-tests/test_service_startup.sh`
in all four builds. Socket and output ownership, rotation, PID slots, final
STOP and threaded event UID/group checks passed. A separate `--with-sasl`
and `--with-wrappers` build using private dependency prefixes passed the
SASL, TCP wrapper and interface MAR scripts.

**Sanitizers.** Clang 18.1.3 ASan/UBSan, alignment checks excluded.
`test_interface_mar.sh` passed on the default and inline microsecond builds.
With TI-RPC installed, the corpus build initially stopped at `rpc/types.h`
in `common/argus_util.c`. The harness now takes the configured include and
link options from `config.status`, including `-I/usr/include/tirpc` and
`-ltirpc` here. `sh security-review/fuzz/build.sh plain` and the
[saved corpus replay](../../../security-review/fuzz/README.md#running-locally)
passed 735/735 each on default Ubuntu, Ubuntu with SASL and wrappers, and
default macOS 27.3 arm64.

**Sustained capture.** In `unshare --net`, bring up `lo`. Set monitor ID
`42`, `ARGUS_MONITOR_ID_INCLUDE_INF=yes` and the [ten-second example](../../../docs/configuration.md#output).
Use `-F sensor.conf -i lo -S 5 -M 5 -w <fresh-file> -- <filter>` with a
capture filter matching one UDP pair on 127.0.0.1. Start sending after
450 ms. Receive each eight-byte datagram, delay 1 ms and repeat for 21 s.
Wait 300 ms before SIGTERM. Compare v5 observation times with START and
sum ordinary STATUS and STOP counters independently of the FARs.

- All four builds reported INITIAL and two PERIODIC observations for
  `42/lo` at 10.039–10.103 and 20.060–20.188 s. Each accounted for 17,008
  packets and 850,400 bytes in five FARs and in management totals, zero
  drops and one terminal STOP. With `ARGUS_SETUSER_ID=nobody` and
  `ARGUS_SETGROUP_ID=nogroup`, all four also captured 3,236 packets in
  four seconds with empty supplementary groups and no effective capabilities.
  Output creation required a directory writable by the service account.
- A second 21 s run sent 16,632 packets to both inline revisions. The
  original nanosecond sensor emitted one periodic observation at 18.533 s;
  the microsecond sensor emitted two at 10.525 and 21.553 s. Both also
  emitted RESYNC without a pause. The corrected pair emitted only INITIAL
  and two periodic observations near 10.11 and 20.20 s. With interval
  `0.5`, `-S 1 -M 1`, six seconds and 4,819 packets, each original emitted
  one periodic observation and each corrected build emitted 12.
- With the same two reporting options and `ARGUS_GENERATE_LOCALITY=yes`,
  `-X -F sensor.conf -e 42 -r security-review/regression-tests/fixtures/babel.pcap -w <fresh-file>`
  produced 14 byte-identical FARs per before/after pair, 25 packets,
  2,896 bytes, zero drops, no interface MARs and one terminal STOP.

**Removal and restoration.** Use the [P3a driver](../../../security-review/regression-tests/fixtures/p3a-linux.py)
with `ARGUS_MAR_INTERFACE_INTERVAL=10` and `ARGUS_MAR_INTERFACE_REPORTING=yes`
added to its generated `sensor.conf`. Run in a fresh directory per build:

```sh
sudo unshare --net python3 -I /path/to/p3a-linux.py /path/to/bin/argus
python3 -I /path/to/p3a-check.py run-*
```

| Threaded precision | Cycles | Control reports | FARs | Packets | Bytes | Flows | Drops | STOP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Nanoseconds | 100 | 112 | 324 | 5,792 | 534,480 | 207 | 0 | 1 |
| Microseconds | 100 | 117 | 329 | 5,974 | 550,860 | 207 | 0 | 1 |

Both matched the UDP sender and echo counts by direction and retained one
creation time per flow. All 180 short-flow reports per run kept locality
`0/1` through retirement. Threads and descriptors returned to 4 and 7 after
every deletion. Peak sampled RSS was 22,500 and 22,496 KiB, respectively.
In addition to the P3a decoder, check [interface bodies](../../../docs/data-model.md#interface-observations)
by run, name and index. Each run had 100 INITIAL and 100 empty REMOVE
observations for `99/dyn0`, indices 3–102. The first cycle showed all three
carrier down/up pairs, IPv4 `/24` → `/32` → `/24`, IPv6 `/64` → `/128` →
`/64` and the link-local scope index. `ctl0` and `lo` each had 11 periodic
observations. No missing interface sequences or records after STOP.

**Ordering and multipart delivery.** With the P3a peer and a fixed `dyn0`,
use monitor `99`, include the interface ID, retain the driver’s locality,
creation time and scan settings, and set `-S 30 -M 5`. Send five IPv4 and
five IPv6 echo requests per burst on ports 32300/32301 before a two-second
peer outage, after recovery and after restoring the original addresses.
Between the last two bursts, switch to the driver's `.11` and `::11` host
prefixes, MTU 1400, and add `203.0.113.1` through `.17` as `/32` addresses
with `dyn0:qa1` through `dyn0:qa17` labels. Send five requests per family
on 32302/32303. Keep the assignments through the ten-second deadline,
then restore MTU 1500 and the original assignments. Stop before 30 seconds.

All four builds delivered the two original FARs before the carrier pair,
15 packets each way per flow, then the new inventory before both new FARs.
The 21-address observations arrived in consecutive 16+5 parts. The original
flows retained `0/1` locality; the host-prefix flows had `0/2`. Totals were
80 packets, 8,000 bytes, four flows, no drops and one terminal STOP.

**Brief outages and resynchronization.** Compare `ip -ts monitor link dev dyn0`
with byte 131 across successive observations. Set the peer down for 80 ms
and up for 1.5 s six times. With both ends in one namespace, both threaded
builds matched all six down/up pairs. Some carrier changes appeared in
CHANGE instead of LINK_EVENT. With the peer in a separate namespace, the
kernel monitor and both threaded builds showed only three down/up pairs.
The inline builds with one-second scans saw one pair and zero pairs,
respectively. These counts depend on scheduling and kernel notifications.

Pause all four builds with SIGSTOP at about 2.2 s, change carrier and add
`192.0.2.44/24` during the 5.4 s pause, then SIGCONT. With transitions enabled,
RESYNC included the new address at 7.62–7.93 s; with transitions disabled
only INITIAL and PERIODIC appeared. All retained the periodic deadline
at 10.12–10.44 s. See the [reader checks](client-handoff.md#interface-mar-review).

Scope follows [V040](#v040) for virtual links. No physical device, new
24-hour soak, hosted CI, updated client/relay, final archive or independent
release verification was exercised here.

## V046

**2027-01-01 · OpenCode · Integrated sensor and December 31 Strix regression checks**

The [PR #63 merge](https://github.com/openargus/argus/pull/63)
`c906314a3fc23624703c6c967494e9a283e8df4f` passed [seven hosted CI jobs](https://github.com/openargus/argus/actions/runs/53183256512)
and [three CodeQL analyses](https://github.com/openargus/argus/actions/runs/53183255951).
No code scanning alerts were open on `main` at review. Alert #22 was dismissed
as used in tests: on Ubuntu the P3a/P3b UDP sockets existed only in the
isolated peer namespace before and after adding the virtual links.

`5425f9b7d21d4f235a125f255290a47c07293b30` changes only `VERSION`, the top-level
Makefile version, `INSTALL` and the release notes. Use separate `git archive`
exports and `CFLAGS='-O2 -g' ./configure`, `make -j4` (Ubuntu: `-j2`), then
`sh security-review/regression-tests/run_all.sh`. The results below are
implementation-side checks for [012](findings.md#argus-520-012). The
independent review and release PR checks are still open.

| Build at `5425f9b` | Result |
| --- | --- |
| macOS 27.3 arm64, Apple Clang 21; Ubuntu 24.04.5 arm64, GCC 13.3, libpcap 1.10.4 | Default threaded nanoseconds: 38/38 scripts per host, including 20/20 concurrent SLL iterations each. The unprivileged runs skip the credential change. |
| Ubuntu, `--without-threads --without-nanoseconds --with-sasl=PREFIX --with-wrappers=PREFIX` | SASL, TCP wrappers, capture wire records, protocol read bounds, fragment capture, interface MAR, sFlow exporter registry and NetFlow datagrams passed (8/8). Both optional features confirmed in `argus_config.h`. |
| macOS, Clang ASan/UBSan with [CI flags](../../../.github/workflows/ci.yml) | The same six sensor tests excluding SASL and wrappers passed. `sh security-review/fuzz/build.sh plain` and all 735 inputs under `corpus`, `crashes` and `regression-corpus` passed. Alignment checks excluded; `detect_leaks=0` on sensor scripts. |

Use `sh security-review/regression-tests/test_NAME.sh` for the scripts below.
Finding numbers refer to Strix `argus_7a04` as in [V044](#v044).

| Numbers | Checks and observations |
| --- | --- |
| 1, 2, 3, 6, 7, 9 | `capture_wire_records` recovered the UDP key or WLAN identity. With each [V047](#v047) staged binary, saved the complete UDP frames from the same fixture as separate `input.pcap` files at second 1000, `ARGUS_PACKET_CAPTURE_FILE=saved.pcap`, `-X -F dump.conf -P 0 -H 16 -e 99 -r input.pcap -w -`. Eight original link types/lengths and frame bodies matched per host: Juniper 178/46, HDLC 104/32, ARCNET 7/31 and 7/34, ATM 100/36, Prism 119/204, AVS 119/128 and 163/128. Each stream ended in STOP. |
| 4, 14 | `sflow_exporter_registry` preserved active identities at capacity and admitted the third sampled exporter after idle reclamation. On macOS, `touch .debug` before configure; replay its `idle.pcap` with `-X -F LIMIT.conf -H 131072 -P 0 -M 0 -D 4 -r sflow:idle.pcap -w OUT`. `ARGUS_SFLOW_MAX_EXPORTERS=2` and `3` each yielded one 131,072-bucket main table, 65,536 buckets per exporter, three packets, 546 bytes, four creations, five FARs, zero drops and one terminal STOP. |
| 5, 11, 21 | `capture_wire_records` and `protocol_read_bounds` passed TCP options and payload, PPPoE declared length and both UDT ACK paths. |
| 8, 19, 23 | `netflow_datagram_bounds` verified 12 instances each of ASN pairs 64512/64513 and 64512/4200000017. `ipv4_fragment_capture` and `capture_wire_records` checked the interleaved trackers, qualifiers, IS-IS L1/L2 values and following DSRs described in the [handoff](client-handoff.md#december-31-strix-sensor-changes). |
| 10 | Ubuntu `sasl_authentication` passed credential success, rejection, second-client progress and expiry of a pending login. `tcp_wrappers` passed. Also passed in an optional-library threaded build at `c906314`. |
| 12, 13, 15, 16, 22 | Ubuntu root, `umask 022` then `unshare --net sh security-review/regression-tests/test_service_startup.sh` on both builds. Mismatched IDs were refused; listener collision, ownership, rotation, restart, PID locking and STOP passed. Threaded events ran as the service user with the expected groups. The first threaded run with the guest's `0077` umask prevented the dropped-UID subprocess from executing the temporary test binary. The rerun changed only the test shell's umask. |
| 17 | `netflow_datagram_bounds` admitted 674 records at the default expansion budget and 1,024 at the raised budget on both hosts. With a 65,536-byte queue threshold and unread stdout, the healthy file received 4,096 imports and one terminal STOP. The failed output produced the expected exit 1. |
| 18, 20 | `sflow_exporter_registry` confirmed both raw IP tuples, one packet and 500 bytes each (504 minus four stripped), offline and over loopback UDP. |

These checks do not repeat the original Strix scan, big-endian run or full
memory measurements from [V044](#v044). See [V045](#v045) for the four
threading and timestamp configurations on the interface changes.

## V047

**2027-01-01 · OpenCode · Source archive and installed sensor at `5425f9b`**

`argus-5.2.0.tar.gz`, 765,169 bytes, SHA-256
`5b853ce2963eac60bcc2af4766e363315933ead86f184d7c5cc90b9aaf994e75`.
On macOS, unpack `git archive 5425f9b` in a fresh directory, run
`./configure` and `COPYFILE_DISABLE=1 make dist`. All 205 regular files
matched the corresponding Git export byte for byte. `.threads` and executable
`configure` were present. No build products, engineering records or tests
were included. The hash identifies the saved archive; another `make dist`
can change tar metadata. Check the same bytes on both hosts.

```sh
shasum -a 256 -c argus-5.2.0.tar.gz.sha256
tar xzf argus-5.2.0.tar.gz
cd argus-5.2.0
./configure
make -j3
stage=$(mktemp -d)
make install install-doc DESTDIR="$stage"
export ARGUS_BIN="$stage/usr/local/sbin/argus"
"$ARGUS_BIN" -X -h
```

Both [V046](#v046) hosts reported `Argus Version 5.2.0`, threaded nanoseconds,
15 installed files and identical source/staged copies of both manuals, README
and release notes. Use a separate directory containing the regression tree
from `5425f9b`, `bin/argus` linked to `$ARGUS_BIN`, `argus` linked to the
archive's built `argus/`, and `security-review` linked back from the archive
root for the C fixture. The first attempt without the build links stopped
before `sensor_configuration` could link its helper. With the links in place
both hosts passed `sensor_configuration`, `resource_file_parser`,
`capture_wire_records`, `ipv4_fragment_capture`, `replay_batches`,
`sflow_datagram_bounds`, `sflow_exporter_registry` and `netflow_datagram_bounds`.

Replay `security-review/regression-tests/fixtures/babel.pcap` with `-X -r`
and a fresh `-w` file. Defaults gave 1,840 bytes; adding `-F` with the three
options below and `-P 0` gave 2,008 bytes. Repeating with `-X -F FILE -P 0
-e 99` and the archive's `support/Config/argus.conf` and `pkg/argus.conf`
gave 2,512 and 3,740 bytes respectively. All four cases on each host:
14 FARs, 25 packets, 2,896 bytes, zero drops, no offline interface MARs
and one final STOP. The macOS and Windows package samples were inspected
only. All four samples leave interface reporting and locality disabled.

```ini
ARGUS_MAR_INTERFACE_INTERVAL=10
ARGUS_MAR_INTERFACE_REPORTING=yes
ARGUS_GENERATE_LOCALITY=yes
```

**Ubuntu live check of the installed binary.** Follow [V039](#v039) in a
fresh namespace. In a copy of `p3b-linux.py` add the first two options above
to `sensor.conf` before `ARGUS_INTERFACE_SCAN_INTERVAL`; locality and
creation time are already enabled. Pass `150` as the duration. The staged
sensor (SHA-256 `8cabad6cdca841f21bff9e4efab99d81295994953385bb89e8ec5ae9adc76ec0`)
exited 0 after 15,000 exchanges. File and socket matched through STOP:
419,776 bytes each, SHA-256
`6e06635a418c32d75e432fd9d1b6d29cb7761a82509a1eec501f33fcb07e7c44`.
While a third client paused for 90 seconds, its send queue reached 236,784
bytes and both healthy outputs grew by 237,808 bytes.

A separate file parser matched all 1,202 sender tuples, per-interface
sequences, locality `0,1` and non-overlapping report times. Each continuous
flow retained one creation timestamp over 30 reports. `lo`, `ctl0` and
`dyn0` each had one INITIAL and 15 PERIODIC v2 observations, 10.017–10.085 s
apart. STATUS plus STOP accounted for 30,000 packets, 3,000,000 bytes,
3,002 creations, 3,060 FARs and zero drops. STOP included 44 packets,
4,320 bytes and 102 FARs; both queues were empty.

**Distribution scope.** Source only. The RPM spec expects a `.3.8` suffix
and missing `pkg/rhel` files. The Debian changelog still names `3.0.8-1ppa1`.
RPM, Debian, Docker, physical devices and client/relay acceptance were not
tested. Publication date and release decision remain with the maintainer.
Verify the approved revision against this archive and repeat qualification
for any replacement.

## V048

**2027-01-01 · OpenCode · 24-hour Ubuntu soak in progress**

Started 19:02:58 UTC on `c906314` using the allocation-tracked threaded
nanosecond build from [V039](#v039)'s procedure, GCC 13.3, Ubuntu 24.04.5
arm64. Binary SHA-256
`aa9bccdd85863dd54de887aab482245edb8d9ab13c18b05f1ad425656dccabe2`.
Use the [V047](#v047) fixture settings and duration `86400`. This run uses
the merged sensor with the RC version string. At ten minutes, 60,000
exchanges, 1,661,728 bytes on each output, one completed stall, zero drops
and zero wire errors. The final drain, interface observations, resource
trends and complete stream comparison are pending.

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

Ensure all [acceptance cases](findings.md) run through completion after fixes.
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
