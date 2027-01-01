# Engineering log

Append entries in chronological order. Keep current release status on the
[dashboard](releases/5.2.0/readiness.md).

## 2026-12-21 — Codex — Argus 5.2.0 baseline

**Branch** `argus-5.2.0.rc` at `625875f` with local changes.

- Reviewed the sensor architecture, flow and record lifetimes, build configuration
  and recent history. Updated [AGENTS.md](../AGENTS.md) and established the
  [shared records](README.md).
- Agreed to finalize the sensor first, targeting year-end 2026, then run a full
  client readiness cycle. Started the [client handoff](releases/5.2.0/client-handoff.md).
- Recorded four open review findings affecting the working tree and one CI
  coverage question. The [initial evidence](releases/5.2.0/verification.md#v001)
  is static. Sensor build, runtime and performance checks remain pending.
- [Documentation checks](releases/5.2.0/verification.md#v002) passed for
  local links, finding IDs and command syntax.

**Next** Coordinate the [open findings](releases/5.2.0/findings.md) with
OpenCode. Verify fixes on an identified candidate in an isolated checkout.

## 2026-12-21 — OpenCode — Interface-status integration review

The published RC (`625875f`) and `argus/interfaceStatus` (`2c43e3e`) each
have two commits since `830bce6`. A temporary `git merge-tree` preview found
conflicts in `argus/ArgusOutput.c`, `argus/ArgusSource.c`, `argus/argus.c`
and `docs/data-model.md`. Including the current working files also conflicted
in `docs/configuration.md` and `man/man5/argus.conf.5`. No merge, candidate
build or combined runtime check was performed.

**Next** Preserve the pending RC work and integrate in a separate worktree.
Review `1243075` (interface notifications and `ind:all` coverage) separately
from `2c43e3e` (withdrawal of the flow-cache supplement). Reconcile the latter
with the [client handoff](releases/5.2.0/client-handoff.md), and verify
interface churn, capture accounting and final output on the combined revision.

**Maintainer decision:** Include both interface-status commits. The 5.2.0
sensor must not emit the `ARGUS_DATASUP` flow-cache supplement. The
[client handoff](releases/5.2.0/client-handoff.md) now reflects that target;
integration and verification on the combined candidate are pending.

## 2026-12-21 — OpenCode — Combined interface-status candidate

Local checkpoints `679b5cf` (engineering records) and `d9968e5` (sensor,
configuration and tests) preserve the RC work. Integration commit `0b10a1b`
has parents `d9968e5` and `2c43e3e`. Source retirement collects the worker's
remaining counters before removing it from the MAR snapshot; the output worker
retains its final drain and emits no flow-cache supplement.

**Verification:** [V003](releases/5.2.0/verification.md#v003) records the
macOS suite, notification fixture, deferred delivery and non-threaded checks.
**Next:** Review the combined revision before advancing the RC. Linux,
real interface churn and the separate-sensor soak remain release checks.

## 2026-12-21 — OpenCode — New capability for Codex review: sensor endpoint locality

`feature/sensor-locality` at `aacbb89` adds opt-in `ARGUS_LOCAL_DSR` production
to the sensor. The client wire type is unchanged; the new sensor scale is
0 = interface, 1 = on-subnet, 2 = other/unassigned. Compact IPv4 ARP requests
now carry their complete hardware address so readers reach the locality DSR.

**Next for Codex:** independently review the feature against base `2507d13`
and rerun [V004](releases/5.2.0/verification.md#v004) on the integrated
candidate. Review source isolation, report direction and the ARP length change.
The [client release action](releases/5.2.0/client-handoff.md#endpoint-locality-client-release-action)
tracks score ordering, symbolic names and direction correction through labelers
before client release. This feature branch does not advance the RC.

## 2026-12-21 — Codex — Independent sensor review of `1316f3a`

Recommend holding this candidate. [V005](releases/5.2.0/verification.md#v005)
confirms 001–004 in both macOS builds. The threaded suite passed 33/35
and the alternate suite 32/34. Staged installation, targeted sanitizers
and SASL checks passed. The client handoff now includes IPv6 direction
correction. [V006](releases/5.2.0/verification.md#v006) matched all 40,000
decoded UDP rows across three revisions but found increased wall time and
peak RSS relative to `2507d13` (006).

Fix 001 and 002 first, resolve 003 and 004, investigate 006 and rerun the
revised candidate. Linux CI, enabled libwrap, physical interface churn,
sustained soak and release artifact qualification remain outstanding.

## 2026-12-21 — Codex — Local corrections on `1316f3a`

[V007](releases/5.2.0/verification.md#v007) identifies the local patch and
verifies 001–004 on macOS. The full suites passed 35/35 and 34/34.
[V008](releases/5.2.0/verification.md#v008) shows how removing unused
allocation metadata returned peak memory to 157 MiB on the matched replay.
[V009](releases/5.2.0/verification.md#v009) records staged installation and
the three-minute paced check. Updated the RC workflow and client handoff.

Keep release on hold until a clean candidate has cross-platform evidence.
Linux CI with libwrap (005), Linux performance (006), physical interface
changes, extended live operation and final artifact sign-off remain open.

## 2026-12-21 — Codex — macOS qualification of `a7acf86`

[V010](releases/5.2.0/verification.md#v010) ties the saved results to the
committed sensor. Added a raw IPv6 replay case and documented the IPv4
and IPv6 locality issue in `ralabel` 5.0.4. With the new test, the macOS
suites passed 35/35 and 34/34 [in V011](releases/5.2.0/verification.md#v011).
[V012](releases/5.2.0/verification.md#v012) confirms the staged RC, paced
drain and 500,000-packet replay at the pre-locality memory footprint.

Skipped remaining Linux checks by request. Findings 005 and 006 remain
open. Next, verify physical interface changes and extended live operation
on a dedicated sensor. Release approval and final packaging are pending.

## 2026-12-21 — OpenCode — IPv6 locality on the live Linux sensor

At sensor revision `1316f3a2`, the same live IPv6 UDP record carried `sloc=1`,
`dloc=2` on the wire, printed blank locality with the older installed `ra`, and
printed `1,2` with clients `f5bfd3af`. That client revision accepts the 11-word
IPv6 five-tuple without optional prefix masks. After the client update,
`ra -XS localhost:562 -s +inf sloc dloc - ipv6` showed numeric scores. No sensor
change or restart was needed. The sensor locality and client IPv6 flow-time
regressions passed; the full suites were not run for this diagnosis.

**Separate follow-up:** Replaying an ICMPv6 router solicitation from
`fe80::1234` to `ff02::2` with `fe80::1234/64` assigned to the replay input
produced `::` for both flow endpoints and scores `2,2` instead of `0,2`.
Review endpoint population in `ArgusCreateICMPv6Flow()` before qualifying
ICMPv6 locality.

## 2026-12-21 — Codex — Linux sensor qualification

[V013](releases/5.2.0/verification.md#v013) records Linux CI-equivalent
checks and the sustained flow-table measurement at `1316f3a2`. SASL, TCP
wrappers and non-threaded sFlow passed; file-limit replay failed in both
threading modes and the configuration fixture rejected `0x10`. No sensor fix.

**After merging `331ac4f`:** V005–V012 and the criteria for 006 are now
available. Run the current RC workflow and matched performance replay on Linux;
the older Linux results do not qualify the updated candidate.

## 2026-12-21 — Codex — Linux matched replay for ARGUS-520-006

[V014](releases/5.2.0/verification.md#v014) compares `5d24060` with `2507d13`
and `1316f3a`. All three matched 40,000 UDP flows through the final STOP. RC
peak RSS matched the pre-locality baseline; median replay time was 8.0% higher,
or 3.1% higher in a two-build repeat. No sensor changes or full CI run.

**Next:** Maintainer timing disposition or a dedicated-host repeat for 006;
current-candidate Linux CI for 005 is separate and remains open.

## 2026-12-21 — Codex — Ubuntu regression blockers (ARGUS-520-005)

[V015](releases/5.2.0/verification.md#v015) records the 33/35 hosted result
on `7fcc05f`. [V016](releases/5.2.0/verification.md#v016) reproduces both
symptoms without XDR: an unrelated jitter request stopped the parser test,
and an ASan interceptor fooled the configure probe. The corrected local
Ubuntu suite passed 35/35 both with and without XDR, including stress in
each build. No record format change.

Verify the committed correction on hosted Ubuntu before release sign-off.
Linux replay measurement is complete, not timing parity; 006 still needs
a maintainer decision or dedicated-host repeat. No performance rerun.

## 2026-12-22 — Codex — Hosted Ubuntu verification

[V017](releases/5.2.0/verification.md#v017) verifies the pushed `7ddc9540`:
the full Ubuntu suite, optional-library build and both precision jobs passed.
The Ubuntu CI gap in 005 is closed. No timing rerun or exception was approved;
obtain the maintainer's disposition or repeat on a dedicated host for 006.

## 2026-12-22 — Maintainer decision — Linux replay timing

The maintainer accepted the [V014](releases/5.2.0/verification.md#v014)
timing differences for 5.2.0, closing [006](releases/5.2.0/findings.md#argus-520-006)
without a dedicated-host repeat. Together with [V017](releases/5.2.0/verification.md#v017),
this completes Linux CI and replay qualification for `7ddc9540`. No new benchmark
was run; physical-interface, live-soak and final artifact checks are not waived.

## 2026-12-22 UTC — Codex — Independent assessment of `46e3101`

[V018](releases/5.2.0/verification.md#v018) confirms four successful
Ubuntu jobs on the pulled commit and reproduces the V014 timing and RSS
calculations from the CSV. Linux CI and matched replay are complete.

[V019](releases/5.2.0/verification.md#v019) confirms the ICMPv6 follow-up
from the Linux log on macOS. Distinct router solicitations merged even
with locality disabled and on the pre-locality baseline. Resolve
[007](releases/5.2.0/findings.md#argus-520-007) before release and rerun
the affected checks on both platforms. No sensor changes or live testing.

## 2026-12-22 — OpenCode and Codex — ICMPv6 flow identity

OpenCode reproduced [007](releases/5.2.0/findings.md#argus-520-007) on
`e958641` and fixed endpoint population and reply direction in `29db759`.
[V020](releases/5.2.0/verification.md#v020) covers the new regression,
both macOS suites and numeric reader checks. [V021](releases/5.2.0/verification.md#v021)
records Codex's independent comparison. [V022](releases/5.2.0/verification.md#v022)
covers the other mapped types, staged RC and three-minute paced replay.
Updated the [client handoff](releases/5.2.0/client-handoff.md), including the
explicit flow-key base required since `412415a`.

[V023](releases/5.2.0/verification.md#v023) verifies all seven Ubuntu
and macOS jobs on `29db759`, closing [005](releases/5.2.0/findings.md#argus-520-005).
No new performance measurement. **Next:** qualify physical interface
changes and sustained live capture before final artifact approval.
The full client cycle remains separate.

## 2026-12-22 UTC — OpenCode — RC integration and ICMPv6 verification on the fix branch

The RC advanced to `412415a` with the IPv6 matrix and explicit key
corrections ([V024](releases/5.2.0/verification.md#v024)). The RC uses
007 for ICMPv6; 008 tracks the IPv6 matrix issue. On both macOS and
Parallels Ubuntu arm64, `412415a` merged the two router solicitations.
Fix `08e4ef8` on `fix/icmpv6-flow-identity` passed 35/35 threaded and
34/34 alternate scripts on each platform, including the new wire checks
([V025](releases/5.2.0/verification.md#v025)). The
[client handoff](releases/5.2.0/client-handoff.md#ipv6-metric-counters)
records a separate `ra` 5.2.0 counter discrepancy.

[V026](releases/5.2.0/verification.md#v026) confirms all seven hosted CI
jobs passed on `412415a`. The macOS build passed on the third attempt
after two runner allocation failures, closing 005 for this revision.
[V027](releases/5.2.0/verification.md#v027) accounts for 900,000 live
loopback packets and 60,000 bridge packets on the fix through final STOP.
Keep the release on hold pending independent review, integration, repeat
CI, physical interface changes, extended operation on a dedicated sensor
and final artifact approval. No spare adapter was available.

## 2026-12-22 — OpenCode and Codex — Reconcile the two ICMPv6 corrections

Combined `fbe402c` and `d04cb91` for [007](releases/5.2.0/findings.md#argus-520-007).
Preserved the RC evidence IDs and moved the branch records to V024–V027.
The maintainer selected distinct echo IDs. [V028](releases/5.2.0/verification.md#v028)
compares the implementations. [V029](releases/5.2.0/verification.md#v029)
found an unintended change to NetFlow v9 destination-port bytes.
[V030](releases/5.2.0/verification.md#v030) limits the conversion to
captured echoes and records the local suites, sanitizers and staged RC.
Codex [approved the revision](releases/5.2.0/verification.md#v031).
The [client handoff](releases/5.2.0/client-handoff.md#icmpv6-echo-id-display)
includes a reproducible reader comparison. Next: verify hosted CI on
the merge, then physical interface changes and sustained live operation.
No new performance measurement or final artifact approval.

## 2026-12-22 — OpenCode — ICMPv6 merge checks

[V033](releases/5.2.0/verification.md#v033) confirms all four hosted Ubuntu
jobs on `5df0f21`, plus raw IPv6 and sampled Ethernet echo identity on
macOS. Hosted macOS jobs were queued. The same short IPv6 packets produced
no flows on Linux cooked input, including UDP controls on both parents.
Track [010](releases/5.2.0/findings.md#argus-520-010) separately from the
identifier change. No capture-source changes in this check.

## 2026-12-22 — Codex — Linux P3a virtual interfaces

[V032](releases/5.2.0/verification.md#v032) exercised 100 veth cycles,
three carrier interruptions and IPv4/IPv6 renumbering on `fbe402c`.
The control exchange continued and RSS stabilized. The first run filtered
out STOP. An independent saved capture confirmed incorrect Transport
lengths with GCC 13.2 `-O2` on both `fbe402c` and `5df0f21`. Resolve
[009](releases/5.2.0/findings.md#argus-520-009) and verify the corrected
live procedure through STOP. No sensor changes, physical adapter tests,
extended soak or full suite in this session.

## 2026-12-22 — Codex — Corrected P3a and Transport replay

[V034](releases/5.2.0/verification.md#v034) passed all 100 veth cycles
on the default Ubuntu build of `5df0f21`. All 6,514 packets and 599,460
bytes matched through one final STOP. [V035](releases/5.2.0/verification.md#v035)
passed the saved-capture and batch checks on `b9eaa13` with both default
and optimized GCC. [V036](releases/5.2.0/verification.md#v036) repeated
P3a live on the optimized fix, verifying [009](releases/5.2.0/findings.md#argus-520-009).
All 328 FARs agreed with `ra`, and the 5,944 packets matched through STOP.
This predates `5ad409e`. Physical adapter checks, the extended soak and
final artifact approval remain open.

## 2026-12-22 — OpenCode — Transport serialization and cooked IPv6

`b9eaa13` fixes the [009](releases/5.2.0/findings.md#argus-520-009)
Transport length with optimized GCC. `5ad409e` fixes
[010](releases/5.2.0/findings.md#argus-520-010) while preserving the
different flow and capture byte counts. [V037](releases/5.2.0/verification.md#v037)
records both platforms and threading modes, PRP, sanitizers, saved inputs
and a short output comparison. [V036](releases/5.2.0/verification.md#v036)
covers the optimized live test on `b9eaa13`. [V038](releases/5.2.0/verification.md#v038)
records independent review and the added assertions in `3679eb6`.
Follow up on the optional IPv6 UDP packet dump filter separately. Recheck
hosted CI, physical interface changes and sustained live capture before
final artifact approval.

## 2026-12-22 — Codex — P3b live soak started

[V039](releases/5.2.0/verification.md#v039) records the isolated Ubuntu
run of `5ad409e` and parallel macOS observation. The first six hours
completed 2,160,000 dual-stack UDP exchanges with six stalled-reader
cycles, zero reported drops and no wire-check errors. Check the remaining
milestones and resource trends, then reconcile both outputs through
STOP before deciding P3b. Physical adapters and final artifact approval
remain open.

## 2026-12-22 — Codex — Locality client qualification

Documented the [locality implementation and acceptance checks](../docs/locality.md)
against sensor `d1f50c1` and clients source `f5bfd3af`. Existing macOS arm64
binaries passed the sensor fixture and client locality regression. Default
ralabel correction reproduced reversed endpoint scores. Repeat with clean
client builds and verify relay, aggregation and legacy policy migration.

## 2026-12-23 — Codex — P3b passed on Ubuntu

[V039](releases/5.2.0/verification.md#v039) completed 24 hours on
`5ad409e`. All 8,640,000 UDP exchanges reconciled through one final
STOP with zero drops. Both healthy outputs matched after 24 stalled-reader
cycles. An independent read verified directional totals, flow identity,
sequence continuity and reporting windows. The separate installed Mac
sensor reported 55 drops across three intervals. Their cause is unknown.
The soak did not exercise physical adapter changes or repeat the full
suite. Resolve physical interface coverage, confirm hosted CI on the
published candidate and verify the final artifact before sign-off.

## 2026-12-23 — Codex — P3c and published RC review

[V040](releases/5.2.0/verification.md#v040) accepts the virtual-interface
coverage for 5.2.0 per the maintainer's decision. Rechecked the archived
V036 run, tested both clean `239d2db` builds and verified live macOS
loopback accounting. All seven hosted jobs passed. No physical hot-plug
test or new 24-hour run was performed. The optional UDP packet dump
issue reproduced on both platforms in [V041](releases/5.2.0/verification.md#v041).
Resolve [011](releases/5.2.0/findings.md#argus-520-011) before final
artifact approval. Client locality remains a separate follow-up.

## 2026-12-23 — OpenCode — Protocol-filtered packet dumps

Fixed [011](releases/5.2.0/findings.md#argus-520-011) in the working tree
on `239d2db`. [V042](releases/5.2.0/verification.md#v042) records the
original failure, exact UDP selection and unchanged flow records through
STOP on macOS and Ubuntu. Both threading modes and both staged RC
installs passed. Stress and sanitizer checks ran on macOS only. Next:
independent review and hosted CI on the updated candidate, then final
artifact verification and maintainer approval. No new live soak.

## 2026-12-23 — Codex — Independent packet dump verification

[V043](releases/5.2.0/verification.md#v043) verifies
[011](releases/5.2.0/findings.md#argus-520-011) in `dff2c89` against
`239d2db`. All six baseline configurations reproduced the failure.
All 480 independent patched replays selected the expected frames and
preserved the original flow records. Both threaded suites passed.
Ubuntu skipped Clang-only stress locally. Check the hosted RC run,
verify the final distribution and obtain maintainer approval before
release. Client locality remains a separate follow-up.

## 2026-12-23 — Codex — Hosted macOS coverage for 5.2.0

GitHub reported hosted arm64 capacity limits before the macOS jobs
started on `57d79c8` ([PR run](https://github.com/openargus/argus/actions/runs/51359078048/attempts/1)).
Keep local Apple Silicon evidence in [V042](releases/5.2.0/verification.md#v042)
and [V043](releases/5.2.0/verification.md#v043). Moved the three hosted
macOS jobs to `macos-26-intel` for [PR #61](https://github.com/openargus/argus/pull/61).
Compared the parsed workflow with `57d79c8`. All job steps, triggers,
permissions, concurrency settings and Ubuntu coverage match. No local
sensor rerun for this workflow change.

Verify the new `Build (macOS)` result before switching the required
check in the [main ruleset](https://github.com/openargus/argus/rules/22147642).
Review all seven jobs on the candidate. When hosted arm64 capacity
recovers, restore `macos-latest` at the shared `macos-runner` anchor
and verify all three macOS jobs again.

## 2026-12-24 — Codex — Argus project introduction

Revised the [README](../README.md) on `main` at `47b2755`. The IETF
sources distinguish the 1992 Internet Accounting talk from the 1994
Argus 1.3 presentation during RMON 2 discussions. Verified all 17 local
references in the checkout and a fresh RC archive. On macOS arm64,
all 34 deterministic regression scripts passed after rerunning with
local socket access. Skipped stress and Linux for this documentation
change. The maintainer dates the project to 1983. Review the 1984 dates
in the older [plain text](../README) and [reStructuredText](../README.rst)
introductions before publication.

## 2026-12-30 — OpenCode — Interface observations on local `ragen`

Implemented opt-in native interface MARs on `47b2755` with matching clients
based on `b0361395`. On macOS arm64, the native notification and producer
fixtures passed with threaded/nanosecond and non-threaded/microsecond builds.
The clients recovered ordered transitions and full assignments through rewrite,
archive rotation and TCP relay. Linux qualification remains open. See the
[client handoff](releases/5.2.0/client-handoff.md#local-ragen-branch-interface-mars).

On the same local trees, interface MARs now share the live model's status queue
and FAR deadline. The mixed UDP/notification fixture passed macOS threaded
nanosecond and non-threaded microsecond builds: the down marker waited until
its deadline, a spanning flow stayed intact, and shutdown preserved both parts
of the final up. Both checkout inspectors verified source bytes and report
order. Linux execution and a privileged live carrier-flap test remain open.

The experimental compact interface MAR body started directly after the four-byte
v5 header. Live `lo0` snapshots with three addresses measured 144 bytes. The
same producer fixture and client archive checks passed, including compact
and prefixed records in one stream, and C and Python readers attached to the
TCP relay. The macOS sensor runner passed 35/35 scripts with concurrency stress
skipped. Build flags, sizes and commands are in the linked handoff and client
qualification report. Linux verification is still open.

Separated periodic interface status from asynchronous transition reporting.
On the same macOS `ragen` trees, the producer fixture exercised all four
configurations in both build modes, including a configuration change coincident
with a status deadline. Live `lo0` pause/resume with a 0.5-second interval
produced periodic records only when the interval was positive, and a resync
only with transitions enabled. `-X` restored both defaults, an invalid boolean
was rejected, and offline replay emitted no interface observations. See the
[configuration reference](../docs/configuration.md) for the two settings.

Aligned the sensor ID, observation time and interface ID in the interface body
with the v1 MAR offsets after reproducing a stale reader's 1971/1972 archive
dates. On the same local revisions, the macOS producer fixture passed in both
thread/time configurations and the default sensor runner passed 35/35 with
stress skipped. The clients verified UUID/interface/date archive paths, older
files, and mixed MAR/FAR readback through live TCP. See the [wire layout](../docs/data-model.md#interface-observations)
and the [handoff](releases/5.2.0/client-handoff.md#local-ragen-branch-interface-mars).

Assigned the aligned layout interface body version 2 after checking the
published sensor and client branches and tags. The compact layout and the
provisional tag 3 were workstation-only; neither is needed for compatibility.
The version remains at byte 128, with the v1 identity and time offsets. See the
client handoff above for the wire layout and fixture commands.

### First-packet locality and fragment accounting

On local `ragen` (sensor `47b2755`, clients `b0361395`, both with working-tree
changes), packet-derived FARs now retain locality from the first observation of
each reporting interval. The [renumbering case](releases/5.2.0/client-handoff.md#endpoint-locality-client-release-action)
checks two consecutive reports on one flow. Fragment accounting stays active
with locality and payload capture disabled. With locality enabled, an orphan
fragment can supply the first observation for its later parent, and a fragment
alone can supply it for the next report. Neither case changes report deadlines.

On macOS arm64 27.2.1, `test_locality.sh`, `test_ipv4_fragment_capture.sh` and
`test_interface_mar.sh` in `security-review/regression-tests/` passed on clean
threaded/nanosecond and `--without-threads --without-nanoseconds` builds. The
default build passed `SKIP_STRESS_TEST=1 sh security-review/regression-tests/run_all.sh`
(35/35 scripts). The local `ra`/`ralabel` locality round trip and C/Python
interface MAR checks passed. A TCP SYN-ACK observed before its SYN gave `1,0`
on the immediate START and `0,1` in the corrected direction; both scores
followed their addresses. Clang ASan/UBSan passed the standalone locality and
timed interface fixtures with `halt_on_error=1`. Ethernet replay with alignment
instrumentation enabled still reports the packet-header casts noted in [V004](releases/5.2.0/verification.md#v004).
Linux and concurrency stress were not run for this change.

Compared the retained report-time sensor with the candidate using the [V006
capture and flags](releases/5.2.0/verification.md#v006), both non-threaded,
microsecond, `-O`. With locality off, and again with `ARGUS_GENERATE_LOCALITY=yes`
and the input assigned `192.0.2.1/24`, all 40,000 decoded UDP rows matched,
including times, counters and scores. `/usr/bin/time -l`, one warm-up and five
alternating measured runs: median peak RSS stayed at 94.7 MiB with labeling
off; with labeling on it changed from 94.7 to 97.1 MiB. Median wall times
were 0.15–0.16 s. The threaded live flow struct is still 2,016 bytes on this host.

## 2026-12-31 — OpenCode — December 31 Strix sensor assessment

`54b0709` on `strix_12_31` addresses the 23 findings in `argus_7a04`.
[V044](releases/5.2.0/verification.md#v044) records platform, privilege,
concurrent delivery, memory and wire checks. For sFlow, the maintainer kept
sender access policy in the host firewall; the sensor bounds its own state.
The [client handoff](releases/5.2.0/client-handoff.md#december-31-strix-sensor-changes)
records a fragment byte-order display issue in `radsrs` 5.2.0. Independent review
of [012](releases/5.2.0/findings.md#argus-520-012), hosted CI and release
artifact qualification remain open.

## 2027-01-01 — Codex — Update local `ragen` with `main`

Integrated `main` at `2e9bd2e` with `ragen` at `9da5dbe`. The resource parser
keeps the two NetFlow options at indices 75 and 76 and assigns index 77 to
`ARGUS_MAR_INTERFACE_REPORTING`. All 78 names matched their parser indices.
The fragment replay checks both locality and per-datagram identity and coverage.

On macOS 27.2.1 arm64, a fresh default build passed all 37 deterministic
scripts with local sockets available. The eight-source ASan/UBSan stress check
passed 20/20 iterations. A second build with `--without-threads
--without-nanoseconds` passed `test_interface_mar.sh` and
`test_ipv4_fragment_capture.sh`. Linux and the root-to-service credential
transition remain unverified on the combined revision.

## 2027-01-01 — OpenCode — `interfaceStatus` review

On macOS 27.3 arm64, `bcec4c2` passed `test_interface_mar.sh` in all four
threading and timestamp combinations. `run_all.sh` passed 38/38 by default
(20/20 stress iterations) and 37/37 with `--without-threads
--without-nanoseconds` and stress skipped. Live `lo0` checks covered both
settings, `-X`, pause/resume and final STOP. Offline `babel.pcap` emitted
no interface MARs. See the [client results](releases/5.2.0/client-handoff.md#interface-mar-review).

**Open: periodic snapshots under continuous capture.** Use monitor ID `42`,
`ARGUS_MONITOR_ID_INCLUDE_INF=yes`, `ARGUS_MAR_INTERFACE_INTERVAL=0.5`,
`ARGUS_MAR_INTERFACE_REPORTING=yes` and `-i lo0 -S 1 -M 1`. Filter capture
to one loopback UDP pair. Send eight-byte payloads for six seconds with a
1 ms delay between sends, then allow 250 ms before SIGTERM. All four builds
accounted for 3,696 packets in six FARs and in STATUS plus STOP, with zero
reported drops. Threaded builds emitted 12–13 periodic observations after
INITIAL. Both inline builds emitted zero. Packet callbacks can advance
`ArgusUpdateTime()` before the capture loop checks it at `ArgusSource.c:5267`.
Service the inline inventory independently and repeat under sustained input.

**Open: corpus build.** `sh security-review/fuzz/build.sh plain` failed to
link. Adding `argus/ArgusInterfaceMar.c` to the source list in a disposable
copy allowed all 735 saved inputs to pass. Repeat on the corrected branch.
Linux, live carrier changes and updated reader/relay qualification remain open.

## 2027-01-01 — OpenCode — Inline interface reporting and corpus build

Working tree on `interfaceStatus` at `bcec4c2`. The live loop now checks
inventory deadlines after dispatch even when a packet has serviced the flow
timer. The [fixture](../tests/interface-mar.c) forces three such deadlines
while one flow stays open. Both non-threaded CI builds run it. The corpus
build includes `ArgusInterfaceMar.c`. The installation sample leaves both
options commented out pending [reader qualification](releases/5.2.0/client-handoff.md#interface-mar-review).

**Local checks, macOS 27.3 arm64.** All four threading/precision combinations
passed `test_interface_mar.sh` and the six-second UDP check above. Both
inline builds emitted 12 periodic records. Repeating for 21 seconds with
`ARGUS_MAR_INTERFACE_INTERVAL=10` and `-S 5 -M 5` gave INITIAL and two
periodic observations at 10.01–10.08 and 20.07–20.15 seconds. The original
inline microsecond build on the same input emitted one at 14.38 seconds.
Each stream accounted for 13,063 packets in five FARs and STATUS plus STOP,
with zero reported drops and one terminal STOP. Offline `babel.pcap` matched
all 14 prior FARs by time, identity and directional counts in each build.

`run_all.sh` passed 38/38 by default (20/20 stress) and 37/37 without threads
or nanoseconds (stress skipped). Clang ASan/UBSan with alignment checks
disabled passed the interface fixture in both threading modes. The default
`sh security-review/fuzz/build.sh plain` build replayed 735/735 saved inputs.
Run hosted CI, Linux live capture and real carrier changes on the candidate.

## 2027-01-01 — OpenCode — Ubuntu qualification of `interfaceStatus`

[V045](releases/5.2.0/verification.md#v045) covers the local fixes on
`bcec4c2`. All four Linux arm64 builds passed regression, credential,
sustained capture and live ordering checks. Both threaded builds passed
100 veth cycles each. The corpus harness now uses configured TI-RPC flags;
all 735 saved inputs passed on Linux and macOS. Brief outages can escape
kernel notifications or polling. The [client handoff](releases/5.2.0/client-handoff.md#interface-mar-review)
describes how to interpret the observed carrier fields.

**Maintainer decision:** Qualify readers and relays during the clients
release cycle. Keep sensor interface reporting opt-in.

**Next:** Run hosted CI and independent review on the integrated revision
including the timer fix (`6795855`) and corpus build fix (`c4bcd81`).

## 2027-01-01 — OpenCode — Sensor 5.2.0 source distribution

The [merged sensor checks](releases/5.2.0/verification.md#v046) passed on
`c906314`. Release preparation `5425f9b` sets version 5.2.0 and updates
installation and reader guidance. The [same source archive](releases/5.2.0/verification.md#v047)
passed staged tests on macOS and Ubuntu, including a 150-second live Ubuntu
check. Legacy native packages remain unqualified. The [24-hour run](releases/5.2.0/verification.md#v048)
started on `c906314` with both interface reporting modes and locality enabled.
Review final output and resource trends, obtain independent review of
[012](releases/5.2.0/findings.md#argus-520-012) and the interface changes,
and confirm release PR checks and maintainer approval before publication.
