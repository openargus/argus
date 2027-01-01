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

## 2026-12-31 — OpenCode — December 31 Strix sensor assessment

`54b0709` on `strix_12_31` addresses the 23 findings in `argus_7a04`.
[V044](releases/5.2.0/verification.md#v044) records platform, privilege,
concurrent delivery, memory and wire checks. For sFlow, the maintainer kept
sender access policy in the host firewall; the sensor bounds its own state.
The [client handoff](releases/5.2.0/client-handoff.md#december-31-strix-sensor-changes)
records a fragment byte-order display issue in `radsrs` 5.2.0. Independent review
of [012](releases/5.2.0/findings.md#argus-520-012), hosted CI and release
artifact qualification remain open.
