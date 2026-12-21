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

## 2026-12-21 — Codex — Linux sensor qualification

[V013](releases/5.2.0/verification.md#v013) records Linux CI-equivalent
checks and the sustained flow-table measurement at `1316f3a2`. SASL, TCP
wrappers and non-threaded sFlow passed; file-limit replay failed in both
threading modes and the configuration fixture rejected `0x10`. No sensor fix.

**Next:** Obtain the shared records defining 006 and V005–V012, reconcile the
candidate, and repeat failed checks before combining Linux and macOS evidence.
