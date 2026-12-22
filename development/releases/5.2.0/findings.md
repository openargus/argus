# Argus 5.2.0 findings

[Readiness](readiness.md) · [Verification](verification.md)

Use the next available `ARGUS-520-NNN` ID. Keep IDs stable, including after
closure. Record impact, evidence, acceptance criteria, fix revision and a link
to the verification result. Use these states as work progresses.

- **Open**, **Under investigation**, **Confirmed**, **In progress**
- **Fixed — awaiting verification** once the implementation is identified
- **Verified** after checking the acceptance criteria against that revision
- **Deferred** or **Closed — no change required** with rationale and decision

The first four entries come from the review of pending changes. [V001](verification.md#v001)
records their scope. [V005](verification.md#v005) confirms all four on `1316f3a`.
Entry 005 tracks release coverage and 006 tracks measured resource costs.

## ARGUS-520-001

**P1 · Fixed — awaiting verification · Explicit flow key validation**

The parser at `1316f3a` in [argus.c](../../../argus/argus.c) clears the default
key. `ArgusCreateFlow()` constructs a base descriptor and `ArgusCreateFlowKey()`
appends modifiers only to a populated descriptor. All three modifier-only cases emitted
zero FARs for four packets each.

**Earlier RC behavior** · [V007](verification.md#v007) and
[V010](verification.md#v010) verified that `13ead87` supplied an implicit
classic base for modifier-only settings.

**Revised maintainer decision · `412415a`** · [V020](verification.md#v020).
Require one explicit base. Migrate `VLAN` to `CLASSIC_5_TUPLE+VLAN`.
Omitting the directive still selects the classic default.

**Acceptance** Verify the [supported combinations](../../../docs/configuration.md#flow-model)
in either term order. Reject invalid settings with a diagnostic and no
records. Check distinct classic flows, matrix grouping, VLAN separation,
reverse counts, defaults and `-X` reset.

## ARGUS-520-002

**P1 · Verified · File-size limit during output**

At `1316f3a`, `ArgusBlockControlSignals()` in [ArgusUtil.c](../../../argus/ArgusUtil.c)
omitted `SIGXFSZ`. The [batch replay test](../../../security-review/regression-tests/test_replay_batches.sh)
restores the default disposition. Both builds terminated on signal 25 before
returning the expected failure status. The healthy output checks did not run then.

**Acceptance** On platforms with `SIGXFSZ`, repeat the file-limit case with
the default disposition. Check controlled failure status, no duplicate writes
and complete delivery to a healthy output such as a pipe.

**Fixed in `13ead87`** · [V007](verification.md#v007) · [V010 on `a7acf86`](verification.md#v010)

The daemon ignores `SIGXFSZ` before starting workers so the existing
write-error path can finish healthy outputs. Both modes returned status 1,
wrote the exact 8,193-byte file prefix and delivered all 8,209 flows through STOP.

[V013](verification.md#v013) independently reproduced the pre-fix failure on Linux.

## ARGUS-520-003

**P2 · Verified · Protocol timeout upper bound**

The parser at `1316f3a` used `ARGUSTIMEOUTQS - 1` (65533) for ordinary protocol
timeouts. The [configuration guide](../../../docs/configuration.md) and
[manual](../../../man/man5/argus.conf.5) permit 65534. Queue selection already
clamps the index in `ArgusProcessQueueTimeout()`.

**Acceptance** Exercise each ordinary timeout at 65534 and above the documented
limit. Verify valid queue selection and preserve the separate TCP fallow limit
of 65533.

**Fixed in `13ead87`** · [V007](verification.md#v007) · [V010 on `a7acf86`](verification.md#v010)

Ordinary timeouts now have a queue at index 65534. The fixture checks
retention at 65533 seconds and expiration at 65534. The separate TCP fallow
limit remains 65533.

## ARGUS-520-004

**P2 · Verified · Interface scan interval number bases**

The parser at `1316f3a` used decimal `ArgusConfigInteger()` for
`ARGUS_INTERFACE_SCAN_INTERVAL`. The baseline used base autodetection.

**Acceptance** Verify effective intervals of 16 seconds for `0x10`, eight for
`010` and ten for `10`. Cover trailing junk, overflow and range handling.

**Fixed in `13ead87`** · [V007](verification.md#v007) · [V010 on `a7acf86`](verification.md#v010)

Only the scan interval uses base autodetection. Effective values,
clamping and rejection of malformed input passed in both modes.

[V013](verification.md#v013) also observed the pre-fix rejection of `0x10` on Linux.

## ARGUS-520-005

**Verified · Candidate CI coverage on `412415a`**

At `1316f3a` the [workflow](../../../.github/workflows/ci.yml) selected pushes to `main`
and pull requests targeting `main`. A direct push to `argus-5.2.0.rc` alone
did not trigger it. GitHub returned no push or pull-request runs for `1316f3a`
when checked on 2026-12-21 ([V005](verification.md#v005)).

**Acceptance** Link CI results for the release candidate or record equivalent
Linux and macOS checks with exact revisions and any differences in coverage.

**Workflow update in `13ead87`** · [V007](verification.md#v007)

The updated workflow includes pushes and pull requests targeting
`argus-5.2.0.rc` and runs the full suite on both operating systems.
[V010](verification.md#v010) records local macOS coverage for `a7acf86`.
[V013](verification.md#v013) covers SASL, libwrap and non-threaded sFlow on
`1316f3a`, not the updated candidate. [V015](verification.md#v015) covers
hosted SASL/libwrap and both non-threaded precision jobs on `7fcc05f`, but
the Ubuntu regression job passed only 33/35. [V016](verification.md#v016)
records local investigation and corrections. [V017](verification.md#v017)
verifies all four hosted Ubuntu jobs on `7ddc9540`, including the complete
regression suite. [V022](verification.md#v022) verifies all four Ubuntu
and three macOS jobs on `412415a`. Recheck the chosen candidate after
integrating the ICMPv6 fix.

## ARGUS-520-006

**Closed — no change required · Memory fix verified; Linux replay timing accepted**

On macOS arm64, [V006](verification.md#v006) measured 238.2 ms and
183.2 MiB for `1316f3a` versus 212.5 ms and 157.0 MiB for `2507d13`.
Both builds emitted the same decoded UDP rows. [V008](verification.md#v008) traces
the memory increase to a larger allocator size class. Removing two unused
return-address slots in `13ead87` restored the prior peak RSS and replay
performance on macOS. [V012](verification.md#v012) confirms the result
on `a7acf86`. [V013](verification.md#v013) measures Linux flow-table costs on
the older sensor only.

**Acceptance** Repeat the matched workload with comparable optimized builds.
Separate allocation, lookup and output costs, including peak live flows and
queued records. Check Linux and macOS. Document the resolution or a maintainer
decision on the measured tradeoff before sign-off.

**Linux result:** [V014](verification.md#v014) verified identical decoded UDP
rows and the pre-locality memory footprint on `5d24060`. Median replay time was
8.0% above baseline, 3.1% in a two-build repeat with fixed affinity; the
timing ranges overlapped. Peak RSS was within 0.1 MiB of baseline in both series.

**Maintainer decision, 2026-12-22:** The maintainer accepted the measured
Linux replay timing differences for 5.2.0. No dedicated-host repeat is required
to close 006. This accepts the observed tradeoff; it does not establish timing
parity or set a tolerance for future releases.

## ARGUS-520-007

**P1 · Fixed — awaiting verification · ICMPv6 router solicitations lose flow identity**

On `412415a`, classic IPv6 dispatch returned from `ArgusCreateICMPv6Flow()`
without copying the endpoints. Different senders collapsed into one `::,::`
flow even with locality disabled. `08e4ef8` populates the addresses, pairs
replies in request order and retains echo IDs in the existing Flow DSR.

**Acceptance** Replay two solicitations from `fe80::1234` and `fe80::5678`
to `ff02::2`. Check two flows and creations, one 62-byte packet per flow,
one final STOP, scores `0,2` and `1,2` when enabled and no Locality DSR
when disabled. Compare UDP controls and verify request/reply direction
in both arrival orders. [V021](verification.md#v021) covers both platforms.

## ARGUS-520-008

**P1 · Fixed — awaiting verification · IPv6 layer-three matrix lost both addresses**

The matrix path set a descriptor header but left both address fields zero,
merging unrelated IPv6 pairs. `4919370` copies the endpoints and preserves
direction. [V020](verification.md#v020) records the reproduction and RC
integration. The affected records contained numeric locality `2,2`.

**Acceptance** Run `sh security-review/regression-tests/test_locality.sh`.
Verify distinct address pairs, grouping across ports, directional counts,
ordered unidirectional pairs and locality relative to the configured /64.
