# Argus 5.2.0 sensor readiness

**Release on hold.** Physical interface changes, sustained live capture
and final artifact approval remain outstanding. The full client cycle
follows sensor release.

**ICMPv6 reconciliation.** The [original RC fix](verification.md#v021)
restored sender identity and directional accounting. The [combined
candidate](verification.md#v030) separates captured echo identifiers
in the existing v5 field and preserves NetFlow v9 imports.

| Area | State | Evidence and remaining work |
| --- | --- | --- |
| Architecture and lifecycle | Partial | [V011](verification.md#v011) covers synthetic notifications. [V027](verification.md#v027) covers bounded live loopback and bridge traffic on `08e4ef8`. Physical interface changes and an extended live soak remain. |
| Flow identity and accounting | Verified locally | [V030](verification.md#v030) and [independent V031](verification.md#v031) cover [007](findings.md#argus-520-007), echo IDs, direction, locality and NetFlow preservation. [008](findings.md#argus-520-008) covers IPv6 matrix identity. |
| Output and concurrency | Verified locally | [002](findings.md#argus-520-002) passed file-limit and final drain checks. [V022](verification.md#v022) matched paced file and socket output through STOP. |
| Configuration compatibility | Verified locally | [V020](verification.md#v020) covers [003](findings.md#argus-520-003), [004](findings.md#argus-520-004), hostname expansion and the explicit flow-key base requirement that supersedes [001](findings.md#argus-520-001). |
| Build coverage | Recheck candidate | [V023](verification.md#v023) covers `29db759`. Repeat [005](findings.md#argus-520-005) with echo ID grouping enabled. |
| Memory and regression tests | Verified locally | [V030](verification.md#v030) covers 35/35 threaded, 34/34 alternate, 20/20 stress iterations and 735 saved inputs on macOS. |
| v5 compatibility | Partial | Check [ICMPv6 IDs](client-handoff.md#icmpv6-echo-id-display) and [IPv6 Metric counters](client-handoff.md#ipv6-metric-counters) in `ra` 5.2.0 and [locality score order](client-handoff.md#endpoint-locality-client-release-action) in `ralabel` 5.0.4 during the client cycle. |
| Performance | Replay timing accepted | [V012](verification.md#v012) and [V014](verification.md#v014) match pre-locality peak RSS on macOS and Linux. The maintainer accepted the measured Linux slowdown for 5.2.0 ([006](findings.md#argus-520-006)); timing parity is not claimed. |
| Packaging and documentation | Partial | [V030](verification.md#v030) verifies the staged RC with the combined ICMPv6 regression. Set the final version and date at approval, then rebuild and verify the release artifact. |
| Client handoff | Open | [Examples and expected fields](client-handoff.md) updated. Client qualification follows sensor release. |

## Release decision

Link [verification results](verification.md) before marking an area verified.
Reopen affected areas after relevant changes. Record any accepted deferral
with its impact, rationale and maintainer decision in [findings](findings.md).
At sign-off, record the candidate commit, artifact, date, outstanding exceptions
and release decision here.

[Engineering log](../../engineering-log.md) · [Record conventions](../../README.md)
