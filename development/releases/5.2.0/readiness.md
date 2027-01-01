# Argus 5.2.0 sensor readiness

**Release on hold.** The [source archive from `5425f9b`](verification.md#v047)
passed staged checks on macOS and Ubuntu. The [24-hour Ubuntu run](verification.md#v048)
on the underlying `main` merge `c906314` is in progress. Before publication:

- Review the completed run and independently verify the [December 31 findings](findings.md#argus-520-012)
  and [interface changes](verification.md#v045).
- Confirm hosted checks and reviewer approval for the release PR.
- Match the approved revision to the tested archive and checksum. Record the
  maintainer's decision and publication date below.

Full client and relay qualification follows sensor release.

**ICMPv6 merge `5df0f21`.** The [original RC fix](verification.md#v021)
restored sender identity and directional accounting. The [combined
candidate](verification.md#v030) separates captured echo identifiers
in the existing v5 field and preserves NetFlow v9 imports.

| Area | State | Evidence and remaining work |
| --- | --- | --- |
| Architecture and lifecycle | Passed for agreed scope | [V040](verification.md#v040) accepts virtual interface removal, restoration, carrier changes and renumbering for 5.2.0. Physical driver and hardware behavior remain untested. [V039](verification.md#v039) passed 24 hours on Ubuntu with zero drops. The 55 drops on the separate installed Mac sensor remain unexplained. |
| Flow identity and accounting | Verified locally | [V030](verification.md#v030) and [independent V031](verification.md#v031) cover [007](findings.md#argus-520-007), echo IDs, direction, locality and NetFlow preservation. [008](findings.md#argus-520-008) covers IPv6 matrix identity. [V037](verification.md#v037) verifies the cooked IPv6 fix [010](findings.md#argus-520-010). |
| Output and concurrency | Verified locally | [002](findings.md#argus-520-002) passed file-limit and final drain checks. [V022](verification.md#v022) matched paced file and socket output through STOP. [V039](verification.md#v039) matched both healthy outputs through STOP after 24 stalled-reader cycles. |
| Configuration compatibility | Verified locally | [V020](verification.md#v020) covers [003](findings.md#argus-520-003), [004](findings.md#argus-520-004), hostname expansion and the explicit flow-key base requirement that supersedes [001](findings.md#argus-520-001). |
| Build coverage | Passed on merged `main` | [V046](verification.md#v046): seven CI jobs and three CodeQL analyses passed on `c906314`. Release PR checks pending. |
| December 31 Strix findings | Independent review pending | [V046](verification.md#v046) maps the integrated checks to all 23 [012](findings.md#argus-520-012) findings. |
| Interface reporting and locality | Live checks passed; soak running | [V045](verification.md#v045) covers virtual link changes and [V047](verification.md#v047) covers installed capture. See [V048](verification.md#v048) for the repeated soak. Both reporting modes and locality default to off. |
| Optional packet dumps | Verified | [V041](verification.md#v041) reproduced [011](findings.md#argus-520-011). [V042](verification.md#v042) and [V043](verification.md#v043) verify exact frame selection, unchanged FARs and final STOP accounting. |
| Memory and regression tests | Verified locally | [V046](verification.md#v046): 38/38 scripts including 20/20 stress iterations per platform and 735 saved inputs on macOS. |
| v5 compatibility | Partial | [009](findings.md#argus-520-009) passed [replay](verification.md#v035) and [live checks](verification.md#v036) with GCC `-O2`. Check [ICMPv6 IDs](client-handoff.md#icmpv6-echo-id-display) and [IPv6 Metric counters](client-handoff.md#ipv6-metric-counters) in `ra` 5.2.0 and [locality score order](client-handoff.md#endpoint-locality-client-release-action) in `ralabel` 5.0.4 during the client cycle. |
| Performance | Replay timing accepted | [V012](verification.md#v012) and [V014](verification.md#v014) match pre-locality peak RSS on macOS and Linux. The maintainer accepted the measured Linux slowdown for 5.2.0 ([006](findings.md#argus-520-006)); timing parity is not claimed. |
| Packaging and documentation | Source archive tested | [V047](verification.md#v047) records the 5.2.0 checksum, staged tests and legacy packaging limits. Repeat for any replacement archive. |
| Client handoff | Open | [Examples and expected fields](client-handoff.md) updated. Client qualification follows sensor release. |

## Release decision

Link [verification results](verification.md) before marking an area verified.
Reopen affected areas after relevant changes. Record any accepted deferral
with its impact, rationale and maintainer decision in [findings](findings.md).
At sign-off, record the candidate commit, artifact, date, outstanding exceptions
and release decision here.

[Engineering log](../../engineering-log.md) · [Record conventions](../../README.md)
