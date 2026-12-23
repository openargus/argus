# Argus 5.2.0 sensor readiness

**Release on hold.** [P3a](verification.md#v036), the [24-hour P3b soak](verification.md#v039)
and [P3c under the agreed virtual-interface scope](verification.md#v040)
passed. The [packet dump fix](findings.md#argus-520-011) in `dff2c89`
passed [local checks](verification.md#v042) and [independent verification](verification.md#v043)
on both platforms. Check the [RC workflow](https://github.com/openargus/argus/actions/workflows/ci.yml?query=branch%3Aargus-5.2.0.rc)
for the candidate being signed off. Final artifact verification and
maintainer approval remain open.
The full client cycle follows sensor release.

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
| Build coverage | [RC workflow](https://github.com/openargus/argus/actions/workflows/ci.yml?query=branch%3Aargus-5.2.0.rc) | [V040](verification.md#v040) records the seven hosted jobs on `239d2db`. [V043](verification.md#v043) covers the updated source locally in three configurations per platform. |
| Optional packet dumps | Verified | [V041](verification.md#v041) reproduced [011](findings.md#argus-520-011). [V042](verification.md#v042) and [V043](verification.md#v043) verify exact frame selection, unchanged FARs and final STOP accounting. |
| Memory and regression tests | Verified locally | [V037](verification.md#v037) covers both threading modes on macOS and Ubuntu, 20/20 macOS stress iterations and 735 saved inputs. |
| v5 compatibility | Partial | [009](findings.md#argus-520-009) passed [replay](verification.md#v035) and [live checks](verification.md#v036) with GCC `-O2`. Check [ICMPv6 IDs](client-handoff.md#icmpv6-echo-id-display) and [IPv6 Metric counters](client-handoff.md#ipv6-metric-counters) in `ra` 5.2.0 and [locality score order](client-handoff.md#endpoint-locality-client-release-action) in `ralabel` 5.0.4 during the client cycle. |
| Performance | Replay timing accepted | [V012](verification.md#v012) and [V014](verification.md#v014) match pre-locality peak RSS on macOS and Linux. The maintainer accepted the measured Linux slowdown for 5.2.0 ([006](findings.md#argus-520-006)); timing parity is not claimed. |
| Packaging and documentation | Partial | [V037](verification.md#v037) and [V038](verification.md#v038) verify both corrections in the staged RC. Set the final version and date at approval, then rebuild and verify the release artifact. |
| Client handoff | Open | [Examples and expected fields](client-handoff.md) updated. Client qualification follows sensor release. |

## Release decision

Link [verification results](verification.md) before marking an area verified.
Reopen affected areas after relevant changes. Record any accepted deferral
with its impact, rationale and maintainer decision in [findings](findings.md).
At sign-off, record the candidate commit, artifact, date, outstanding exceptions
and release decision here.

[Engineering log](../../engineering-log.md) · [Record conventions](../../README.md)
