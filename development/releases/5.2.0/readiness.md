# Argus 5.2.0 sensor readiness

**Hold release pending cross-platform qualification.** The local fixes on
`1316f3a` passed the macOS acceptance cases for findings 001–004 and
restored the pre-locality memory footprint. [V007](verification.md#v007)
identifies the source snapshot. The unmodified commit still fails [V005](verification.md#v005).

**Next action** Qualify a clean commit containing the fixes. Link the
Linux and macOS jobs for that SHA, repeat the performance comparison on
Linux and exercise real interface changes on a dedicated sensor. The
maintainer retains the release decision.

| Area | State | Evidence and remaining work |
| --- | --- | --- |
| Architecture and lifecycle | Partial | Inventory and synthetic notification checks passed. Physical interface churn and an extended live soak remain. |
| Flow identity and accounting | Verified locally | [001](findings.md#argus-520-001) and [V007](verification.md#v007) cover modifier and matrix keys, directional metrics and a 500,000-packet replay. |
| Output and concurrency | Verified locally | [002](findings.md#argus-520-002) passed file-limit and final drain checks. See [V009](verification.md#v009) for paced output. |
| Configuration compatibility | Verified locally | [003](findings.md#argus-520-003) and [004](findings.md#argus-520-004) passed across all four thread and time combinations. |
| Build coverage | Partial | [005](findings.md#argus-520-005) needs hosted results, including Linux with libwrap. Local macOS SASL tests passed. |
| Memory and regression tests | Verified locally | [V007](verification.md#v007) records 35/35 threaded, 34/34 alternate, 20/20 stress iterations and 735 saved inputs. |
| v5 compatibility | Partial | [V006](verification.md#v006) and [V007](verification.md#v007) match 40,000 decoded rows against v5.0.4. Keep the [locality caveat](client-handoff.md#endpoint-locality-client-release-action) visible. |
| Performance | Partial | [V008](verification.md#v008) cleared the macOS regression. Verify [006](findings.md#argus-520-006) with the Linux allocator. |
| Packaging and documentation | Partial | [V009](verification.md#v009) checks the staged RC. Set the final version and date at approval, then rebuild and verify the release artifact. |
| Client handoff | Open | [Examples and expected fields](client-handoff.md) updated. Client qualification follows sensor release. |

## Release decision

Link [verification results](verification.md) before marking an area verified.
Reopen affected areas after relevant changes. Record any accepted deferral
with its impact, rationale and maintainer decision in [findings](findings.md).
At sign-off, record the candidate commit, artifact, date, outstanding exceptions
and release decision here.

[Engineering log](../../engineering-log.md) · [Record conventions](../../README.md)
