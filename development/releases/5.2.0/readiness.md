# Argus 5.2.0 sensor readiness

**Decision pending.** Target release before the end of 2026. The initial review
covered `625875f` plus local changes on `argus-5.2.0.rc`. No clean candidate has
been qualified in this record. See [V001](verification.md#v001) for scope.

**Next action** Resolve or disposition [the four review findings](findings.md),
starting with the two P1 items. Identify the candidate commit and confirm how
CI will exercise it before recording release results.

| Area | State | Completion criteria and evidence |
| --- | --- | --- |
| Architecture and lifecycle | In review | Trace source, model, event and output ownership through shutdown. [V001](verification.md#v001) covers static review. |
| Flow identity and accounting | Open | Resolve [001](findings.md#argus-520-001). Check reverse traffic, directional totals, window resets and persistent creation time. |
| Output and concurrency | Open | Resolve [002](findings.md#argus-520-002). Check retries, multiple sources, final drain and STOP in both threading modes. |
| Configuration compatibility | Open | Resolve [003](findings.md#argus-520-003) and [004](findings.md#argus-520-004). Check defaults, explicit files, resets and boundaries. |
| Build coverage | Open | [V013](verification.md#v013): Linux optional features passed at `1316f3a2`; non-threaded replay failed. Matching macOS coverage outstanding. See [005](findings.md#argus-520-005). |
| Memory and regression tests | Pending | Record suite, sanitizer and stress results, including skips and outstanding failures. |
| v5 compatibility | Pending | Compare matched replay with `v5.0.4`. Explain differences in sensor identity, timing, counts and wire layouts. |
| Performance | Partial | [V013](verification.md#v013) measures Linux flow creation and lookup at `1316f3a2`; matched throughput, memory and drain comparisons remain pending. |
| Packaging and documentation | Pending | Build and install from a fresh archive. Reconcile version, release date, examples, manuals and migration notes. |
| Client handoff | Started | Complete [sensor examples and expectations](client-handoff.md) for changed fields. Client qualification follows sensor release. |

## Release decision

Link [verification results](verification.md) before marking an area verified.
Reopen affected areas after relevant changes. Record any accepted deferral
with its impact, rationale and maintainer decision in [findings](findings.md).
At sign-off, record the candidate commit, artifact, date, outstanding exceptions
and release decision here.

[Engineering log](../../engineering-log.md) · [Record conventions](../../README.md)
