# Argus 5.2.0 sensor readiness

**Release on hold.** The sensor at `a7acf86` includes the fixes from
`13ead87`. It passed the macOS acceptance cases for findings 001–004
and matched the pre-locality memory footprint. [V010](verification.md#v010)
identifies the clean commit. [V011](verification.md#v011) and
[V012](verification.md#v012) cover the additional test and documentation
changes with the same sensor sources.

**Linux CI and replay qualification complete for `7ddc9540`.** The hosted
Ubuntu suite passed 35/35 and all four Ubuntu jobs passed ([V017](verification.md#v017)).
On 2026-12-22 the maintainer accepted the [V014](verification.md#v014) replay
timings for 5.2.0, closing [006](findings.md#argus-520-006). This is not final
sensor release approval. Physical interface changes and sustained live capture
remain separate checks.

| Area | State | Evidence and remaining work |
| --- | --- | --- |
| Architecture and lifecycle | Partial | [V011](verification.md#v011) covers inventory and synthetic notifications. Physical interface changes and an extended live soak remain. |
| Flow identity and accounting | Verified locally | [001](findings.md#argus-520-001), [V011](verification.md#v011) and [V012](verification.md#v012) cover modifier and matrix keys, raw IPv6 direction and 500,000 packets across all four build combinations. |
| Output and concurrency | Verified locally | [002](findings.md#argus-520-002) passed file-limit and final drain checks. [V012](verification.md#v012) matched paced file and socket output through STOP. |
| Configuration compatibility | Verified locally | [003](findings.md#argus-520-003), [004](findings.md#argus-520-004) and hostname expansion passed in all four [V011 builds](verification.md#v011). |
| Build coverage | Ubuntu verified | [V017](verification.md#v017) covers the full suite, SASL/libwrap and both non-threaded precision jobs on `7ddc9540`. Candidate macOS coverage remains separate under [005](findings.md#argus-520-005). |
| Memory and regression tests | Verified locally | [V011](verification.md#v011) confirms 35/35 threaded, 34/34 alternate and 20/20 stress iterations with the new test. The 735-input replay was on [V007](verification.md#v007). |
| v5 compatibility | Partial | [V012](verification.md#v012) matched 40,000 decoded rows. Default `ralabel` 5.0.4 correction can [swap IPv4 and IPv6 locality scores](client-handoff.md#endpoint-locality-client-release-action). |
| Performance | Replay timing accepted | [V012](verification.md#v012) and [V014](verification.md#v014) match pre-locality peak RSS on macOS and Linux. The maintainer accepted the measured Linux slowdown for 5.2.0 ([006](findings.md#argus-520-006)); timing parity is not claimed. |
| Packaging and documentation | Partial | [V012](verification.md#v012) checks both staged RC builds. Set the final version and date at approval, then rebuild and verify the release artifact. |
| Client handoff | Open | [Examples and expected fields](client-handoff.md) updated. Client qualification follows sensor release. |

## Release decision

Link [verification results](verification.md) before marking an area verified.
Reopen affected areas after relevant changes. Record any accepted deferral
with its impact, rationale and maintainer decision in [findings](findings.md).
At sign-off, record the candidate commit, artifact, date, outstanding exceptions
and release decision here.

[Engineering log](../../engineering-log.md) · [Record conventions](../../README.md)
