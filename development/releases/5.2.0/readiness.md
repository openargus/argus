# Argus 5.2.0 sensor readiness

**Release on hold.** On `46e3101` the sensor merges ICMPv6 router
solicitations from different senders even with locality disabled.
Resolve [007](findings.md#argus-520-007) and repeat the affected checks.
Physical interface changes, sustained live capture and final artifact
approval remain outstanding.

**Linux CI and matched replay complete for this candidate.** All four
Ubuntu jobs passed on `7ddc9540` and `46e3101`. [V018](verification.md#v018)
checks the job logs and the [V014](verification.md#v014) measurements on
`5d24060`. The maintainer accepted the timing differences for 5.2.0.

| Area | State | Evidence and remaining work |
| --- | --- | --- |
| Architecture and lifecycle | Partial | [V011](verification.md#v011) covers inventory and synthetic notifications. Physical interface changes and an extended live soak remain. |
| Flow identity and accounting | Blocked | [V019](verification.md#v019) confirms [007](findings.md#argus-520-007). [001](findings.md#argus-520-001), [V011](verification.md#v011) and [V012](verification.md#v012) cover the passing modifier, matrix and UDP cases. |
| Output and concurrency | Verified locally | [002](findings.md#argus-520-002) passed file-limit and final drain checks. [V012](verification.md#v012) matched paced file and socket output through STOP. |
| Configuration compatibility | Verified locally | [003](findings.md#argus-520-003), [004](findings.md#argus-520-004) and hostname expansion passed in all four [V011 builds](verification.md#v011). |
| Build coverage | Ubuntu verified | [V018](verification.md#v018) confirms 35/35 scripts, SASL/libwrap and both non-threaded precision jobs. Candidate macOS coverage remains separate under [005](findings.md#argus-520-005). |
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
