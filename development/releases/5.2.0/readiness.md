# Argus 5.2.0 sensor readiness

**Release on hold.** Physical interface changes, sustained live capture
and final artifact approval remain outstanding. The full client cycle
follows sensor release.

**Sensor candidate `29db759`.** [Independent verification](verification.md#v021)
confirmed the [007](findings.md#argus-520-007) correction. Router solicitations
retain each sender and echo traffic retains its directional accounting.
All seven [hosted Ubuntu and macOS jobs](verification.md#v023) passed on this revision.

| Area | State | Evidence and remaining work |
| --- | --- | --- |
| Architecture and lifecycle | Partial | [V011](verification.md#v011) covers inventory and synthetic notifications. Physical interface changes and an extended live soak remain. |
| Flow identity and accounting | Verified | [V020](verification.md#v020) and [V021](verification.md#v021) cover [007](findings.md#argus-520-007), both locality settings, echo direction and the UDP control. [V022](verification.md#v022) checks other ICMPv6 types. |
| Output and concurrency | Verified locally | [002](findings.md#argus-520-002) passed file-limit and final drain checks. [V022](verification.md#v022) matched paced file and socket output through STOP. |
| Configuration compatibility | Verified locally | [V020](verification.md#v020) covers [003](findings.md#argus-520-003), [004](findings.md#argus-520-004), hostname expansion and the explicit flow-key base requirement that supersedes [001](findings.md#argus-520-001). |
| Build coverage | Verified | [V023](verification.md#v023) closes [005](findings.md#argus-520-005) with Ubuntu and macOS builds, SASL/libwrap and both non-threaded precision jobs. |
| Memory and regression tests | Verified | [V023](verification.md#v023) confirms 35/35 scripts and 20/20 stress iterations on each platform, plus 735 saved inputs on macOS. [V020](verification.md#v020) covers the local 34/34 non-threaded suite. |
| v5 compatibility | Partial | [V012](verification.md#v012) matched 40,000 decoded rows. Default `ralabel` 5.0.4 correction can [swap IPv4 and IPv6 locality scores](client-handoff.md#endpoint-locality-client-release-action). |
| Performance | Replay timing accepted | [V012](verification.md#v012) and [V014](verification.md#v014) match pre-locality peak RSS on macOS and Linux. The maintainer accepted the measured Linux slowdown for 5.2.0 ([006](findings.md#argus-520-006)); timing parity is not claimed. |
| Packaging and documentation | Partial | [V022](verification.md#v022) verifies the staged RC with the ICMPv6 regression. Set the final version and date at approval, then rebuild and verify the release artifact. |
| Client handoff | Open | [Examples and expected fields](client-handoff.md) updated. Client qualification follows sensor release. |

## Release decision

Link [verification results](verification.md) before marking an area verified.
Reopen affected areas after relevant changes. Record any accepted deferral
with its impact, rationale and maintainer decision in [findings](findings.md).
At sign-off, record the candidate commit, artifact, date, outstanding exceptions
and release decision here.

[Engineering log](../../engineering-log.md) · [Record conventions](../../README.md)
