# Argus 5.2.0 sensor readiness

**Release on hold.** The pushed RC `412415a` includes the IPv6 matrix and
explicit key fixes. It still merges ICMPv6 router solicitations from
different senders. The fix branch at `08e4ef8` passed local macOS and
Ubuntu checks ([V021](verification.md#v021)). Independent review and
integration of [007](findings.md#argus-520-007), physical interface changes,
extended operation on a dedicated sensor and artifact approval remain open.

| Area | State | Evidence and remaining work |
| --- | --- | --- |
| Architecture and lifecycle | Partial | [V011](verification.md#v011) covers inventory and synthetic notifications. [V023](verification.md#v023) covers controlled live traffic. Physical link changes and renumbering remain open. |
| Flow identity and accounting | Blocked on RC | [V020](verification.md#v020) covers explicit keys and IPv6 matrices. [V021](verification.md#v021) compares ICMPv6 on the RC and fix branch. |
| Output and concurrency | Verified locally | [002](findings.md#argus-520-002) passed file-limit and final drain checks. [V012](verification.md#v012) matched paced file and socket output through STOP. |
| Configuration compatibility | Verified locally | [003](findings.md#argus-520-003), [004](findings.md#argus-520-004) and hostname expansion passed in all four [V011 builds](verification.md#v011). |
| Build coverage | Verified on `412415a` | [V022](verification.md#v022) confirms all seven hosted jobs passed. Repeat CI after integrating the ICMPv6 change. |
| Memory and regression tests | Verified locally | [V021](verification.md#v021) covers 35/35 threaded, 34/34 alternate, 20/20 stress iterations and 735 saved inputs on both platforms. |
| v5 compatibility | Partial | [V012](verification.md#v012) matched 40,000 decoded rows. Check [locality correction](client-handoff.md#endpoint-locality-client-release-action) and [IPv6 counters](client-handoff.md#ipv6-metric-counters) during client review. |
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
