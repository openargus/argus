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
records their scope. Runtime effects remain unverified. Entry 005 tracks
release coverage separately.

## ARGUS-520-001

**P1 · Open · Modifier-only flow keys**

The working parser in [argus.c](../../../argus/argus.c) clears the default
key. `ArgusCreateFlow()` constructs a base descriptor and `ArgusCreateFlowKey()`
appends modifiers only to a populated descriptor. A modifier alone may lose
flow separation.

**Acceptance** Replay distinct tuples sharing a modifier. Compare `VLAN`,
`LAYER_2` and `LOCAL_MPLS` individually with their explicit classic-base
equivalents. Verify distinct flows, reverse-direction counts and explicit
matrix behavior.

## ARGUS-520-002

**P1 · Open · File-size limit during output**

The working `ArgusBlockControlSignals()` in [ArgusUtil.c](../../../argus/ArgusUtil.c)
omits `SIGXFSZ`. The existing [batch replay test](../../../security-review/regression-tests/test_replay_batches.sh)
ignores it. Default signal handling may terminate the sensor before it reports
the file error and drains other outputs.

**Acceptance** On platforms with `SIGXFSZ`, repeat the file-limit case with
the default disposition. Check controlled failure status, no duplicate writes
and complete delivery to a healthy output such as a pipe.

**Linux result:** [V013](verification.md#v013) confirms uncontrolled SIGXFSZ
termination in both threading modes on `1316f3a2`; acceptance failed.

## ARGUS-520-003

**P2 · Open · Protocol timeout upper bound**

The working parser uses `ARGUSTIMEOUTQS - 1` (65533) for ordinary protocol
timeouts. The [configuration guide](../../../docs/configuration.md) and
[manual](../../../man/man5/argus.conf.5) permit 65534. Queue selection already
clamps the index in `ArgusProcessQueueTimeout()`.

**Acceptance** Exercise each ordinary timeout at 65534 and above the documented
limit. Verify valid queue selection and preserve the separate TCP fallow limit
of 65533.

## ARGUS-520-004

**P2 · Open · Interface scan interval number bases**

The working parser uses decimal `ArgusConfigInteger()` for
`ARGUS_INTERFACE_SCAN_INTERVAL`. The baseline used base autodetection.

**Acceptance** Verify effective intervals of 16 seconds for `0x10`, eight for
`010` and ten for `10`. Cover trailing junk, overflow and range handling.

**Linux result:** [V013](verification.md#v013) failed the first (`0x10`) case
on `1316f3a2`. The remaining interval cases were not reached.

## ARGUS-520-005

**Confirmed · Candidate CI coverage**

The [workflow](../../../.github/workflows/ci.yml) selects pushes to `main`
and pull requests targeting `main`. A direct push to `argus-5.2.0.rc` alone
does not trigger it. [V013](verification.md#v013) found no Actions runs for
`1316f3a2`. Both Linux optional-feature checks and non-threaded sFlow passed;
non-threaded replay failed. Same-revision macOS evidence is still needed.

**Acceptance** Link CI results for the release candidate or record equivalent
Linux and macOS checks with exact revisions and any differences in coverage.
