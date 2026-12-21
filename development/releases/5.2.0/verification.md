# Argus 5.2.0 verification

[Readiness](readiness.md) · [Findings](findings.md) · [Client handoff](client-handoff.md)

Append a numbered entry per review or test run. Include date, contributor,
commit and local changes, platform, build flags, commands, inputs, expected
behavior, observed results, skipped checks and related finding IDs. Reference
earlier entries when superseding them. Only credit results to the tested code.

## V001

**2026-12-21 · Codex · Static baseline review**

- Sensor branch `argus-5.2.0.rc`, HEAD `625875f3544474f922a16e61b7b0b4a27c1ac349`,
  [VERSION](../../../VERSION) `5.2.0.rc`. Comparison tag `v5.0.4` resolves to
  `93dd8296cb374a70a07e65537647c3fe17dc5889`.
- Reviewed on macOS arm64. Local configuration showed threads, nanosecond
  timestamps, debug and memory tracking enabled, SASL and TCP wrappers disabled.
  This describes the generated header only.
- Inspected `git status -sb`, `git rev-parse HEAD`, `git diff --stat`, source,
  test scripts, [CI](../../../.github/workflows/ci.yml) and
  [distribution rules](../../../Makefile.in). The working tree included 18
  modified tracked files and untracked event-output tests. The pending changes
  are outside the identified commit.
- Observed the parser, signal-mask and workflow differences in
  [001–005](findings.md). Reviewed flow reset, record transfer, retry copies
  and cleanup paths. The source archive list excludes `development/`.
- **Limitations** No sensor build, runtime tests, client decoding, benchmarks,
  archive build or CI run inspection in this review.

## V002

**2026-12-21 · Codex · Documentation checks**

On macOS arm64 at the V001 baseline with the new records, a local Python
check resolved relative Markdown links and anchors in `AGENTS.md` and the six
development files. All five finding IDs were unique and linked from the
dashboard. The script paths below existed and `sh -n` accepted the command
block. These checks cover the documentation only.

## Planned checks

Use a clean checkout of the chosen candidate. Run commands from its root.
Keep separate builds for the comparison tag and feature variants.

```sh
git rev-parse HEAD
git status --short
./configure
make -j4
sh security-review/regression-tests/test_sensor_configuration.sh
sh security-review/regression-tests/test_replay_batches.sh
sh security-review/regression-tests/run_all.sh
```

Add the missing [acceptance cases](findings.md) before claiming coverage.
Repeat relevant checks with `--without-threads` and `--without-nanoseconds`.
Use the [CI configurations](../../../.github/workflows/ci.yml) for optional
libraries and sanitizers. Follow the [regression guide](../../../security-review/regression-tests/README.md)
for stress and benchmark procedures and the [saved corpus guide](../../../security-review/fuzz/README.md)
for replay.

Compare equivalent configurations and identical captures on both versions.
Record the input, expected changes and unexplained differences. Use fresh
output files. Run `make dist` only in a disposable configured checkout because
it invokes `distclean`. Verify the unpacked archive builds and installs into a
staging destination.
