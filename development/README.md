# Engineering records

Start with the [Argus 5.2.0 readiness dashboard](releases/5.2.0/readiness.md).
The sensor release comes first. A separate client readiness cycle follows.

| Record | What belongs here |
| --- | --- |
| [Engineering log](engineering-log.md) | Dated outcomes, decisions and next steps across releases |
| [Readiness](releases/5.2.0/readiness.md) | Current status, acceptance criteria and evidence for each release check |
| [Findings](releases/5.2.0/findings.md) | Stable issue IDs, impact, resolution and verification criteria |
| [Verification](releases/5.2.0/verification.md) | Revision-specific observations, tests, measurements and limitations |
| [Client handoff](releases/5.2.0/client-handoff.md) | Sensor changes that clients must decode or interpret, with examples |

## Sharing work

1. Check `git status -sb`, the latest log entry and relevant findings. Distinguish
   committed behavior from local changes. Record the base commit and any local
   changes that affect an observation.
2. Reuse existing IDs. Before allocating a new ID or updating a shared section,
   reread it and merge concurrent contributions. Preserve prior results, including
   failures. Add a rerun with a new evidence ID when the code changes.
3. Record the fix revision, check results and remaining work. Codex consolidates
   the 5.2.0 dashboard and reviews OpenCode's fixes independently. Link evidence
   instead of copying it between files.
4. Append a brief log entry for substantial work. Include date, contributor,
   revision, outcome, evidence and next action. Keep command transcripts, build
   products and local paths out of the log.

For a new release, create a versioned directory under `releases/` and update
the active links here and in [AGENTS.md](../AGENTS.md). Retain earlier records.

## Publication

Keep these files in Git. Treat them as public. Follow [SECURITY.md](../SECURITY.md)
privately for suspected vulnerabilities. Exclude credentials, customer captures
and sensitive diagnostics. Reference the existing [evidence index](../security-review/EVIDENCE.md)
for published work.

The source archive uses `DISTFILES` in [Makefile.in](../Makefile.in), which omits
`development/`. Publish verified user-facing changes in [release notes](../RELEASE_NOTES.md),
[guides](../docs/) and [manual pages](../man/). Keep working records out of the
distribution.
