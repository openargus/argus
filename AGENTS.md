# Repository Guidelines

## Passive network measurement

Argus supports network management through passive traffic accounting,
performance measurement and security monitoring. The sensor builds audit
records from packets observed on capture interfaces, saved captures and
flow data supplied by exporters such as NetFlow and sFlow agents. It learns
about traffic from these inputs without probing the observed hosts.

This repository builds the sensor. The
[Argus clients](https://github.com/openargus/clients) provide record readers such
as `ra`, aggregation, enrichment, presentation and the `radium` relay.

## Scope and release priorities

For release qualification, verify that the sensor preserves flow identity,
attributes packets and bytes to the correct direction and reporting interval,
reports capture drops and drains pending records through the final STOP MAR.
Check delivery to healthy outputs when another output stalls or fails.
Measure packet processing efficiency and resource use under sustained load.
Verify bounded memory use, platform portability and v5 record compatibility.
Record the revision, inputs, configuration, expected results and observed
differences so another engineer can reproduce each check.

Normally, coordinate changes to shared record definitions and semantics across
both repositories. Assess how existing readers will interpret sensor output.

**Argus 5.2.0 exception.** Finalize the sensor first, targeting release before
the end of 2026. A full client release-readiness cycle follows the sensor work.
Keep sensor fixes in this repository. For each client-visible change, record the
affected fields or behavior, expected decoding and a reproducible example or
fixture for that later cycle. Flag known incompatibilities during sensor review.
Resume the normal coordinated workflow after this release cycle.

For example, a change to the sFlow transport source ID should identify the
agent and sub-agent in the test input, the expected `inf` value in the sensor
record and what a client should display or group together.

## Architecture and source organization

Start with [the architecture overview](docs/architecture.md). Trace actual call
sites and build flags when documentation and implementation differ.

- `argus/argus.c` coordinates configuration, startup, signals and shutdown.
- `argus/ArgusSource.c` handles interfaces, capture formats and libpcap input
  filters. Capture callbacks invoke the modeler directly. Keep mutable packet
  scratch space local to its source or model.
- `argus/ArgusModeler.c` dispatches protocols, tracks flows and generates
  records. Protocol handlers such as `ArgusTcp.c` maintain specialized state.
  `argus/ArgusUtil.c` implements flow allocation, hashing, queues and socket writes.
- `ArgusSflow.c` maintains exporter-specific models keyed by agent and sub-agent
  within an input. `ArgusNetflow.c` handles imported flows and exporter-specific
  v9 templates. Preserve exporter isolation, identity and resource limits.
- `ArgusEvents.c` produces event records. `ArgusOutput.c` manages clients,
  management records and delivery. Threaded builds have a separate output
  consumer. Non-threaded builds service output inline. Preserve both paths and
  drain pending records before final shutdown.
- Argus output filters operate on records. Edit `common/grammar.y` and
  `common/scanner.l` for syntax, `common/argus_code.c` for compilation and
  `common/argus_filter.c` for evaluation.

## Flow identity and lifetime

The default model uses bidirectional `CLASSIC_5_TUPLE` classification.
`ArgusCreateFlow()` builds a protocol-specific descriptor. `ArgusCreateFlowKey()`
constructs the lookup key. Check classic and matrix base keys separately from
modifiers such as VLAN and MPLS. A modifier needs a valid base descriptor.

Trace `ArgusFindFlow()`, `ArgusNewFlow()` and `ArgusUpdateFlow()` together.
Bidirectional lookup canonicalizes endpoints. Preserve direction flags and
source/destination attribution when changing matching or counters. Keep the
internal table hash separate from the stable exported flow-hash DSR.

One live flow can produce multiple flow audit records (FARs). Status reporting
and idle expiration use separate queues. After a report, the next basic flow
update calls `ArgusZeroRecord()`. Define each new field's lifetime explicitly.
Interval times and packet/byte counts reset. Flow identity, creation time in
`ARGUS_CONTEXT_DSR` when enabled, and selected protocol state persist.

Management records (MARs) report sensor activity separately. For complete
unfiltered replay, include the final STOP MAR when summing interval counts.
Queue depths are snapshots. Flow-cache admission refusals are cumulative.

## Record format and backward compatibility

Preserve established wire layouts, identifiers, configuration behavior and
accounting semantics. Obtain agreement on intentional compatibility changes,
test them and document migration effects in [RELEASE_NOTES.md](RELEASE_NOTES.md).

Consult [the data model](docs/data-model.md), `include/argus_def.h` and
`include/argus_out.h`. Distinguish live `ArgusFlowStruct` state, queued
`ArgusRecordStruct` objects and serialized `ArgusRecord` data. Argus 5.2 uses v5
framing. Record lengths count 32-bit words, including the header.

For each Data Specific Record (DSR) change, review the entire lifecycle.

1. Check wire type, subtype, qualifier and length independently of the in-memory
   slot. Keep `dsrs[]`, the `dsrindex` presence mask and canonical storage consistent.
2. Check population, interval reset, `ArgusGenerateListRecord()` and
   `ArgusCopyRecordStruct()`, including records where the DSR is absent.
3. Check serialization and padding in `ArgusGenerateRecord()` in
   `argus/ArgusModeler.c`. Check byte-order conversion in `ArgusHtoN()` in
   `common/argus_util.c`.
4. Verify cleanup, record filtering and downstream decoding. For example,
   MAC DSR v2 is a PRP extension within a v5 stream.

## Memory ownership

| Allocation | Release |
| --- | --- |
| `ArgusMalloc`, `ArgusCalloc`, `ArgusMallocAligned` | `ArgusFree` |
| `ArgusAllocFlow` | `ArgusDeleteObject` |
| `ArgusMallocListRecord` | `ArgusFreeListRecord` |
| libc `malloc`, `calloc`, `strdup` | libc `free` |

Flow tables belong to individual models. The live-flow admission limit spans
models. Handle refused allocations and preserve existing flows. Flow deletion
removes queue and hash membership, releases owned storage and updates accounting.
When estimating memory use, budget the bucket array for every model separately
from live flow objects, optional packet history and pending output.

Queued records can outlive their flows. `ArgusGenerateListRecord()` transfers
user-data and encapsulation buffers to the record and clears the flow's pointers.
Deferred client output uses independent copies. Rebind pointers into copied
canonical storage and deep-copy owned payloads in `ArgusCopyRecordStruct()`.
Initialize reused pool entries explicitly. Check partial failures, retries,
reinitialization and shutdown for exactly one release per owned allocation.

## Build and portability

Use a C compiler with C11 atomics, Make, Flex, Bison, libpcap and zlib development
headers. Run from the repository root.

```sh
./configure
make -j4
bin/argus -X -r security-review/regression-tests/fixtures/babel.pcap -w sample.argus
ra -r sample.argus
```

Use a fresh output path. The last command requires the separate clients.
Edit `configure.ac`, the relevant M4 macros and `Makefile.in` templates for build
changes. Check generated `include/argus_config.h` for effective features. Inspect
`.debug`, `.devel`, `.threads` and `.memory` before configuring. The checked-in
header template also defines `ARGUSMEMDEBUG`. Rebuild cleanly after changing
shared layouts or configuration flags.

Linux and macOS are the primary [CI targets](.github/workflows/ci.yml). Preserve
other platform paths through feature checks and portable fallbacks. Account for
alignment, integer width and endianness. Check applicable builds with
`--without-threads`, `--without-nanoseconds`, SASL or TCP wrappers. In
nanosecond builds, model timestamps can store nanoseconds in `tv_usec`.
Use `argus/ArgusTimeDiff.h` for model time arithmetic.

## Runtime configuration

Either `-F` or `-X` suppresses implicit loading of `/etc/argus.conf`. Argument
order matters. `-F` loads a file at that point and `-X` resets configuration.
Check defaults, reset behavior and parsing in `argus/argus.c`. Test existing
syntax and boundary values. Packaged examples can override compiled defaults.

Update [configuration documentation](docs/configuration.md), relevant pages
under `man/` and affected samples under `support/Config/` and `pkg/`.

## Verification and performance

There is no `make check` target. After building, run
`sh security-review/regression-tests/run_all.sh`. The runner discovers
`test_*.sh` scripts. Put supporting files in the adjacent `fixtures/` directory.
Some tests use Python 3. Set `SKIP_STRESS_TEST=1` for a shorter development run.

- Replay the same capture and configuration before and after a change. Compare
  source IDs, flow keys, directional counts, reporting windows and final drain.
- Test ownership changes with allocation tracking and ASan/UBSan. For parser
  changes, replay the [saved corpus](security-review/fuzz/README.md) and run
  relevant capture-format tests.
- Exercise multi-source processing and both threading modes for concurrency
  changes. Unpaced replay alone leaves live capture and periodic events untested.
- Measure significant packet-processing, lookup, allocation and output changes
  against a baseline using comparable inputs and optimized builds. See the
  [flow-table benchmark](security-review/regression-tests/README.md#sustained-flow-table-benchmark).

## Working practices

### Shared engineering records

Before substantial work, read the [development guide](development/README.md),
the [5.2.0 readiness dashboard](development/releases/5.2.0/readiness.md) and
[open findings](development/releases/5.2.0/findings.md). Check the latest
[engineering log](development/engineering-log.md) for overlapping work.

For 5.2.0, Codex consolidates readiness and independent verification. OpenCode
records its fixes and tests against the same finding IDs. Re-read shared files
before editing and preserve concurrent entries. Link fixes to evidence and keep
implementation separate from verification. Before ending a substantial session,
record outcomes, skipped checks and next steps. Add client-visible changes to
the [handoff](development/releases/5.2.0/client-handoff.md).

### Changes and review

Check the branch, working tree and recent history before editing. Preserve
unrelated work. Distinguish observed behavior from inferred intent. Report
tests run, skipped checks and remaining compatibility or performance questions.

Match surrounding C style and naming. Many sensor files use three-space
indentation. Avoid incidental reformatting. For new files, follow the four-space
guidance in [CONTRIBUTING.md](CONTRIBUTING.md). Use `ArgusTypeName` for types
and `UPPER_CASE` for constants.

Use `type(scope): subject` for commits, for example
`fix(modeler): preserve direction across status reports`.
Use the [PR template](.github/PULL_REQUEST_TEMPLATE.md), link related
issues, describe compatibility effects and list test commands and platforms.
Obtain at least one reviewer approval before merging.
