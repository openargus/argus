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
records their scope. [V005](verification.md#v005) confirms all four on `1316f3a`.
Entry 005 tracks release coverage and 006 tracks measured resource costs.

## ARGUS-520-001

**P1 · Verified · Modifier-only flow keys**

The parser at `1316f3a` in [argus.c](../../../argus/argus.c) clears the default
key. `ArgusCreateFlow()` constructs a base descriptor and `ArgusCreateFlowKey()`
appends modifiers only to a populated descriptor. All three modifier-only cases emitted
zero FARs for four packets each.

**Original acceptance** Replay distinct tuples sharing a modifier. Compare `VLAN`,
`LAYER_2` and `LOCAL_MPLS` individually with their explicit classic-base
equivalents. Verify distinct flows, reverse-direction counts and explicit
matrix behavior.

**Fixed in `13ead87`** · [V007](verification.md#v007) · [V010 on `a7acf86`](verification.md#v010)

Those revisions supplied a classic base after checking the entire key.
Both matrix bases retained their grouping, including with VLAN listed first.

**Revised maintainer decision · `412415a`** · [V024](verification.md#v024).
A configured key requires one [explicit base](../../../docs/configuration.md#flow-model).
Migrate `VLAN` to `CLASSIC_5_TUPLE+VLAN`. Omitting the directive keeps
the classic default.

**Current acceptance** Check supported combinations in either term order,
default and `-X` behavior, reverse counts, matrix grouping and VLAN separation.
The [configuration test](../../../security-review/regression-tests/test_sensor_configuration.sh)
checks rejection of invalid settings with a diagnostic before writing records.
[V020](verification.md#v020) also covers
the explicit classic and matrix combinations in batch replay.

## ARGUS-520-002

**P1 · Verified · File-size limit during output**

At `1316f3a`, `ArgusBlockControlSignals()` in [ArgusUtil.c](../../../argus/ArgusUtil.c)
omitted `SIGXFSZ`. The [batch replay test](../../../security-review/regression-tests/test_replay_batches.sh)
restores the default disposition. Both builds terminated on signal 25 before
returning the expected failure status. The healthy output checks did not run then.

**Acceptance** On platforms with `SIGXFSZ`, repeat the file-limit case with
the default disposition. Check controlled failure status, no duplicate writes
and complete delivery to a healthy output such as a pipe.

**Fixed in `13ead87`** · [V007](verification.md#v007) · [V010 on `a7acf86`](verification.md#v010)

The daemon ignores `SIGXFSZ` before starting workers so the existing
write-error path can finish healthy outputs. Both modes returned status 1,
wrote the exact 8,193-byte file prefix and delivered all 8,209 flows through STOP.

[V013](verification.md#v013) independently reproduced the pre-fix failure on Linux.

## ARGUS-520-003

**P2 · Verified · Protocol timeout upper bound**

The parser at `1316f3a` used `ARGUSTIMEOUTQS - 1` (65533) for ordinary protocol
timeouts. The [configuration guide](../../../docs/configuration.md) and
[manual](../../../man/man5/argus.conf.5) permit 65534. Queue selection already
clamps the index in `ArgusProcessQueueTimeout()`.

**Acceptance** Exercise each ordinary timeout at 65534 and above the documented
limit. Verify valid queue selection and preserve the separate TCP fallow limit
of 65533.

**Fixed in `13ead87`** · [V007](verification.md#v007) · [V010 on `a7acf86`](verification.md#v010)

Ordinary timeouts now have a queue at index 65534. The fixture checks
retention at 65533 seconds and expiration at 65534. The separate TCP fallow
limit remains 65533.

## ARGUS-520-004

**P2 · Verified · Interface scan interval number bases**

The parser at `1316f3a` used decimal `ArgusConfigInteger()` for
`ARGUS_INTERFACE_SCAN_INTERVAL`. The baseline used base autodetection.

**Acceptance** Verify effective intervals of 16 seconds for `0x10`, eight for
`010` and ten for `10`. Cover trailing junk, overflow and range handling.

**Fixed in `13ead87`** · [V007](verification.md#v007) · [V010 on `a7acf86`](verification.md#v010)

Only the scan interval uses base autodetection. Effective values,
clamping and rejection of malformed input passed in both modes.

[V013](verification.md#v013) also observed the pre-fix rejection of `0x10` on Linux.

## ARGUS-520-005

**Verified · Candidate CI coverage**

At `1316f3a` the [workflow](../../../.github/workflows/ci.yml) selected pushes to `main`
and pull requests targeting `main`. A direct push to `argus-5.2.0.rc` alone
did not trigger it. GitHub returned no push or pull-request runs for `1316f3a`
when checked on 2026-12-21 ([V005](verification.md#v005)).

**Acceptance** Link CI results for the release candidate or record equivalent
Linux and macOS checks with exact revisions and any differences in coverage.

**Workflow update in `13ead87`** · [V007](verification.md#v007)

The updated workflow includes pushes and pull requests targeting
`argus-5.2.0.rc` and runs the full suite on both operating systems.
[V010](verification.md#v010) records local macOS coverage for `a7acf86`.
[V013](verification.md#v013) covers SASL, libwrap and non-threaded sFlow on
`1316f3a`, not the updated candidate. [V015](verification.md#v015) covers
hosted SASL/libwrap and both non-threaded precision jobs on `7fcc05f`, but
the Ubuntu regression job passed only 33/35. [V016](verification.md#v016)
records local investigation and corrections. [V017](verification.md#v017)
verifies all four hosted Ubuntu jobs on `7ddc9540`, including the complete
regression suite. [V018](verification.md#v018) confirms the same four jobs
on `46e3101` directly from the logs. These checks covered the Linux
portion of 005.

**Verified on `29db759`** · [V023](verification.md#v023) confirms all
seven hosted jobs, including both full suites and the macOS sanitizer
and corpus job, on the same sensor revision.
For the earlier `412415a` result and runner retries see [V026](verification.md#v026).
The published RC `239d2db` passed all seven jobs again in [V040](verification.md#v040).

## ARGUS-520-006

**Closed — no change required · Memory fix verified; Linux replay timing accepted**

On macOS arm64, [V006](verification.md#v006) measured 238.2 ms and
183.2 MiB for `1316f3a` versus 212.5 ms and 157.0 MiB for `2507d13`.
Both builds emitted the same decoded UDP rows. [V008](verification.md#v008) traces
the memory increase to a larger allocator size class. Removing two unused
return-address slots in `13ead87` restored the prior peak RSS and replay
performance on macOS. [V012](verification.md#v012) confirms the result
on `a7acf86`. [V013](verification.md#v013) measures Linux flow-table costs on
the older sensor only.

**Acceptance** Repeat the matched workload with comparable optimized builds.
Separate allocation, lookup and output costs, including peak live flows and
queued records. Check Linux and macOS. Document the resolution or a maintainer
decision on the measured tradeoff before sign-off.

**Linux result:** [V014](verification.md#v014) verified identical decoded UDP
rows and the pre-locality memory footprint on `5d24060`. Median replay time was
8.0% above baseline, 3.1% in a two-build repeat with fixed affinity; the
timing ranges overlapped. Peak RSS was within 0.1 MiB of baseline in both series.

**Maintainer decision, 2026-12-22:** The maintainer accepted the measured
Linux replay timing differences for 5.2.0. No dedicated-host repeat is required
to close 006. This accepts the observed tradeoff; it does not establish timing
parity or set a tolerance for future releases.

## ARGUS-520-007

**P1 · Verified · ICMPv6 router solicitations lose flow identity**

[V019](verification.md#v019) reproduced the Linux follow-up on `46e3101`
in both macOS builds. Two different senders produced one flow with both
endpoints set to `::`, including with locality disabled. Total packets and
bytes were correct, but the flow count and attribution were wrong. The
pre-locality baseline `2507d13` also merged the two senders.

At `e958641` the classic IPv6 path in [ArgusModeler.c](../../../argus/ArgusModeler.c)
returned from the ICMPv6 case before copying addresses into the descriptor.
[ArgusCreateICMPv6Flow()](../../../argus/ArgusIcmp.c) set type and code
without populating the endpoints. [ArgusCreateFlowKey()](../../../argus/ArgusUtil.c)
then used that descriptor. The incorrect addresses reached the wire before
any client processing.

**Acceptance** Replay V019 with both locality settings. Require two
distinct flows to `ff02::2`, one 62-byte packet per sender, correct source
addresses and two creations through a single final STOP. Expect locality
`0,2` and `1,2` when enabled and no Locality DSR when disabled. Keep the
UDP control passing and check bidirectional request and reply attribution
when changing the shared ICMPv6 path.

**Fixed in `29db759`** · [V020](verification.md#v020) · [Independent V021](verification.md#v021) · [Hosted V023](verification.md#v023)

The handler copies the address pair and reverses it for lookup when it
maps a reply to its request type. The [replay regression](../../../security-review/regression-tests/test_replay_batches.sh)
checks both senders, UDP controls, echo arrival order, unidirectional
types and management totals. The v5 layout is unchanged.

**Echo identity decision, 2026-12-22:** The maintainer chose to distinguish
simultaneous echo identifiers as in `08e4ef8`. `29db759` preserved direction
but combined different IDs between the same endpoints. Require matching
replies by ID, one flow across sequence changes, separate opposite
initiators and a network-order ID in the existing last word. See
[branch tests](verification.md#v025) and [reconciliation](verification.md#v028).
The [independent review](verification.md#v029) found a byte-order change
in imported ICMPv6 records. [V030](verification.md#v030) limits the
conversion to captured echoes and checks NetFlow v9 against the RC.
[V031](verification.md#v031) independently verified both paths.

## ARGUS-520-008

**P1 · Verified · IPv6 layer-three matrix lost both addresses**

The matrix path set a descriptor header but left both address fields zero,
merging unrelated IPv6 pairs. `4919370` copies the endpoints and preserves
direction. [V024](verification.md#v024) records the reproduction and RC
integration. The affected records contained numeric locality `2,2`.

**Acceptance** Run `sh security-review/regression-tests/test_locality.sh`.
Verify distinct address pairs, grouping across ports, directional counts,
ordered unidirectional pairs and locality relative to the configured /64.
The integrated fixture passed in [V020](verification.md#v020) and
[V023](verification.md#v023).

## ARGUS-520-009

**P1 · Verified · Incorrect v5 Transport DSR length with optimized GCC**

[V032](verification.md#v032) reproduced this on Ubuntu arm64 with GCC
13.2 at `-O2` on both `fbe402c` and `5df0f21`. For monitor 99 with an
interface ID and sequence number, the sensor writes four words but
declares two. Readers lose the next DSR boundary. The error affects
both live interfaces and saved captures and predates the echo ID merge.

**Acceptance** On the same Ubuntu target, build with the default flags
and with `CC=gcc CFLAGS="-O2 -g"`. Check the Transport length and the
next Flow DSR, numeric endpoints, counters and timestamps in network
order. Cover implicit and explicit interface IDs, repeat the batch
regression and verify live P3a output through STOP. Preserve the v5 layout.

**Fixed in `b9eaa13`** · [V035](verification.md#v035) verifies the saved
capture and batch regression in both builds. [V034](verification.md#v034)
passed live on the parent with default flags. [V036](verification.md#v036)
verified the optimized fix live through STOP, including all 328 FARs
decoded independently and with `ra` 5.0.4.

## ARGUS-520-010

**P1 · Verified · Short IPv6 packets on Linux cooked input produce no flows**

[V033](verification.md#v033) reproduced this on both ICMPv6 parents and
the merge. Four complete 64-byte `DLT_LINUX_SLL` frames were counted
through STOP, with zero drops and zero flow creations. UDP controls also
failed. [ArgusSllPacket()](../../../argus/ArgusSource.c) supplied a synthetic
Ethernet header but set the model lengths to the SLL payload length.
The Ethernet handler deducted another header.

**Acceptance** Replay V033 with both threading modes. Require two echo IDs,
the correct directional counts, two solicitation senders and two UDP flows.
Keep the 48-byte IP packet metric, 64 captured bytes per packet through
STOP and [PRP SLL accounting](../../../security-review/regression-tests/test_prp_mac_v2.sh).

**Fixed in `5ad409e`** · Both parsing lengths include the synthetic header.
Flow accounting still uses the SLL payload length. [V037](verification.md#v037)
verified the original capture, both threading modes, directional counters,
management totals through STOP and PRP accounting. [V038](verification.md#v038)
independently confirmed both corrections.

## ARGUS-520-011

**Verified · Optional UDP packet dumps select the wrong frames**

[V037](verification.md#v037) observed missing IPv6 UDP packets in a
protocol-filtered Linux cooked dump. [V041](verification.md#v041)
reproduced it on `239d2db` with Ethernet and Linux cooked input on both
primary platforms. On mixed cooked input the dump could also contain
a packet outside the requested protocol. Operators using
`ARGUS_PACKET_CAPTURE_ON_PROTO=udp` cannot rely on these dumps to contain
all and only the selected packets. The tested flow and management totals
were unaffected.

**Acceptance** Compare raw packet bytes and order with UDP selection
enabled and disabled. Exercise IPv4 and IPv6, both mixed orders and a
non-UDP control on Ethernet and Linux cooked input. Require exactly the
selected original frames, unchanged flow accounting and one final STOP.
Repeat on both primary platforms and check threaded and non-threaded
builds.

**Working tree on `239d2db`** · [V042](verification.md#v042) identifies the
tested files and local results. `ArgusPcapPacket()` clears the match before
each link decoder runs. IPv6 matching uses the Next Header fields read
from the base header and parsed extensions. The [batch regression](../../../security-review/regression-tests/test_replay_batches.sh)
passed on macOS and Ubuntu in both threading modes.

**Fixed in `dff2c89`** · [V043](verification.md#v043) independently
reproduced the baseline failure and verified all six patched builds.
Dump selection preserved the original frame bytes and order, and all
compared flow records were byte-identical to the baseline.

## ARGUS-520-012

**Fixed — awaiting independent verification · December 31 Strix sensor assessment**

The assessment identified 23 findings (one High, 17 Medium and five Low).
`54b0709` on `strix_12_31`, based on `47b2755`, addresses the sensor changes.
The numbers below are the original finding numbers from Strix run `argus_7a04`.
That run was marked stopped. [V044](verification.md#v044) records implementation
checks. [V046](verification.md#v046) maps the integrated regression results to
each number. Independent closure or an explicit maintainer disposition is
pending for each number.

| Strix finding | Acceptance on the candidate |
| --- | --- |
| 1 Juniper, 2 Prism, 3 ARCNET, 6 AVS, 7 ATM, 9 Cisco HDLC | Validate the link prefix and decoded offsets against both lengths and any conversion buffer. Recover the expected tuple or WLAN identity from ordinary frames and retain the original frame for packet dumps. |
| 4 sFlow capacity, 14 exporter allocation | Register on a supported header sample. Preserve active identities at capacity, reuse an idle slot, drain its pending flows and bound each exporter's bucket allocation. |
| 5 TCP, 11 PPPoE, 21 UDT | Read only through the captured and protocol-declared bounds. Preserve TCP user bytes on complete headers, exclude Ethernet padding from PPPoE and update only complete UDT ACK words on both transports. |
| 8 NetFlow ASNs, 19 fragment tracker, 23 IS-IS LSP | Decode source/destination ASNs, separate fragment IDs and out-of-order qualifiers, and L1/L2 LSP sequence/checksum in network order. Check the next DSR boundary. See the [client handoff](client-handoff.md#december-31-strix-sensor-changes). |
| 10 SASL | An incomplete login expires while the listener handles a second client. Retain the credential acceptance and rejection paths. |
| 12 output rotation, 13 credentials, 16 event programs (High) | Refuse mismatched real/effective IDs before configuration. After acquiring privileged resources, apply the final identity and groups before opening or rotating outputs or running events. |
| 15 PID file, 22 Unix listener | Retain a lock on the validated PID slot; simultaneous daemons use distinct slots. An occupied listener path survives a second launch. Check ownership, orderly cleanup and restart. |
| 17 NetFlow expansion and queues | Account for input bytes and in-memory record size. Bound each output queue; a healthy destination receives every admitted import and one final STOP when another destination stalls. |
| 18 sampled-frame lengths, 20 raw IP | Preserve IPv4/IPv6 tuples on offline and live inputs. Use `frame_length - stripped` for bytes, captured length for parsing and one packet per sample. |

**Maintainer decision for #4 (2026-12-31):** The host firewall controls who may
send to a live collector. No Argus sender allowlist or additional access-control
dependency. The sensor's cache admission, reclamation and memory bounds still
apply to traffic the host admits; a declared agent address is not authentication.
