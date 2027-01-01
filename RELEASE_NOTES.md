# Argus Release Notes

For the complete commit history, see `git log` or <https://github.com/openargus/argus/commits>.

---

## Argus 5.2.0

**Argus 5.2.0** improves the cyber resilience of the Argus passive network audit sensor. Argus produces records for network operations, performance analysis and security monitoring. It preserves **Argus v5** wire-header compatibility (`ARGUS_VERSION_5`, MAR `5.2`) and adds IEC 62439-3 Parallel Redundancy Protocol (PRP) trailer and supervision telemetry, persistent flow creation-time tracking for long-lived flows and raw IPv6 (`DLT_IPV6`) capture support.

### Highlights & New Features

For live inputs, `ARGUS_MAR_INTERFACE_INTERVAL` sets the periodic interface
snapshot interval (default `0`), and `ARGUS_MAR_INTERFACE_REPORTING=yes`
independently enables transition records (default `no`). To retain both kinds
from the earlier interval-only prototype, set both directives. Readers and
relays must support MAR cause `0xa0`, interface body version `2` within v5
framing. The observation time, sensor ID and four-byte capture interface ID
occupy the v1 MAR slots. Leave both settings disabled until compatible
readers and relays are in place. Older readers can interpret interface
names as packet counters. Ordinary START, STATUS and STOP keep their
existing layouts.
Changes enter the capture model's status queue at observation time and
are reported on the normal FAR interval without splitting active flows. See the
[interface observation format](docs/data-model.md#interface-observations).

#### 1. Parallel Redundancy Protocol (PRP) Telemetry (IEC 62439-3)
- **Bidirectional PRP Redundancy Control Trailer (RCT) Accounting (`ARGUS_MAC_DSR_V2`)**:
  - Recognizes **PRP-1** 6-byte RCTs (`0x88fb` suffix, normal tail and RCT-before-FCS placements, Ethernet, VLAN-tagged, and Linux cooked `SLL` captures) and **PRP-0** 4-byte trailers on known payload boundaries (with optional heuristic tail matching on opaque EtherTypes via `ARGUS_PRP0_HEURISTIC=yes`).
  - Extends `ARGUS_MAC_DSR` (`type=0x42`, `subtype=0x02`, 17 words / 68 bytes) when MAC data generation is enabled (`-m` / `ARGUS_GENERATE_MAC_DATA=yes`) and at least one valid LAN A or LAN B frame is observed in the reporting window; non-PRP flows continue to emit the unchanged 5-word `ARGUS_MAC_DSR_BASE` (`subtype=0x00`) format byte-for-byte.
  - Tracks per-direction **LAN A / LAN B packet counts**, **sequence-matched pairs** (within a 1-second matching window across status intervals), **signed inter-LAN arrival skew** (`LAN B - LAN A` in microseconds), and **malformed-RCT flags** without altering physical packet/byte counters in the Metric DSR.
- **PRP Supervision Frame Telemetry (`ARGUS_NETWORK_SUBTYPE_PRP`)**:
  - Parses post-VLAN EtherType `0x88fb` PRP-1 and PRP-0 supervision frames into a fixed 11-word (44-byte) `ARGUS_NETWORK_DSR` (`type=0x30`, `subtype=0x46`).
  - Records supervision version, sequence, path, duplicate-discard (`20`) / duplicate-accept (`21`) node mode, reporter source MAC, and separated unauthenticated role claims (**Node A**, **Node B**, **RedBox**, **VDAN**), plus `TRUNCATED`, `MALFORMED`, and intra-window `CLAIM_CONFLICT` indicators.
  - Supports full supervision payload capture via the User Data DSR when control-plane capture (`-C` / `ARGUS_CAPTURE_FULL_CONTROL_DATA`) is enabled.

#### 2. Flow Creation Time Context DSR (`ARGUS_CONTEXT_DSR`)
- Added `ARGUS_CONTEXT_DSR` (`type=0x52`, DSR index `25`, `struct ArgusContextStruct`) to record the absolute creation timestamp (`ctime`) of the first packet that instantiated a flow.
- Unlike `ARGUS_TIME_DSR`—which resets on each periodic status report to bound the current reporting window—`ARGUS_CONTEXT_DSR` persists across status resets so downstream analytics always retain the true origin time of long-lived flows.
- Enabled by default (`ARGUS_GENERATE_CREATION_TIME=yes` in `argus.conf`; set to `no` to disable).

#### 3. Raw IPv6 Capture Support (`DLT_IPV6`)
- Added native packet-source handling for `DLT_IPV6` devices and capture files.

#### 4. Capture-source endpoint locality (`ARGUS_LOCAL_DSR`)
- `ARGUS_GENERATE_LOCALITY=yes` emits the established client locality DSR (`0x6A`).
  Packet-derived reports now use the assignments known on the first observed packet
  of each reporting interval. Renumbering does not relabel a report awaiting export.
  For each IP endpoint, `0` means the interface itself, `1` its subnet and `2` elsewhere
  or no assignment. Default: off. See [configuration and fallback examples](docs/configuration.md#endpoint-locality).
- The numeric ordering differs from legacy client locality scores and symbolic names.
  Default direction correction in `ralabel` 5.0.4 can swap IPv4 and IPv6 endpoint
  scores even with `RALABEL_LOCALITY_OVERWRITE=no`. To preserve the sensor's
  numeric scores, set `RA_RECORD_CORRECTION=no` in the client configuration
  passed to `ralabel -F`.
- Compact IPv4 ARP flow DSRs now include the complete hardware address and word padding,
  even with locality disabled. A six-byte MAC requires **seven** words, previously six;
  existing readers could skip the short record.

### Sensor Performance & Replay

- **Configuration change:** Each `ARGUS_FLOW_KEY` must name exactly one base.
  Replace modifier-only settings such as `VLAN` with `CLASSIC_5_TUPLE+VLAN`
  to retain the earlier RC's implicit five-tuple grouping. Invalid definitions
  stop startup. Omitting the directive still selects `CLASSIC_5_TUPLE`.
  See [supported combinations](docs/configuration.md#flow-model).
- IPv6 `LAYER_3_MATRIX` records now carry the captured address pair. Previously,
  unrelated IPv6 pairs could be merged under `::,::`, losing their identity and
  preventing correct locality scores. Existing records cannot recover the lost addresses.
- Classic ICMPv6 flows now retain both IPv6 addresses in the existing 11-word
  v5 Flow DSR. Router solicitations from different senders produce separate
  flows. Echo exchanges between the same hosts now group by identifier
  across sequence numbers. Bidirectional replies match their request, with
  counts and locality in first-observed direction. Flow counts and hashes
  can change for formerly merged senders or echo identifiers.
- Optimized GCC builds now write the complete v5 Transport DSR length,
  including the interface and sequence number when present. A short length
  in older output could prevent decoding the remaining fields. Replay the
  original capture to regenerate affected records.
- Linux cooked captures (`DLT_LINUX_SLL`) now report short IPv6 packets
  that previously appeared only in management totals. Flow bytes still
  exclude the cooked header; capture totals include it.
- `ARGUS_PACKET_CAPTURE_ON_PROTO=udp` now saves IPv6 UDP as well as
  IPv4 UDP on Ethernet and Linux cooked input. A match on one frame no
  longer selects unrelated cooked frames that follow it. The filter
  affects only the packet dump; flow and management records are unchanged.
- Ordinary protocol timeouts accept the full 65,534 seconds. TCP fallow retains its separate 65,533-second limit. Interface scan intervals again recognize hexadecimal and leading-zero octal values.
- When an output reaches the process file-size limit, Argus reports the write error, drains healthy outputs and returns failure. A partial write can leave the limited file with an incomplete final record.

- Flow tables can use zero-filled pages on demand. The compiled default remains 16,777,216 buckets per model (128 MiB of address space on a 64-bit sensor). Smaller sample settings remain explicit. See [flow table sizing](docs/configuration.md#flow-model).
- Ordinary flows use less memory. Argus allocates the packet history for keystroke detection only when that feature is enabled.
- Ordinary replay skips per-packet file position checks. Follow mode (`-f`) resumes after the last complete packet if a capture grows mid-packet.
- Unpaced offline replay groups flow records in writes of up to 64 KiB per unfiltered regular file. A failed batch write produces a nonzero exit status. Output and capture workers signal new work and completion directly.
- End-of-input reporting now covers all pending flows, including captures with more than 4,096 pending reports or fractional `-S` intervals. Management records retain outstanding counters from finished sources, and threaded output emits a final v5 STOP after the last producer finishes.

### Sensor Resilience & Cybersecurity

These changes help Argus continue producing accurate audit records under stress and protect access to those records. Argus does not forward, block or alter the traffic it observes.

- **Service startup:** install `argus` with mode `0755`. Setuid/setgid invocations are refused before configuration parsing. A root-started service drops supplementary groups when switching credentials and uses the configured user's primary group unless `-g` overrides it. Capture setup precedes the permanent drop; output files, rotation, SASL and event programs run with the final credentials. PID files use locked, owner-controlled slots.
- **Listener migration:** `-P -1` moves from `/tmp/argus.sock` to `/var/run/argus/argus.sock` inside the runtime root. Provision that directory for the service account and update client socket paths. The sensor refuses an occupied pathname. SASL negotiations advance independently with a five-second total login deadline.
- **Flow import:** sFlow registers exporters on supported header samples, reuses idle slots at capacity, and caps each exporter table at 65,536 buckets. Raw IP samples retain their IP tuples; byte counts use frame length minus stripped bytes. NetFlow v9 now bounds datagram expansion and paces producers at a configurable queue threshold; see [configuration](docs/configuration.md#interfaces--capture) before replaying dense exports.
- **Audit records:** imported NetFlow records can now carry source/destination AS numbers, fragment flows carry the compact five-word fragment Network DSR, and IS-IS LSP sequence numbers use network byte order. Regenerate affected historical records from the original inputs. ARCNET IP frames are classified by their network protocol; truncated link, TCP, PPPoE and UDT headers no longer contribute fields beyond their captured or declared boundaries.
- **Reader compatibility:** Earlier `radsrs` builds displayed fragment summary integers byte-swapped on macOS arm64. Use a reader with the [fragment decoding fix](https://github.com/openargus/clients/commit/f6e558f0ffff1b04277a310c8ac0074fa74e6615). The raw v5 fields use network byte order; see the [DSR table](docs/data-model.md#4-complete-dsr-type-table-v5-current).

- **Flow Cache Capacity**: `ARGUS_FLOW_CACHE_MAX_FLOWS` limits live flow objects across all sources (default 1,000,000). At capacity, Argus continues tracking existing flows and counts each refusal internally. It does not emit a flow-cache supplement. Other memory use is outside this limit.
- **Interface discovery**: `ind:all` includes loopback and interfaces without IP addresses. Threaded Linux and macOS sensors use kernel notifications to follow interface changes, falling back to `ARGUS_INTERFACE_SCAN_INTERVAL` when notifications are unavailable. Configure explicit interfaces if you need to retain a narrower capture scope.
- **Loopback-Only Access Port by Default**: When `ARGUS_ACCESS_PORT` / `-P` is enabled without an explicit `ARGUS_BIND_IP` / `-B`, Argus now binds the client listener exclusively to `127.0.0.1` and `::1` rather than wildcard `INADDR_ANY` / `in6addr_any`. Specify `-B 0.0.0.0` / `-B ::` (or `ARGUS_BIND_IP`) to expose the port on non-loopback interfaces.
- **Fail-Closed Output Filter Compilation**: Invalid output filter expressions in `ArgusInitOutput()` now terminate startup cleanly with a non-zero exit status instead of failing open and streaming unfiltered records.
- **Packet, Tunnel & Capture-Format Bounds Validation**: Hardened packet callbacks and protocol decoders against truncated captures, short wire lengths, malformed headers, and pointer/length arithmetic bugs across:
  - **Linux cooked (`DLT_LINUX_SLL`)**, **FDDI**, **PPP / PPP-HDLC / PPP-BSDOS / SLIP**, **ENC / NULL**, **IEEE 802.11 Radiotap**, **GRE** (including `DLT_RAW` + reverse GRE-TEB MAC handling), and **Endace ERF / DAG** capture streams.
  - Bounded reverse-direction initial MAC DSR copies to `sizeof(struct ether_addr)`, guarded `NULL` endpoint header dereferences on mixed L3/L2 flows, and reset per-packet header/protocol state on entry to `ArgusProcessIpPacket()`.
  - Fixed heap overread, use-after-free, and double-free bugs in encapsulated capture buffers, plus a stack-buffer pointer reset bug when parsing multi-line `argus.conf` entries.
- **NetFlow & sFlow Ingestion Hardening**:
  - Hardened **NetFlow (v1/v5/v6/v7/v8/v9)** datagram parsing against truncated headers/FlowSets and malformed templates, with per-exporter template isolation, template expiry, template count/byte caps, and per-datagram record limits. NetFlow v9 now limits each sender IP to 32 of an input's 256 exporter slots by default (`ARGUS_NETFLOW_MAX_EXPORTERS_PER_SENDER`).
  - Hardened **sFlow v5** datagram/XDR parsing against truncated headers, IPv6 agent addresses, oversized strings, and short sampled headers. Offline replay and live `sflow://` inputs track exporters by agent address and sub-agent ID (`ARGUS_SFLOW_MAX_EXPORTERS`, default `8` per input). The transport source ID's `inf` field now carries the numeric protocol ID instead of the fixed text `sfl0`.

### Reliability, Concurrency & Bug Fixes

- **Multi-Source Thread Safety**: Replaced the shared global `DLT_LINUX_SLL` conversion buffer with per-source scratch buffers to eliminate data races across concurrent packet sources, and initialized the global allocation-tracking mutex (`memory.lock`).
- **Clean Signal & Shutdown Handling**:
  - Fixed production builds where shutdown-flag assignments were inadvertently compiled out without `ARGUSDEBUG`.
  - Fixed blocking `recvfrom()` on live `sflow://` UDP sockets and `--without-threads` multi-source `select()` loops so `SIGTERM` / `SIGINT` shut down promptly and cleanly.
- **Modeler & Sensor Fixes**:
  - Fixed `CLASSIC + LAYER_2 + VLAN` ARP header offset calculations when VLAN tags are present.
  - Fixed packet-size histogram bucketing so short frames are counted accurately in the first logarithmic bucket without integer underflow.
  - Cleared the discarded-DSR bitmask on reporting-interval resets so transient state does not carry into subsequent windows.
  - Fixed `setArgusID()` handling for `ARGUS_TYPE_INTERFACE` and `ARGUS_TYPE_STRING` source identifiers, and fixed `-D` CLI option parsing when invoked without an integer debug level.
  - Fixed input-filter cleanup ownership on shutdown/reinit.

### Build, Packaging, CI & Documentation

- **Build & Portability**:
  - Top-level `Makefile` targets now propagate sub-make build and install failures immediately instead of masking exit codes.
  - Added a portable `strlcpy()` fallback when unavailable in system libc, and removed `DEF_WEAK()` macro usage for CentOS/RHEL compatibility.
  - The source distribution is `argus-5.2.0.tar.gz`. Follow [INSTALL](INSTALL) to build it. `make install-doc` installs the README and release notes under `share/doc/argus-5.2`. The legacy RPM and Debian packaging files require distribution-specific updates before use.
- **Automated Regression & Fuzz Testing**:
  - Added deterministic sensor regressions and a separate ASan/UBSan concurrency stress test (`security-review/regression-tests/run_all.sh`). The packet harness (`security-review/fuzz/`) supports AFL++ and standalone sanitizer replay of saved inputs. See the [sensor evidence index](https://github.com/openargus/argus/blob/main/security-review/EVIDENCE.md) in the Git repository for coverage and limitations.
- **Documentation Parity**:
  - Updated `man/man8/argus.8`, `man/man5/argus.conf.5`, sample `argus.conf` files, `README.md`, and `docs/` (`architecture.md`, `configuration.md`, `data-model.md`, `getting-started.md`, `troubleshooting.md`) for `5.2.0`.

### Upgrade & Compatibility Notes

1. **Access Port Binding (`-P` / `ARGUS_ACCESS_PORT`)**: Deployments that rely on remote `ra*` / `radium` clients connecting to `argus` over the network without setting `ARGUS_BIND_IP` (or `-B`) must now explicitly configure `ARGUS_BIND_IP="0.0.0.0"` (and/or `"::"`, or a specific interface IP), as unconfigured bind addresses now default to loopback (`127.0.0.1` / `::1`).
2. **Wire Format & Client Compatibility**: Top-level record framing remains `ARGUS_VERSION_5` (`0x05`) with MAR version `5.2`. Existing `argus-clients` (`5.0.x`) read standard v5 streams; update to the companion `argus-clients` 5.2 build to decode and aggregate the new `ARGUS_MAC_DSR_V2` PRP metrics, `ARGUS_NETWORK_SUBTYPE_PRP` supervision records, and `ARGUS_CONTEXT_DSR` creation timestamps.
