# Security-review regression tests (sensor repo)

This directory holds small, targeted regression tests for specific fixes and hardening changes
from the 2026-09 security review and later follow-up work. See the
[fix and evidence index](../EVIDENCE.md). It is separate from `../fuzz/`, which
fuzzes/replays a corpus against the single `ArgusProcessPacket()`
choke point. These tests exist because several of the review's fixes are in code paths that
harness never reaches (signal handling, resource-file parsing, output-filter setup, the sFlow
read loop, and DLT_LINUX_SLL packet dispatch), so the fuzz-regression job alone does not exercise
them.

## What is (and isn't) covered here

- **Timeout queues and flow budgets**: `test_flow_cache_limit.sh` checks the final timeout
  queue (F-1), shared flow capacity, expiry, admission and output record reuse.
- **Configuration and source IDs**: `test_sensor_configuration.sh` checks TCP fallow timeout
  limits (F-2), link addresses (F-3), file groups (F-5), configuration error messages and
  four-byte string IDs in the transport structure and initial and status management records
  (F-32, F-33). It also checks the expanded hostname in the initial management record.
- **Shutdown, resource files and output filters**: `test_shutdown_signal_handling.sh` (F-38,
  F-48), `test_resource_file_parser.sh` (F-39) and `test_output_filter_fail_closed.sh` (F-40)
  exercise the sensor process directly.
- **Encapsulation capture**: `test_encaps_capture.sh` (F-41) checks zero padding, ownership
  transfer, serialization after flow deletion and the lifetime of retry copies.
- **Build failures**: `test_make_failures.sh` (F-49) uses disposable subdirectories to check
  that `make all` and `make install` propagate errors and stop at the first failed sub-make.
- **Concurrent sources**: `stress_multi_source_sll.sh` exercises SLL dispatch (F-37),
  per-source storage (F-43) and allocation tracking (F-46) under ASan/UBSan. A clean stress
  run cannot rule out timing-dependent races.

- **Access-port exposure policy**: `test_access_port_loopback_default.sh` verifies that a positive
  access port with no explicit bind address listens only on IPv4 and IPv6 loopback. An explicit
  bind address remains the required configuration for external TCP access.

- **Input-filter cleanup**: `test_input_filter_cleanup.sh` verifies that resource-file and
  command-line filters are released cleanly after offline processing. The CI job enables
  `ARGUSMEMDEBUG` so allocation-family mismatches fail this test.

- **DHCP jitter statistics**: `test_dhcp_time_overflow.sh` verifies that a long DHCP replay
  interval does not overflow the microsecond jitter sum of squares. The ASan/UBSan CI job runs
  this test.

- **GRE capture bounds**: `test_gre_capture_bounds.sh` verifies that a truncated GRE routing
  header cannot advance Argus past captured packet data. The ASan/UBSan CI job runs this test.

- **PPP/HDLC capture bounds**: `test_ppp_hdlc_capture_bounds.sh` verifies that a truncated
  PPP/HDLC header cannot be read past captured packet data. The ASan/UBSan CI job runs this test.

- **PPP, PPP/BSDOS, and SLIP capture bounds**: `test_ppp_slip_capture_bounds.sh` creates
  one-byte `DLT_PPP`, `DLT_PPP_BSDOS`, and `DLT_SLIP` captures with larger wire lengths and
  verifies that the reported callbacks reject them before reading or pointer arithmetic. The
  ASan/UBSan CI job runs this test.

- **ENC and NULL capture bounds**: `test_enc_null_capture_bounds.sh` creates `DLT_ENC` and
  `DLT_NULL` captures with captured or wire lengths shorter than their fixed headers and verifies
  that the callbacks reject them before fixed-header access or length subtraction. The ASan/UBSan
  CI job runs this test.

- **FDDI conversion bounds**: `test_fddi_capture_bounds.sh` creates short, inconsistent,
  truncated-payload, and oversized `DLT_FDDI` captures, plus a valid IPv4 frame. It verifies that
  FDDI conversion rejects unsafe input before FDDI/LLC access or copying while retaining normal
  conversion behavior. The ASan/UBSan CI job runs this test.

- **ERF/DAG record bounds**: `test_erf_dag_bounds.sh` creates raw `.erf` records with invalid
  record lengths, truncated payloads, short Ethernet/PPP/CHDLC capture data, and inconsistent
  wire lengths. It also retains valid Ethernet, PPP, CHDLC, padded, and multi-file ERF input
  processing, and confirms that a pcap filename merely containing `.erf` remains on the libpcap
  path. The ASan/UBSan CI job runs this test.

- **Replay timing**: `test_replay_timing.sh` compares `-T 1` with unpaced input, checks faster
  and slower replay on Ethernet and raw IP captures, verifies the original timestamp range,
  and sends SIGTERM during a long packet gap.

- **Replay completeness**: `test_replay_batches.sh` compares the v5 flow bytes from a pipe
  and a regular file for 8,209 pending flows, including fractional reporting intervals
  and default and explicit hash indices. It verifies Transport lengths for integer
  and IPv6 monitor IDs and decodes the following flow, timestamps and counters.
  The Ubuntu non-threaded nanosecond job runs this with GCC `-O2`.
  It checks flow and management totals for eight
  inputs and raw ERF data, a single final STOP (including a full output pipe), a file
  size limit during a write, and `-f` when a packet spans two appends. A raw IPv6
  (`DLT_IPV6`) exchange checks the UDP tuple, directional packet and byte counts,
  endpoint locality and management totals for three packets without Ethernet headers.
  Ethernet replays compare two ICMPv6 router solicitations with a UDP control
  with locality on and off. Echo cases check interleaved identifiers, sequence
  changes, both arrival orders, opposite initiators and unidirectional mode.
  Short Linux cooked IPv6 replays check UDP and ICMPv6 flow identity and
  count 48 payload bytes per flow packet and 64 captured bytes per packet.
  Filtered and unfiltered packet dumps check original link headers, timestamps,
  frame bytes and ordering for IPv4 and IPv6 UDP with ICMPv6 controls.
  The same replays compare all flow records and management totals through STOP.
  NetFlow v9 imports retain the destination-port bytes that share the echo ID
  field in the Flow DSR. TCP and SSH
  tracking must preserve Behavior DSR counts. CI runs it under ASan/UBSan and without threads.

- **sFlow datagram bounds**: `test_sflow_datagram_bounds.sh` sends malformed datagrams through
  both offline `sflow:<pcap>` and live `sflow://` sources. It covers a truncated version field,
  IPv6 agent address, oversized encoded string, sampled-header record, and sampled IPv4, IPv6,
  and Ethernet headers, while retaining a valid sFlow v5 sampled-packet path. The ASan/UBSan CI
  job runs this test.

- **sFlow exporter registry bounds**: `test_sflow_exporter_registry.sh` configures a two-exporter
  source limit across both offline `sflow:<pcap>` and live `sflow://` inputs, retains IPv4 and full
  IPv6 agent addresses, and checks the numeric sub-agent ID in each sampled flow's Transport DSR.
  Sub-agents reporting identical tuples must produce independent records and packet counts, even
  at capacity. It also checks capture and live receive timestamps, creation time, real-time
  replay, independent limits across inputs, and `-X` before and after `-F`. The ASan/UBSan CI job
  runs this test. The `sflow-no-threads-regression` job repeats it after `./configure --without-threads`.

- **Cisco NetFlow datagram bounds**: `test_netflow_datagram_bounds.sh` sends malformed Ethernet,
   IPv4, and UDP payloads through the offline `cisco:<pcap>` path. It covers short version headers,
   version-specific entries, count mismatches, UDP payload limits, v9 FlowSet lengths, transactional
   malformed-template handling, exporter isolation, bounded template/data staging, cache expiry and
   capacity limits, and valid v5 and v9 records. The ASan/UBSan CI job runs this test.

- **Radiotap capture bounds**: `test_radiotap_capture_bounds.sh` verifies that a truncated
  radiotap present-bitmap extension cannot be read past captured packet data. The ASan/UBSan CI
  job runs this test.

- **PRP-1 MAC-v2 accounting**: `test_prp_mac_v2.sh` generates valid, malformed, VLAN/FCS,
  truncated, framing-ambiguous, and Linux-SLL PRP traffic. It verifies network-order MAC-v2
  serialization, directional PRP status and LAN packet totals, report-window reset behavior,
  physical metric totals, and the `-m` / `ARGUS_GENERATE_MAC_DATA` output gate. The ASan/UBSan CI
  job runs this test.
- **PRP supervision**: `test_prp_supervision.sh` generates direct and VLAN `0x88fb`
  supervision frames covering PRP-0/PRP-1 TLVs, malformed and truncated bodies, a validated
  RCT/FCS boundary, role conflicts, and control-plane payload capture. It verifies the fixed
  Network DSR layout and `-C` User Data DSR retention. The ASan/UBSan CI job runs this test.

## Running locally

```sh
./configure
make -j4
sh security-review/regression-tests/run_all.sh
RUN_NETFLOW_REGRESSION=1 RUN_ERF_REGRESSION=1 RUN_SFLOW_EXPORTER_REGRESSION=1 STRESS_ITERATIONS=5 sh security-review/regression-tests/stress_multi_source_sll.sh
```

`run_all.sh` uses the existing `bin/argus` and configured sensor objects. It runs every
`test_*.sh` script and reports a pass/fail summary. The stress script builds its own temporary
ASan/UBSan sensor unless skipped with `SKIP_STRESS_TEST=1`. The [packet harness](../fuzz/README.md)
has a separate build and replay procedure. Each script can also be run standalone.
`RUN_NETFLOW_REGRESSION=1`, `RUN_ERF_REGRESSION=1`, and `RUN_SFLOW_EXPORTER_REGRESSION=1`
additionally run the NetFlow, ERF/DAG, and sFlow exporter-registry suites against the scratch
ASan/UBSan binary built by the SLL stress script; `STRESS_ITERATIONS` controls its best-effort
concurrency runs.

### Paced output check

From the repository root, run
`python3 security-review/regression-tests/fixtures/paced_output.py` with a
threaded, zlib-enabled build. Set `ARGUS_BIN` to check a staged binary.
This optional three-minute check sends 200 synthetic flows per second to a
regular file and a local socket whose reader pauses for five seconds. It
compares both streams, decompresses periodic events and verifies directional
counts and management totals through STOP. It uses no capture interface.

### Sustained flow-table benchmark

`bench_flow_table.sh` keeps 32,768 flows resident (75% IPv4, 25% IPv6; mixed
TCP/UDP), replaces them in batches, and checks that each new key misses and
each existing key finds the right object. `BENCH_MODE=table` times key
creation, lookup and insertion into preallocated flow objects. `BENCH_MODE=create`
also includes flow allocation, initialization and status-queue insertion.
Removal and tuple generation are outside the timers.

```sh
BENCH_MODE=create BENCH_WINDOWS=64 sh security-review/regression-tests/bench_flow_table.sh > windows.csv
```

The mean on stderr is total process CPU time divided by the operation count.
Each CSV row contains the window number, operation count, total insertion ns
and total hit ns. Each window measures 1,048,576 insertions and as many hits;
the first window is warm-up. Use the same `BENCH_BUCKETS` (default 65,536),
`BENCH_FAMILY` (`mixed`, `ipv4` or `ipv6`), optimized compiler flags and
benchmark source when comparing revisions.

Classic IPv4 keys are 16 bytes and can use hardware AES-128 (x86-64 with
AES-NI or Arm64 builds targeting AES). Longer keys, including classic IPv6,
and builds without that acceleration use SipHash-2-4. Measure the mix that
matches the sensor being evaluated.

## Fixtures

`fixtures/babel.pcap`, `fixtures/bgp-infinite-loop.pcap`, `fixtures/dhcp-rfc4388.pcap`,
`fixtures/gre-heapoverflow-2.pcap`, `fixtures/heapoverflow-ppp_hdlc_if_print.pcap`,
`fixtures/lsp-ping-timestamp.pcap`, and `fixtures/radiotap-heapoverflow.pcap` are copied from
tcpdump's own public, BSD-licensed regression-test corpus
(https://github.com/the-tcpdump-group/tcpdump, `tests/` directory). They are tiny (42 bytes - 14
KB) and safe to redistribute. No
proprietary, customer, or otherwise sensitive capture data is used anywhere in this directory.
