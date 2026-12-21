# Argus 5.2 sensor resilience: cybersecurity fixes and evidence

Argus is a passive network audit sensor. Its records support network operations,
performance analysis and security monitoring. Improving the sensor's resilience
is a cybersecurity goal: preserve audit coverage under stress, make gaps
visible and protect the accuracy and confidentiality of the records.
Argus does not forward, block or alter the traffic it observes.

This index links published changes to regression tests for sensor revision
`54def79370305dc5607c930f7df60adc0e263df5`. The tests include additions made
after that revision. `v5.0.4` included the initial fixes listed through
F-34 and all six CodeQL changes. The IPv6 work in `2a96f27` followed
`v5.0.4`, as did the fixes listed from F-37 onward.
For private reporting, see [SECURITY.md](../SECURITY.md).

## What the changes protect

- **Coverage:** Capture length checks help the sensor reject malformed input
  and continue processing. At its flow limit, Argus keeps updating existing
  flows and declines new ones. The [flow-cache management record](../docs/data-model.md)
  reports these refusals. A gap in records does not establish a gap in traffic.
- **Accuracy:** Source IDs, observation timestamps and per-exporter packet
  counts help analysts attribute activity to the right system and time period.
- **Confidentiality:** Rejecting invalid output filters and limiting the
  default listener to loopback reduce unintended disclosure. Protect files
  and streams as well. Records can contain addresses, ports,
  timing and captured payload bytes. The [sample configuration](../pkg/argus.conf)
  sets `ARGUS_CAPTURE_DATA_LEN=128` and enables full capture for selected
  control protocols. Check the [effective settings](../docs/configuration.md)
  before sharing records.

## September finding references

The table counts each numeric ID once, including lettered parts. A **direct**
check exercises the named behavior. **Stress** checks sample concurrent runs.
**Source** identifies a change without a matching, complete regression for the
original observation. The [packet corpus](fuzz/README.md) has no per-finding
manifest. Its aggregate result cannot establish coverage of an individual ID.
All test names below are relative to [regression-tests/](regression-tests/).

| ID | Sensor behavior and implementation | Fix commit(s) | Evidence |
|---|---|---|---|
| F-1 | Last timeout queue, `ArgusProcessQueueTimeout` | `45f0483` | Direct: `test_flow_cache_limit.sh` checks the final index and expiry |
| F-2 | TCP fallow timeout range, `setArgusTcpFallowTimeout` | `45f0483` | Direct: `test_sensor_configuration.sh` |
| F-3 | Link address conversion, `argus_ether_aton` | `45f0483` | Direct: `test_sensor_configuration.sh` checks six octets; ASan checks the allocation boundary |
| F-5 | Device-list tokenization, `setArgusDevice` | `45f0483` | Direct: `test_sensor_configuration.sh` checks both comma-separated file groups |
| F-8 | Temporary allocation cleanup in device, interface and event configuration | `45f0483` | Source; requires a leak check |
| F-13 | 802.11 headers and management bodies, `Argus802.11.c` and `ArgusProcess80211Hdr` | `7469ef2` | Source |
| F-16 | IPv4 header handling, `ArgusCreateIPv4Flow` | `92c593f` | Source |
| F-17 | IS-IS length and checksum handling, `ArgusCreateIsisFlow` | `92c593f` | Source |
| F-18 | IP option bounds, `ArgusParseIPOptions` | `92c593f` | Source |
| F-19 | MPLS label handling, `ArgusProcessPacketHdrs` | `92c593f` | Source |
| F-20 | UDT and UDT-over-Ethernet handshake and drop records, including F-20b | `92c593f` | Source |
| F-21 | Reverse ARP address lengths, `ArgusCreateArpFlow` | `92c593f` | Source |
| F-22 | IPv6 hop options (a), PPPoE headers (b) | `92c593f`, `2a96f27` | Source; `test_protocol_read_bounds.sh` covers related IPv6 cases only |
| F-32 | Four-byte string source ID, `setArgusID` | `4343b26` | Direct: `test_sensor_configuration.sh` checks the ID, unused bytes and transport length |
| F-33 | Initial and status management record (MAR) string IDs, `ArgusOutput.c` | `df78662` | Direct: `test_sensor_configuration.sh` checks both MAR types |
| F-34 | IS-IS token formatting, `bittok2str` | `e5e1586` | Source; historical sanitizer result in commit, also CodeQL #21 |
| F-37 | Linux cooked capture (SLL) dispatch bounds, `ArgusSllPacket` | `2d9c758` | Stress: `stress_multi_source_sll.sh`; bounds and concurrency are separate properties |
| F-38 | Production shutdown flags, `ArgusScheduleShutDown` | `eaaabcb` | Direct: `test_shutdown_signal_handling.sh`, `test_replay_timing.sh` |
| F-39 | Resource-file line handling, `ArgusParseResourceFile` | `875663d` | Direct: `test_resource_file_parser.sh` checks startup and nonempty output |
| F-40 | Reject invalid output filters, `ArgusInitOutput` | `8c374e1` | Direct: `test_output_filter_fail_closed.sh` |
| F-41 | Encapsulation padding, output ownership and retry copies | `9866602` | Direct: `test_encaps_capture.sh` checks both directions, transfer, copy and release |
| F-43 | Per-source SLL scratch storage | `572e6c7`, `b0839ba` | Stress: `stress_multi_source_sll.sh` |
| F-46 | Allocation-tracking mutex initialization, `common/argus_util.c` | `4c0881d` | Stress: `stress_multi_source_sll.sh` with memory tracking |
| F-48 | Idle sFlow shutdown, `ArgusGetPackets` and `ArgusGetServerSocket` | `eaaabcb`, `ced7f41` | Direct: `test_shutdown_signal_handling.sh` |
| F-49 | Recursive build and install error propagation, `Makefile.in` | `16ab4f6` | Direct: `test_make_failures.sh` checks exit status and early stop |

**25 IDs have identifiable fixes:** 12 with direct checks, 3 with stress
coverage and 10 with source evidence only. The table omits numbers for which
the public history does not identify a specific fix. A missing number gives
no information about whether an observation was assigned or resolved.

## CodeQL references

GitHub reported alerts #1–21 as `fixed` on `main` on 2026-12-20. The commits
below are ancestors of the reviewed revision. An analysis of the release
candidate itself is a separate check. Keep CodeQL and review numbering distinct.

| CodeQL alerts | Change | Commit |
|---|---|---|
| 1–2 | Workflow token permissions | `c1ed098` |
| 3–5, 13–16 | Filter allocation arithmetic and diagnostics | `99db891` |
| 6–7, 17–18 | NetFlow and utility diagnostics | `de9f43d` |
| 8–11, 19 | Source diagnostics | `4b1a221` |
| 12, 20 | Resource-file command diagnostics; `test_sensor_configuration.sh` | `e2f9a33` |
| 21 | IS-IS formatting, also F-34 | `e5e1586` |

## Other changes and related tests

These are grouped by behavior. No external assessment numbers or severity
ratings are inferred from PR numbers, test names or commit order.

| Scope | Fix / test commits | Regression evidence |
|---|---|---|
| Event file read limit (source comment “Open Item #1”) | `0f4da35` | Source only; distinct from F-1 |
| String and formatting bounds across sensor and common code | `64ebb22` | Source only; the commit identifies a group of changes without individual IDs |
| Default listener addresses | `70b36ac` | `test_access_port_loopback_default.sh` |
| Input-filter cleanup | `f2dc9e6` | `test_input_filter_cleanup.sh` with memory tracking |
| Output filter replacement and cleanup | `ab44b2e` | `test_output_filter_lifetime.sh` |
| GRE, PPP/HDLC, PPP/SLIP | `cdbd9dd`, `671f10d`, `311b0c7` | `test_gre_capture_bounds.sh`, `test_ppp_hdlc_capture_bounds.sh`, `test_ppp_slip_capture_bounds.sh` |
| Radiotap, ENC/NULL, FDDI, ERF/DAG | `0cbbaa3`, `99bb856`, `6c4c7fe`, `e2b69e6` | `test_radiotap_capture_bounds.sh`, `test_enc_null_capture_bounds.sh`, `test_fddi_capture_bounds.sh`, `test_erf_dag_bounds.sh` |
| DHCP jitter arithmetic | `6a58f44` | `test_dhcp_time_overflow.sh` |
| Reverse MAC copy and packet-state reset | `f651fb8` | `test_prp_mac_v2.sh` mixed raw-IP/GRE replay |
| PRP supervision records and identity claims | `7dfa27d` | `test_prp_supervision.sh` |
| IPv6, tunnel, RTP, filter and command reads | `2a96f27` | `test_protocol_read_bounds.sh` |
| sFlow parsing, exporter isolation and quotas | `0fb1974`, `2a9424d`, `9c947d4`, `830bce6`, `54def79` | `test_sflow_datagram_bounds.sh`, `test_sflow_exporter_registry.sh` including a `--without-threads` build |
| NetFlow parsing, template budgets, sender and input quotas | `42bb7b5`, `6b668de`, `34c5061` | `test_netflow_datagram_bounds.sh` |
| Shared flow budget, expiry and output pool | `1c6e835`, `37d7a7b` | `test_flow_cache_limit.sh`; this budget counts flows, not total process memory |
| Flow lookup and removal | `bd53d62` | `test_flow_table_hash.sh` |
| IPv4 fragment tracking and reporting | `ab44b2e` | `test_ipv4_fragment_ranges.sh`, `test_ipv4_fragment_capture.sh` |
| Listener authentication | `2a96f27` | `test_sasl_authentication.sh`: test verifier with SASL, startup rejection without SASL |
| TCP wrapper policy | `1c6e835`, `37d7a7b` | `test_tcp_wrappers.sh`: only a build with `HAVE_TCP_WRAPPER` checks allow/deny policy |

## Reproducing the checks

Use a Git checkout that includes `security-review/`. Follow the
[regression suite](regression-tests/README.md) and [corpus replay](fuzz/README.md)
instructions. Record the sensor and test revisions, build options, platform
and results. In particular:

- Verify that the Linux build defines `ARGUS_SASL` and `HAVE_TCP_WRAPPER`.
  Look for the policy-specific results from the listener tests.
- The stress build requires `ARGUS_THREADS` and `ARGUSMEMDEBUG`. A successful
  run establishes that the sampled executions completed without a reported
  sanitizer failure. It cannot rule out races or verify all record counts.
- The packet harness disables UBSan alignment checks. A run with leak
  detection disabled cannot verify allocation cleanup.
