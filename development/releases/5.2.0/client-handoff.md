# Argus 5.2.0 client handoff

[Sensor readiness](readiness.md) · [Data model](../../../docs/data-model.md) · [Release notes](../../../RELEASE_NOTES.md)

The sensor retains v5 framing. The following are expected behaviors for the
subsequent [client](https://github.com/openargus/clients) release cycle.
**Client verification is pending for every row.** The examples reference
sensor tests and inputs. Passing those tests alone cannot establish client
compatibility.

| Sensor change | Example or input | Client checks |
| --- | --- | --- |
| sFlow transport source ID | [Exporter registry](../../../security-review/regression-tests/test_sflow_exporter_registry.sh) interleaves the same tuple from sub-agents `1` and `0x80000001` at one IPv4 address. | Interpret `inf` as an unsigned numeric sub-agent ID. Group by agent and sub-agent without merging the two sources. |
| Observation time | [Replay timing](../../../security-review/regression-tests/test_replay_timing.sh) and the paced sFlow registry case | Compare timestamps with capture times across playback speeds. Samples in one sFlow datagram share its observation time. |
| Creation time | Replay packets on one active tuple spanning multiple `-S 1` reports. Repeat with `ARGUS_GENERATE_CREATION_TIME=no`. | Context DSR `0x52` retains the original creation time as Time DSR windows advance. Handle an absent Context DSR. |
| PRP MAC DSR v2 | [MAC accounting](../../../security-review/regression-tests/test_prp_mac_v2.sh) includes ordinary and PRP traffic. | Decode both the five-word base and 17-word extension. Preserve directional LAN counts, pairs and signed skew independently of physical packet totals. |
| PRP supervision | [Supervision records](../../../security-review/regression-tests/test_prp_supervision.sh) | Decode Network DSR subtype `0x46`. Keep Node A, Node B, RedBox and VDAN claims separate and retain conflict flags. |
| Flow-cache reporting | [One-flow limit](../../../security-review/regression-tests/test_flow_cache_limit.sh); replay through the final STOP MAR. | Status and STOP MARs remain 128 bytes. Readers must not require a preceding `ARGUS_DATASUP` flow-cache supplement. |
| Interface discovery | On macOS or Linux, use `-i ind:all` and observe loopback and an unnumbered interface; [inventory and notification fixture](../../../tests/interface-status.c). | Expect flows from eligible loopback and unnumbered devices when traffic is observed. Keep independent sources distinct by their four-byte transport interface IDs. |
| Raw IPv6 capture (`08de383`) | [Batch replay](../../../security-review/regression-tests/test_replay_batches.sh) uses link type 229 and three UDP packets from a single exchange. | For `2001:db8:1::99` port 12000 to `2001:db8:1::10` port 9000, expect 2 packets / 100 bytes forward, 1 packet / 54 bytes reverse and locality `1,0`. See [V011](verification.md#v011). |
| Classic ICMPv6 (`08e4ef8`) | [Batch replay](../../../security-review/regression-tests/test_replay_batches.sh) and [V021](verification.md#v021). | Expect separate senders `fe80::1234` and `fe80::5678` to `ff02::2`, one 62-byte packet each. Read the last word of the 11-word echo Flow DSR as type, code and a network-order ID (`80 00 12 34`). Apply the reverse flag for reply-first capture. |
| IPv6 address matrix (`4919370`) | [Locality fixture](../../../security-review/regression-tests/fixtures/locality.py), `matrix6-Bidirectional.argus`. | Decode the nine-word matrix Flow DSR. `2001:db8:1::99` to `2001:db8:1::10` has counts `2,1`, scores `1,0`; the remote pair stays separate. Older `::,::` records lack recoverable addresses. |
| Expanded monitor ID (`a7acf86`) | [Sensor configuration](../../../security-review/regression-tests/test_sensor_configuration.sh) expands the hostname. | Expect the first four bytes of the name after removing a trailing `.local`, zero-padded for shorter names. The initial MAR keeps its 16-byte ID union. |
| Sensor endpoint locality (`aacbb89`) | [Locality fixture](../../../security-review/regression-tests/fixtures/locality.py): `192.0.2.10/24` to `192.0.2.77` emits `6a 00 03 03 00 00 00 01 00 00 00 00`. | See [client release action](#endpoint-locality-client-release-action). Check `0` as a qualified score, `2,2` as a present DSR and disabled as absent. |
| Compact IPv4 ARP flow length (`aacbb89`) | Same fixture: six-byte MAC, seven-word flow DSR including two pad bytes. | Read the complete hardware address and subsequent DSRs. Check request and reply orientation. |
| Flow hash and final accounting | [Batch replay](../../../security-review/regression-tests/test_replay_batches.sh) with default and explicit table sizes | Compare exported hashes for the same key and table size. Include the final STOP MAR once when totaling interval counts. |
| Explicit flow keys (`412415a`) | [Batch replay](../../../security-review/regression-tests/test_replay_batches.sh), UDP ports 12000 and 12001 with reverse traffic | Use `CLASSIC_5_TUPLE+VLAN` for two flows with one packet each way. `VLAN+LAYER_3_MATRIX` groups both ports on one VLAN and splits different VLANs. Bare `VLAN` fails at startup. |
| Output file limit | [Batch replay](../../../security-review/regression-tests/test_replay_batches.sh), 8,193-byte file limit and a healthy pipe | A limited file can end in a partial record. Report truncation and never count the fragment. The healthy stream contains 8,209 complete flows and one STOP. |
| Maximum ordinary idle timeout | [Queue fixture](../../../security-review/regression-tests/fixtures/flow_cache_limit.c) | The 65,534-second queue retains a flow after 65,533 seconds. Allow reports to share identity through that interval. No v5 layout change. |

For each change, link the final sensor revision and reproducible input or
generator. During client qualification, record the reader version, command,
observed output and follow-up issue. Check both older readers' handling of
the stream and the new clients' decoding and aggregation.

### Endpoint locality: client release action

**Open before client release.** Adopt the lower-is-more-local default: `0` = assigned
address, `1` = on-link, `2` = elsewhere or unassigned. Revise `ralocality.conf`,
manuals, examples and symbolic display (including `lan`, `man`, `wan`). The current
string formatter maps 0/1/2 to empty/`wan`/`man`; the same v5 type also carries
older site-defined scores. Check migration of mixed streams, ordering, `loc`,
direction correction, grouping, and explicit overwrite versus fill-if-empty.

**Observed compatibility issue** · [V011](verification.md#v011) on `a7acf86`
confirmed that direct numeric `ra` 5.0.4 display associates the sensor scores
with the right endpoints. Default record correction in `ralabel` 5.0.4 can
swap IPv4 and IPv6 scores even with `RALABEL_LOCALITY_OVERWRITE=no`.
With `RA_RECORD_CORRECTION=no` the round trip passes. Reproduce on both
`ralabel` and `radium` during qualification.

[V005](verification.md#v005) on `1316f3a` also reproduced reversed IPv6
scores with the commands below. For `2001:db8:1::99` to `2001:db8:1::10`,
expect `1,0`, observed `0,1`. For `192.0.2.10` to `192.0.2.77`, expect
`0,1`, observed `1,0` on UDP rows. Check the score against the address
after each direction correction. The ARP request retained `0,1`.

To keep the artifacts, build the sensor and run the following from its root
(`ra` and `ralabel` must be on `PATH`). The last two commands exercise the
current client's default correction instead of the fixture's `rarc`.

```sh
d=$(mktemp -d)
RA_BIN=$(command -v ra) RALABEL_BIN=$(command -v ralabel) \
  python3 security-review/regression-tests/fixtures/locality.py "$d"
ralabel -F /dev/null -f "$d/ralabel.conf" -r "$d/locality.argus" -w "$d/default.argus"
ra -F "$d/rarc" -n -r "$d/default.argus" -c , -s saddr,daddr,sloc,dloc
```

Expected for every row: `192.0.2.10` always scores `0`, `192.0.2.77` scores `1`
and `198.51.100.4` scores `2`, regardless of which side the reader displays first.

### IPv6 Metric counters

**Open before client release.** On both macOS and Ubuntu arm64, `ra` 5.2.0
displayed `256,15872` for each [V021](verification.md#v021) solicitation.
The raw Metric DSR `10 01 06 02 00 01 00 3e` encodes `1,62`, as displayed
by 5.0.4 on macOS and 5.0.1 on Ubuntu. All readers agreed on the endpoints,
locality and bidirectional byte-width echo counters. The discrepancy also
appears on classic UDP with clients `201ec34` on Ubuntu. Reproduce with
`ra -F /dev/null -n -r "$d/locality.argus" -c , -s saddr,daddr,spkts,sbytes,sloc,dloc -- ipv6`
using the fixture above.

**32-bit case:** [V023](verification.md#v023) also exposed swapped counters
on the live IPv6 UDP stream. For an offline reproduction with `08e4ef8`,
write 5,000 Ethernet UDP frames in one second, alternating `2001:db8::1`
port 32001 → `2001:db8::2` port 32002 with 32 payload bytes and the reverse
with 64 bytes. Use `-X -H 16 -e 99 -S 60 -P 0 -M 0 -r counts.pcap -w counts.argus`.
Read with `ra -F /dev/null -n -r counts.argus -c , -s spkts,dpkts,sbytes,dbytes`.

| Input | Raw v5 and `ra` 5.0.4 | `ra` 5.2.0, macOS arm64 |
| --- | --- | --- |
| IPv6 | `2500,2500,235000,315000` | `3288924160,3288924160,4170515200,2026767360` |
| IPv4 control (`192.0.2.1` and `192.0.2.2`) | `2500,2500,185000,265000` | `2500,2500,185000,265000` |

The IPv6 Metric DSR was `10 01 03 05 00 00 09 c4 00 03 95 f8 00 00 09 c4
00 04 ce 78`. Check byte order for both short and 32-bit counters after
an 11-word IPv6 Flow DSR. Byte-width echo counters decoded correctly.
