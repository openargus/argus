# Argus 5.2.0 client handoff

[Sensor readiness](readiness.md) · [Data model](../../../docs/data-model.md) · [Release notes](../../../RELEASE_NOTES.md)

The sensor retains v5 framing. The following are expected behaviors for the
subsequent [client](https://github.com/openargus/clients) release cycle.
**Recheck every row against the release pair.** The examples reference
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
| v5 Transport length (`b9eaa13`) | Replay `babel.pcap` with GCC `-O2`, `-e 99` and `-e 99/ctl0` as in [V032](verification.md#v032). | With a 32-bit monitor ID, interface and sequence, read four words. The next Flow DSR begins at file offset 148. The [batch test](../../../security-review/regression-tests/test_replay_batches.sh) also covers a seven-word IPv6 monitor ID record. Older short lengths can misalign subsequent fields. |
| Linux cooked IPv6 (`5ad409e`) | Use the [V033 cooked echo capture](verification.md#v033) and inspect the two flow records through STOP. | For ID `0x1234` expect 2/1 packets and 96/48 bytes. For `0x5678` expect 1/0 and 48/0. The 16-byte cooked header counts only toward capture totals: 4 packets, 256 bytes. |
| Raw IPv6 capture (`08de383`) | [Batch replay](../../../security-review/regression-tests/test_replay_batches.sh) uses link type 229 and three UDP packets from a single exchange. | For `2001:db8:1::99` port 12000 to `2001:db8:1::10` port 9000, expect 2 packets / 100 bytes forward, 1 packet / 54 bytes reverse and locality `1,0`. See [V011](verification.md#v011). |
| Classic ICMPv6 endpoints (`29db759`, [007](findings.md#argus-520-007)) | [V019](verification.md#v019) and [batch replay](../../../security-review/regression-tests/test_replay_batches.sh) send two router solicitations to `ff02::2`. | In the 11-word v5 Flow DSR expect protocol 58, type 133, code 0. Group `fe80::1234` and `fe80::5678` separately, each with 1 packet / 62 bytes. Locality is `0,2` and `1,2` respectively when enabled. Earlier merged `::,::` records cannot recover the senders. |
| ICMPv6 echo direction (`29db759`) | Same replay, two requests from `fe80::5678` to `fe80::1234` and one reply. Repeat with the reply first. | Bidirectional type 128: expect 2/1 packets, 124/62 bytes and locality `1,0` with the request first. With `ARGUS_REVERSE`, display the reply sender first, 1/2 packets, 62/124 bytes and `0,1`. In unidirectional mode keep types 128 and 129 separate. |
| Captured ICMPv6 echo identifier | [V028](verification.md#v028) interleaves two IDs on the same endpoint pair. | Read type, code and the network-order ID from the last word: `80 00 12 34` and `80 00 56 78` give `icmpid` 4660 and 22136. Keep these flows separate and group sequence changes for the same ID. Older zero IDs cannot distinguish missing IDs from a real zero. On [NetFlow v9 imports](verification.md#v030), the same bytes may contain a destination port. |
| IPv6 address matrix (`4919370`) | [Locality fixture](../../../security-review/regression-tests/fixtures/locality.py), `matrix6-Bidirectional.argus`. | Decode the nine-word matrix Flow DSR. `2001:db8:1::99` to `2001:db8:1::10` has counts `2,1`, scores `1,0`; the remote pair stays separate. Older `::,::` records lack recoverable addresses. |
| Expanded monitor ID (`a7acf86`) | [Sensor configuration](../../../security-review/regression-tests/test_sensor_configuration.sh) expands the hostname. | Expect the first four bytes of the name after removing a trailing `.local`, zero-padded for shorter names. The initial MAR keeps its 16-byte ID union. |
| Sensor endpoint locality (`aacbb89`) | [Locality fixture](../../../security-review/regression-tests/fixtures/locality.py): `192.0.2.10/24` to `192.0.2.77` emits `6a 00 03 03 00 00 00 01 00 00 00 00`. | See [client release action](#endpoint-locality-client-release-action). Check `0` as a qualified score, `2,2` as a present DSR and disabled as absent. |
| Compact IPv4 ARP flow length (`aacbb89`) | Same fixture: six-byte MAC, seven-word flow DSR including two pad bytes. | Read the complete hardware address and subsequent DSRs. Check request and reply orientation. |
| Flow hash and final accounting | [Batch replay](../../../security-review/regression-tests/test_replay_batches.sh) with default and explicit table sizes | Compare exported hashes for the same key and table size. Include the final STOP MAR once when totaling interval counts. |
| Explicit flow-key base (`412415a`) | [Batch replay](../../../security-review/regression-tests/test_replay_batches.sh), UDP ports 12000 and 12001 with reverse traffic | Use `CLASSIC_5_TUPLE` plus `VLAN`, `LAYER_2` or either MPLS modifier. Expect two flows with one packet each way. `VLAN+LAYER_3_MATRIX` groups both ports on one VLAN and splits different VLANs. Modifier-only configurations stop before capture. |
| Output file limit | [Batch replay](../../../security-review/regression-tests/test_replay_batches.sh), 8,193-byte file limit and a healthy pipe | A limited file can end in a partial record. Report truncation and never count the fragment. The healthy stream contains 8,209 complete flows and one STOP. |
| Maximum ordinary idle timeout | [Queue fixture](../../../security-review/regression-tests/fixtures/flow_cache_limit.c) | The 65,534-second queue retains a flow after 65,533 seconds. Allow reports to share identity through that interval. No v5 layout change. |

For each change, link the final sensor revision and reproducible input or
generator. During client qualification, record the reader version, command,
observed output and follow-up issue. Check both older readers' handling of
the stream and the new clients' decoding and aggregation.

### December 31 Strix sensor changes

Sensor `54b0709` retains v5 framing. [V044](verification.md#v044) records the
local reader checks; repeat decoding, aggregation and relay round trips during
the client cycle. Paths below are under `security-review/regression-tests/`.

| Field or behavior | Reproducible input and expected client interpretation |
| --- | --- |
| NetFlow ASN DSR `0x32` | `test_netflow_datagram_bounds.sh`, `asn`: three words, two unsigned 32-bit ASNs. `ra -X -n -c , -s sas:12 das:12 -r FILE` returned `64512,64513` for v5 and `64512,4200000017` for v9. Historical records without this DSR do not carry these values. |
| Fragment Network DSR `0x30/0x45` | `test_ipv4_fragment_capture.sh`, interleaved trackers at offsets 32 and 16. For the out-of-order IPv4 tracker expect qualifier `0x20`, count `2`, ID `0x1234`, total/current/max lengths `48/32/16` and zero padding. The IPv6 tracker has ID `0x10203040`. Do not interpret its flow-key ID as two transport ports. |
| IS-IS LSP Flow DSR | `test_capture_wire_records.sh`, PDU types 18 and 20: LSP ID `ARGUS-ID`, sequence `0x12345678`, checksum `0x1248`, followed by other valid DSRs. Local `radsrs` retained the raw DSR but did not decode the IS-IS union. |
| sFlow Flow, Transport and Meter DSRs | `test_sflow_exporter_registry.sh`, `raw` on both inputs: agent `192.0.2.10`, sub-agent `0` (`inf=0`), `10.0.0.1:1001 → 10.0.1.1:2001` and `[2001:db8::1]:1006 → [2001:db8::2]:2006`. `ra` displayed one packet and 500 bytes each (504 minus four stripped). Keep directions and sub-agents separate; the hash DSR still uses the configured size. |
| Capture metadata and payload | `test_capture_wire_records.sh`: ARCNET, Cisco HDLC, Juniper, ATM and PPPoE recover the UDP ports 12000/13000. Prism/AVS preserve WLAN identity. A TCP segment with four payload bytes yields `data`; a snap ending in its options yields no user data. |
| Collector and output lifecycle | `test_service_startup.sh`, `test_sasl_authentication.sh` and `test_netflow_datagram_bounds.sh`: use `/var/run/argus/argus.sock` for `-P -1`. Complete SASL login within five seconds. A stalled destination can be disconnected; expect the complete admitted stream through STOP on the healthy one. Dense v9 datagrams can reach the configured expansion budget. |

**Fragment byte order: recheck the release pair.** On macOS arm64, `radsrs`
5.2.0 preserved the raw IPv4 DSR `30 45 20 05 00 00 00 02 00 00 12 34 00 30
00 20 00 10 00 00` but displayed count `33554432` and ID `873594880`. For IPv6
it displayed `1076895760` for the ID and split the flow-key ID into ports. Compare
the raw and canonical views with `radsrs -X -r FILE` on both record families.
The [client verification](https://github.com/openargus/clients/blob/ac435383/development/releases/5.2.0/compatibility.md#december-31-fragment-verification)
documents the correction in `f6e558f0` against sensor `54b0709`.

### Endpoint locality: client release action

Track the [locality implementation and client acceptance checks](../../../docs/locality.md) during client qualification.

On local `ragen`, each packet-derived FAR uses the assignments known on its first
observed packet. Run `sh security-review/regression-tests/test_locality.sh` in
the sensor checkout. For `192.0.2.10 → 192.0.2.77`, replacing `.10/24` with
`.77/32` before export preserves `0,1` on that report. The next interval uses
`2,0` for the same addresses (`0,2` if reported in reverse). The v5 locality
DSR is unchanged. Optional interface MARs from the same sensor and capture
interface provide a dated history of the assignments.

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

[V040](verification.md#v040) repeated the commands below with the
published `239d2db` sensor and existing macOS 5.2.0 client binaries
(SHA-256 prefixes `ef88f3e0670be93b` for `ra`, `849bc11b7d044883` for
`ralabel`). With default correction, IPv4 UDP from 192.0.2.10 to
192.0.2.77 changed from `0,1` to `1,0`. The IPv6 row retained `1,0`
for the on-link sender and assigned receiver in this build. Disabling
correction preserved the scores. Compare by address and record the
binary revision when repeating the [locality checks](../../../docs/locality.md).

In [V020](verification.md#v020), numeric `ra` 5.0.4 displayed `4,4` when the
sensor omitted locality. Check the presence of DSR `0x6a` before treating
displayed values as sensor measurements.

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

### ICMPv6 echo ID display

**Open before client release.** On the same [V028](verification.md#v028)
stream, macOS arm64 `ra` 5.0.4 printed IDs `4660` and `22136`. The local
5.2.0 binary (SHA-256 `ef88f3e0670be93b2cbd3fc1b7c3c35eefa6f1914db6353aa7ca1aa7c20e406a`)
left both `icmpid` fields blank. It also displayed `256,15872` for the
second ID's one packet and 62 bytes. The first ID's byte-width counts
were correct. Check with a fresh client build before assigning a cause.
The client source at `201ec34` reads the ICMPv6 identifier with `ntohs`.

To retain the four-packet [batch replay](../../../security-review/regression-tests/test_replay_batches.sh)
case, set `sensor` to the absolute sensor binary path and run in a fresh directory:

```sh
python3 - <<'PY'
from ipaddress import IPv6Address
import struct

local = IPv6Address("fe80::1234").packed
peer = IPv6Address("fe80::5678").packed
with open("echo.pcap", "xb") as out:
    out.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for i, body in enumerate(("800007da12340001", "8000c39556780001",
                              "810006da12340001", "800007d912340002")):
        reply = body.startswith("81")
        mac = "020000000002020000000001" if reply else "020000000001020000000002"
        frame = bytes.fromhex(mac + "86dd6000000000083aff")
        frame += (local + peer if reply else peer + local) + bytes.fromhex(body)
        out.write(struct.pack("<4I", 1000, i * 100, 62, 62) + frame)
PY
printf 'ARGUS_GENERATE_LOCALITY=yes\nARGUS_INTERFACE_ADDRESS=echo.pcap,fe80::1234/64\n' > echo.conf
"$sensor" -X -F echo.conf -H 16 -e 99 -P 0 -S 60 -M 0 -r echo.pcap -w echo.argus
ra -F /dev/null -n -r echo.argus -c , -s saddr,daddr,icmpid,spkts,dpkts,sbytes,dbytes,sloc,dloc
```

Both rows should run from `fe80::5678` to `fe80::1234` with scores `1,0`.
Compare the final four Flow DSR bytes and the Metric DSR directly, then
check that aggregation preserves both IDs.

### IPv6 Metric counters

**Open before client release.** On both macOS and Ubuntu arm64, `ra` 5.2.0
displayed `256,15872` for each [V025](verification.md#v025) solicitation.
The raw Metric DSR `10 01 06 02 00 01 00 3e` encodes `1,62`, as displayed
by 5.0.4 on macOS and 5.0.1 on Ubuntu. All readers agreed on the endpoints,
locality and bidirectional byte-width echo counters. The discrepancy also
appears on classic UDP with clients `201ec34` on Ubuntu. Reproduce with
`ra -F /dev/null -n -r "$d/locality.argus" -c , -s saddr,daddr,spkts,sbytes,sloc,dloc -- ipv6`
using the [locality fixture](#endpoint-locality-client-release-action).

**32-bit case:** [V027](verification.md#v027) also exposed swapped counters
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

## Local `ragen` branch: interface MARs

The opt-in [v5 interface observation](../../../docs/data-model.md#interface-observations)
uses type `0x85`, cause `0xa0`, and a variable word count. The current body
version is `2` at offset 128. Use the MAR `startime` and `now` slots at 24 and
32 for the observation, the typed source ID at 108, and `inf` at 156. These
are the v1 interface MAR offsets. Bytes 44–107 hold the OS name. The updated
clients also read prefixed v1. The unpublished compact prototype and the
provisional tag `3` were dropped before distribution.
Install and restart readers and relays before starting the new producer.

The sensor now selects periodic status (`ARGUS_MAR_INTERFACE_INTERVAL`,
default `0`) and transition reports (`ARGUS_MAR_INTERFACE_REPORTING`, default
`no`) independently. Either mode supplies an initial baseline. To reproduce the
earlier combined live stream, set both a positive interval and
`ARGUS_MAR_INTERFACE_REPORTING=yes`.

After building, `sh security-review/regression-tests/test_interface_mar.sh "$PWD/observations.argus"`
creates a packet-free fixture. Expect sensor `42`, interface ID `cap0`, ordered
carrier down/up, IPv4 `192.0.2.1` replaced by `192.0.2.19`, and removal of
`2001:db8::1` while `fe80::2/64` scope 9 remains. See the adjacent clients
`development/releases/5.2.0/interface-mar.md` on its local `ragen` branch for
rewrite, relay, archive and raw readback evidence.

The fixture script's optional second path saves a mixed MAR/FAR stream. With
a 10-second FAR interval, expect the two-packet UDP report spanning the flap,
one earlier buffered flow, down at `t+2.250`, up at `t+3.750` with IPv4
`192.0.2.27`, and the new flow starting at `t+4`. Here `t` is the first UDP
packet time. A later 17-address up occupies one pending status-queue entry and
is delivered in two wire records during normal shutdown. Compare `stime` for
the marker with the flow's full `stime`–`ltime` range.

### Interface MAR review

**Maintainer decision, 2027-01-01:** Qualify interface MAR decoding, archive
rotation, rewriting and `radium` relay delivery during the clients release
cycle. Both interface reporting settings remain off by default in the sensor
and installation sample. Enable them only on paths with compatible readers.

Sensor `bcec4c2`, clients `ac435383`, macOS arm64: on the packet-free fixture
above, `ra -F /dev/null -n -M man -r observations.argus -c , -s stime,srcid,inf,spkts`
displayed `42.0.0.0`, an empty `inf` and `7310034288137823021` packets.
`radsrs` also interpreted the interface name as ordinary counters. Expect
`42/cap0`, the observation time and the interface inventory, with no packet
counters. `ra -w` preserved all eight observation records and all six interface
records in the mixed fixture byte for byte. Recheck decoding, archive paths
and relay delivery with the matching clients.

For live `-i lo0` without `-e`, compare an empty configuration with one
containing only `ARGUS_MAR_INTERFACE_REPORTING=yes`. On both builds the
FAR source ID reported by `ra` changed from empty to `0/lo0`. With
`-i lo0 -e 43`, the inline build changed from empty to `43/lo0`; the threaded
build reported `43/lo0` in both cases. Review the effect on grouping by
source before enabling the feature.

With the inline scheduling fix, use the [ten-second example](../../../docs/configuration.md#output)
on `lo0` with monitor ID `42` and continuous UDP traffic for 21 seconds.
Check for one INITIAL and two PERIODIC observations for `42/lo0`, using
the observation times at offsets 24 and 32. Compare through STOP because
the last snapshot may still be queued at shutdown. A separate macOS idle
test paused the sensor for 5.4 seconds starting at 0.8 seconds. Both builds
reported RESYNC near 6.2 seconds only with transitions enabled and retained
the periodic deadline near 10 seconds.

In the [Ubuntu veth checks](verification.md#v045), both CHANGE (reason `2`)
and LINK_EVENT (`6`) could carry a new carrier state for `42/dyn0`. Compare
byte 131 across complete observations for the same run, interface and
kernel index. Count a down followed by a second down with updated flags
as one loss of carrier. After RESYNC, use the new inventory as the baseline;
the stream cannot reconstruct changes missed during the pause. For `99/dyn0`,
verify that the 21-address inventory replaces the previous set only after
both parts (offsets 0 and 16) arrive. Each pre-existing UDP flow spans the
carrier change in a single FAR with 15 packets in each direction.
