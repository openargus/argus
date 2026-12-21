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
| Flow hash and final accounting | [Batch replay](../../../security-review/regression-tests/test_replay_batches.sh) with default and explicit table sizes | Compare exported hashes for the same key and table size. Include the final STOP MAR once when totaling interval counts. |

For each change, link the final sensor revision and reproducible input or
generator. During client qualification, record the reader version, command,
observed output and follow-up issue. Check both older readers' handling of
the stream and the new clients' decoding and aggregation.
