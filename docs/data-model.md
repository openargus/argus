# Argus Data Model & DSR Reference

**Source of truth:** `include/argus_out.h`, `include/argus_def.h` in the sensor repo, cross-checked
against DSR-populating code in both the sensor repo and the `argus-clients` repo.

This document describes the actual on-disk/on-wire binary format Argus uses to encode flow, management,
and event records, and the corresponding in-memory C structures. If you are building a downstream parser,
integrating with a collector, or doing security review of the parsing code, this is the layer to understand
first — nearly every protocol parser in `argus/Argus*.c` ultimately populates one or more of these structures.

### Sensor model vs. client model — read this before the DSR table

**The `ArgusFlow`/DSR type space defined in the header files is shared by both the sensor and the client
programs, but the two do not populate the same subset of it.** This is a deliberate architectural split,
not an inconsistency:

- **The sensor** (`argus` daemon, this repo) produces DSRs from packet content,
  packet dynamics and its capture source. Optional endpoint locality uses that source's interface
  addresses and prefixes. The sensor does not query external context (routing tables, DNS,
  geolocation databases, other flow records) at the moment it emits a record.
- **The clients** (`argus-clients` repo — `radium`, `racluster`, `ralabel`, `radns`, `rahisto`, etc.)
  operate on already-emitted flow records, often streams of them, and can therefore add DSRs that require
  either (a) cross-record correlation, (b) external reference data, or (c) aggregation across many records
  — none of which a single-packet-at-a-time sensor can do. Examples: `ralabel`/`common/argus_label_geoip.c`
  (GeoIP city/country lookup — external database, not in any packet), `common/argus_label.c` (record
  correlation/labeling), `racluster`/`racount` (`ARGUS_AGR_DSR` — statistical aggregation across many
  records), `radns` (DNS name resolution/labeling).

This split is *why* several DSR array indices are "shared" between two differently-named DSRs in the
header — the header defines one flat index space for both programs, but sensor and client each only ever
populate one member of a given shared slot, so there's no actual runtime collision. Each entry in the table
in §4 is labeled **Sensor** or **Client** based on where it's populated in source (searched for
`dsrs[ARGUS_..._INDEX] = ` across both repos).

---

## 1. Record Types (top level)

Every record on the wire starts with a 4-byte `ArgusRecordHeader`:

```c
// include/argus_out.h:975
struct ArgusRecordHeader {
   unsigned char type;   // record type (see below) + version, packed
   unsigned char cause;  // cause code + options, packed
   u_int16_t     len;    // total record length in 32-bit words? see note below
};
```

The `type` byte is nominally 4 bits of record-type and 4 bits of version (see comment at
`include/argus_def.h` line ~962), and `cause` is 4 bits of cause code plus 4 bits of options.
The implementation keeps these as two full bytes (not C bitfields) specifically to avoid
endianness/bitfield portability issues across platforms — see the comment directly above
`struct ArgusRecordHeader` in `argus_out.h`.

**Record type values** (`include/argus_def.h:150-158`):

| Constant | Value | Meaning |
|---|---|---|
| `ARGUS_MAR` | `0x80` | Management/status record (sensor health, not a flow) |
| `ARGUS_FAR` | `0x10` | Flow Audit Record — the normal flow record |
| `ARGUS_INDEX` | `0x20` | Index record |
| `ARGUS_NETFLOW` | `0x30` | Record originated from imported Cisco NetFlow |
| `ARGUS_EVENT` | `0x40` | Event/message record |
| `ARGUS_FLOW` | `0x50` | Flow/metric record for non-Argus-native flow data |
| `ARGUS_DATASUP` | `0x60` | Supplemental data for `ARGUS_FLOW` records |
| `ARGUS_ARCHIVAL` | `0x70` | Archival data record |

**Record version** (`include/argus_def.h:174-181`): current default is `ARGUS_VERSION_5` (5.x wire format).
Argus can still read/write older wire formats — see `argus_def_v2.h`, `argus_v3_def.h`. **A parser or
security reviewer must check the version field and select the correct struct layout**; the v2/v3/v5 DSR
type codes and struct shapes are not interchangeable (see §5).

**Cause codes** (`include/argus_def.h:203-215`) — describes *why* this record was emitted, e.g.:

| Constant | Value | Meaning |
|---|---|---|
| `ARGUS_START` | `0x10` | Initial record for a new flow |
| `ARGUS_STATUS` | `0x20` | Continuation/status update for an existing flow |
| `ARGUS_STOP` | `0x30` | Flow closed/terminated normally |
| `ARGUS_TIMEOUT` | `0x40` | Flow record timed out |
| `ARGUS_FLUSH` | `0x50` | System-initiated flush |
| `ARGUS_SHUTDOWN` | `0x60` | Administrative shutdown |
| `ARGUS_CLOSED` | `0x70` | Argus-initiated shutdown |
| `ARGUS_ERROR` | `0x80` | Major error condition |
| `ARGUS_MAR_SUPPLEMENTAL` | `0x90` | Supplemental MAR |
| `ARGUS_MAR_INTERFACE` | `0xA0` | Interface-specific MAR |

**The top-level record union** (`include/argus_out.h:981`):

```c
struct ArgusRecord {
   struct ArgusRecordHeader hdr;
   union {
      struct ArgusMarStruct    mar;    // ARGUS_MAR
      struct ArgusMarSupStruct sup;    // ARGUS_MAR_SUPPLEMENTAL
      struct ArgusFarStruct    far;    // ARGUS_FAR
      struct ArgusEventStruct  event;  // ARGUS_EVENT
   } ar_un;
};
```

Which member of `ar_un` is valid is determined by `hdr.type`. For a v5 MAR also
check `hdr.cause` before interpreting the body (see interface observations below). This union pattern (fixed header +
type-discriminated union) repeats at every level of the format, and is the single most important thing to
understand about this codebase's data model.

### Interface observations

A v5 MAR (`type=0x85`, `cause=0xa0`) records one monitored interface at a wall-clock
observation time. It consists of the **four-byte Argus record header**, a 156-byte
`ArgusInterfaceMarV2` body, and the addresses in this part. START,
ordinary STATUS and STOP retain their 128-byte layout. A stream still begins with START.

| Wire byte offset | Contents (multibyte integers are big-endian) |
|---:|---|
| 0–3 | v5 type, cause, 16-bit total length in 32-bit words |
| 4–19 | MAR status (`ARGUS_IDIS_*`, optionally `ARGUS_ID_INC_INF`), v5 cookie, two reserved words |
| 20–39 | Interface sequence, `startime`, `now`. Both times contain the same observation seconds and microseconds, in the ordinary MAR slots. |
| 40–43 | Sensor major/minor version and two reserved bytes |
| 44–107 | NUL-terminated OS interface name (64 bytes, including padding); this body has no ordinary MAR counters |
| 108–127 | Standard 16-byte MAR sensor ID and one reserved word; integer, IPv4 and string IDs use the first four bytes |
| 128–131 | Interface body version (`2`), observation reason, interface flags, carrier state |
| 132–147 | Kernel interface index, MTU, sensor run start seconds and microseconds |
| 148–159 | Total address count, first address offset in this part, four-byte capture interface ID (`inf`) |
| 160 onward | 0–16 `ArgusInterfaceAddressV1` entries, 24 bytes each |

An empty observation is **160 bytes**, one with three addresses is **232 bytes**,
and a full part is 544 bytes. The sequence is independent of flow and ordinary
STATUS sequences. The source ID, both observation times and `inf` occupy their
v1 interface MAR offsets. Both supported bodies have their version at byte 128:
`1` for the prefixed layout and `2` for the layout above. This number versions
only the interface body. Skip unknown bodies using the outer word count.

The record identifies the sensor run by its start time and the interface by
its full OS name, kernel index and four-byte flow interface ID. The reason is
initial, inventory change, periodic, removal, resynchronization or an ordered
carrier notification. Presence, kernel administrative/running flags, media link
(unknown/down/up), capture-handle open and MTU are distinct observations. None
proves Wi-Fi association or packet delivery. A carrier edge is stamped when the
sensor observes the notification. The final up in a notification batch includes
the refreshed assignments when the same interface is present and the inventory
does not contradict the edge. Earlier edges carry the last known configuration.
Timestamped inventory differences do not date a transition inside a missed interval.

On a live capture model, each observation occupies one position in the modeler's
`ArgusStatusQueue`, ordered with pending FAR reporting intervals by start time.
The normal `ARGUS_FLOW_STATUS_INTERVAL` makes the marker due. A flow that started
before a down/up pair can report before both markers even if its last packet came
after the up. Its interval and counters are unchanged. Multipart snapshots use
one queue entry. Each independent model has its own queue; members of a capture
group share one. The merged stream does not impose a global timestamp order
across models or retroactively reorder reports already sent. Interfaces with no
capture model publish directly. Ordinary sensor STATUS records keep their own clock.

Addresses carry family (1 link-layer, 4 IPv4, 6 IPv6), byte length, prefix (255
if unavailable), scope ID and network-order address bytes. A completed inventory
**replaces** the prior address set, including when empty. Above 16 entries, group
parts by sensor, run, interface and sequence; wait for all entries from offset 0
through `address_total` before replacing the set. Old v5 readers can reject or
misinterpret these records. Enable them only with a qualified archive path.

---

## 2. Flow Records (`ARGUS_FAR`)

A flow record's body is:

```c
// include/argus_out.h:958
struct ArgusFarStruct {
   struct ArgusFlow flow;
};
```

`struct ArgusFlow` (`argus_out.h:490`) is itself a DSR header plus a union of **16** protocol-specific flow
descriptors — this is the flow 5-tuple (or equivalent) that identifies *which* flow this record is about:

```c
struct ArgusFlow {
   struct ArgusDSRHeader hdr;
   union {
      struct ArgusIPv6Flow       ipv6;     // IPv6 5-tuple
      struct ArgusIPFlow           ip;     // IPv4 5-tuple
      struct ArgusEtherMacFlow    mac;     // L2 MAC pair
      struct ArgusICMPv6Flow   icmpv6;
      struct ArgusICMPFlow       icmp;
      struct ArgusIGMPv6Flow   igmpv6;
      struct ArgusIGMPFlow       igmp;
      struct ArgusESPv6Flow     espv6;
      struct ArgusESPFlow         esp;
      struct ArgusArpFlow         arp;
      struct ArgusRarpFlow       rarp;
      struct ArgusIPv6FragFlow fragv6;
      struct ArgusIPFragFlow     frag;
      struct ArgusLcpFlow         lcp;
      struct ArgusIsisFlow       isis;
      struct ArgusWlanFlow       wlan;
      struct ArgusUdtFlow         udt;
   } flow_un;
};
```

The two most common members in practice, for ordinary IP traffic:

```c
struct ArgusIPFlow {                  // argus_out.h:462
   unsigned int   ip_src, ip_dst;      // IPv4 addresses, network byte order
   unsigned char  ip_p, tp_p;          // IP protocol number, transport protocol
   unsigned short sport, dport;        // ports (0 for non-port protocols)
   unsigned char  smask, dmask;        // subnet mask bits, if aggregated
};

struct ArgusIPv6Flow {                // argus_out.h:469
   unsigned int   ip_src[4], ip_dst[4];
   unsigned int   flow:20, resv:4, ip_p:8;  // IPv6 flow label + protocol (bit order is endian-dependent!)
   unsigned short sport, dport;
   unsigned short smask, dmask;
};
```

For captured classic ICMPv6 flows, the last word of the 11-word Flow DSR
contains type, code and a 16-bit echo identifier in network byte order.
An echo request with ID `0x1234` ends in `80 00 12 34`. The sequence number
does not participate in lookup. Non-echo packets have zero in the ID field.
In bidirectional mode, echo replies use request type 128 and request-order
endpoints for lookup. If a reply arrived first, `ARGUS_REVERSE` marks the
reported direction for the addresses; counters and locality already follow
that direction. Unidirectional replies retain type 129 and packet order.

**Security note:** the `IPv6Flow`/`ICMPv6Flow`/`IGMPv6Flow`/`ESPv6Flow` structs pack a 20-bit flow label and
an 8-bit protocol field into a 32-bit bitfield whose layout is conditional on `_LITTLE_ENDIAN`. Any code that
serializes/deserializes these fields across architectures, or that a fuzzer/reviewer inspects, needs to
account for this — it's a classic source of cross-platform parsing bugs.

Everything else about a flow (its metrics, timing, TCP state, etc.) is **not** stored inline in
`ArgusFarStruct` — it lives in the DSR chain, described next. `struct ArgusFarStruct` only carries the flow
*key*.

---

## 3. The DSR Chain — how a full flow record is actually assembled

The in-memory, fully-parsed representation of one flow is `struct ArgusRecordStruct`
(`include/argus_out.h:1061`), which contains a fixed-size array of DSR pointers:

```c
#define ARGUSMAXDSRTYPE   27

struct ArgusRecordStruct {
   struct ArgusQueueHeader qhdr;
   unsigned int status, dsrindex, trans, autoid;
   ...
   struct ArgusDSRHeader *dsrs[ARGUSMAXDSRTYPE];   // <-- the DSR chain
   ...
};
```

`dsrindex` is a bitmask (one bit per array slot) indicating which DSR slots are populated for this record —
`ArgusModeler.c` sets/clears bits as it fills in `dsrs[ARGUS_x_INDEX]` while processing a flow (e.g.
`flow->dsrs[ARGUS_METRIC_INDEX] = ...` at `ArgusModeler.c:2367`). This is why the wire format is
self-describing/extensible: a reader walks the DSR chain and only interprets slots that are actually present.

On the wire (and in the backing `struct ArgusCanonRecord`, `argus_out.h:1029`), each DSR begins with the
same 2–4 byte header:

```c
// argus_out.h:76
struct ArgusDSRHeader {
   unsigned char type;      // DSR type code, see table in §4
   unsigned char subtype;   // DSR-specific subtype/qualifier
   union {
      struct ArgusDSRfixLen      fl;    // fixed 2-byte value  (TV form)
      struct ArgusDSRvar8bitLen  vl8;   // qual(1) + len(1)    (TLV form, short)
      struct ArgusDSRvar16bitLen vl16;  // len(2)              (TLV form, long)
   } dsr_un;
};
```

### TV vs. TLV encoding (from `argus_def.h` lines ~330-360, verbatim wire diagram)

Argus DSRs come in two shapes, distinguished by the high bit of the type byte:

**Type-Value (TV), fixed 4 bytes total, `type` bit7 = 1 (i.e. type >= 0x80):**
```
 0               1               2               3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|1|    Type     |    SubType    |          Argus DSR Data       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**Type-Length-Value (TLV), variable length, `type` bit7 = 0:**
```
 0               1               2               3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|0|    Type     |    SubType    |   Qualifier   |     Length    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Argus DSR Data ...                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

All DSRs are 32-bit aligned. For TLV records, the SubType field's own high bit (`ARGUS_LEN_16BITS = 0x80`,
`argus_def.h:423`) indicates whether the length that follows is 8-bit (`vl8.len`) or 16-bit (`vl16.len`) —
i.e. the length-width is itself encoded in a bit of the subtype byte, not a separate flag. **This is a subtle
and important detail for anyone hand-writing a parser or fuzz harness**: you cannot know how many length
bytes to read without first inspecting bit 7 of subtype.

**Length units are 32-bit words, not bytes** — confirmed at both the record level and the DSR level:
- Record level: every read site multiplies by 4, e.g. `len = ntohs(output->ArgusInitMar->hdr.len) * 4;`
  (`ArgusOutput.c:214`), and the writer sets `retn->hdr.len = sizeof(struct ArgusRecord) / 4` (`ArgusModeler.c:1652`).
- DSR level: writers set `len` directly in words, e.g. `flow->hdr.argus_dsrvl8.len = 5` for a 20-byte flow
  struct, `mac->hdr.argus_dsrvl8.len = 5` (`ArgusModeler.c:2081`, `2457`). A DSR's length in bytes is
  therefore `len * 4`.

**do not multiply or divide by anything other than 4** when converting between the on-wire `len` field
and an actual byte count, at either the record or DSR level.

---

## 4. Complete DSR Type Table (v5, current)

This is the authoritative list, cross-referenced from `include/argus_def.h` type/index `#define`s and
`dsrs[ARGUS_x_INDEX] = ...` assignments — searched across **both** the sensor repo and the
`argus-clients` repo to determine, per DSR, whether it is produced by the sensor at capture time, by
client-side post-processing, or both. See the "Sensor model vs. client model" note at the top of this
document for why the split exists.

| Index | Type constant | Type code | Backing struct | Produced by | Purpose |
|---|---|---|---|---|---|
| 0 | `ARGUS_TRANSPORT_DSR` | `0x01` | `ArgusTransportStruct` | **Sensor** | Source ID + sequence number (identifies which probe/record-stream this came from) |
| 1 | `ARGUS_FLOW_DSR` | `0x02` | `ArgusFlow` (see §2) | **Sensor** | Flow key / 5-tuple, derived directly from packet headers |
| 2 | `ARGUS_TIME_DSR` | `0x03` | `ArgusTimeObject` | **Sensor** | Start/end timestamps, src & dst |
| 3 | `ARGUS_METER_DSR` (metric) | `0x10` | `ArgusMetricStruct` | **Sensor** | Packet/byte/appbyte counters, src & dst — direct packet-dynamics measurement |
| 4 | `ARGUS_AGR_DSR` | `0x60` | `ArgusAgrStruct` | **Client** (`racluster`, `racount`) | Aggregation count + activity/idle stats across *multiple* records — inherently a multi-record client capability, not a per-packet sensor one |
| 5 | `ARGUS_NETWORK_DSR` | `0x30` | `ArgusNetworkStruct` (union: TCP/ICMP/UDT/RTP/IGMP/DHCP/ESP/ARP/PRP/AH/LCP/ISIS) | **Sensor** | Protocol-specific state (e.g. TCP handshake/seq/ack or bounded PRP supervision observations), all derived from packet content |
| 5 *(shares slot)* | `ARGUS_NETWORK_SUBTYPE_FRAG` | `0x30/0x45` | `ArgusFragSummary` | **Sensor** | Five-word Network DSR: 32-bit fragment count and ID, followed by 16-bit total length, current length, maximum fragment length and zero padding. |
| 6 | `ARGUS_VLAN_DSR` | `0x40` | `ArgusVlanStruct` | **Sensor** | Source/dest VLAN IDs, read directly from the 802.1Q header |
| 7 | `ARGUS_MPLS_DSR` | `0x44` | `ArgusMplsStruct` | **Sensor** | Source/dest MPLS labels, read directly from the MPLS shim header |
| 8 | `ARGUS_JITTER_DSR` | `0x46` | `ArgusJitterStruct` | **Sensor** | Active/idle jitter statistics — computed from inter-packet arrival timing at capture time |
| 9 | `ARGUS_IPATTR_DSR` | `0x48` | `ArgusIPAttrStruct` | **Sensor** | TTL, TOS, IP ID, IP-options presence — all raw IP header fields |
| 10 | `ARGUS_PSIZE_DSR` | `0x12` | `ArgusPacketSizeStruct` | **Sensor** | Packet-size distribution histogram — computed from observed packet lengths |
| 11 | `ARGUS_DATA_DSR` (src) | `0x50` | `ArgusDataStruct` | **Sensor** | Captured source user/application data (raw payload bytes, if capture is enabled) |
| 12 | `ARGUS_DATA_DSR` (dst) | `0x50` | `ArgusDataStruct` | **Sensor** | Captured destination user/application data |
| 13 | `ARGUS_MAC_DSR` | `0x42` | `ArgusMacStruct` | **Sensor** | Layer-2 MAC header info; MAC-v2 also carries compact PRP-1 RCT LAN observations |
| 14 | `ARGUS_ICMP_DSR` | `0x34` | `ArgusIcmpStruct` | **Sensor** (`ArgusIcmp.c`) | ICMP type/code/etc. |
| 15 | `ARGUS_ENCAPS_DSR` | `0x20` | `ArgusEncapsStruct` | **Sensor** | Encapsulation byte counts/buffers (tunneling overhead accounting) |
| 16 | *(time-adjust, `ARGUS_TIME_ADJ_INDEX`)* | — | — | **Sensor** | Clock-drift adjustment bookkeeping (see MAR `drift` field, §6) |
| 17 | `ARGUS_BEHAVIOR_DSR` | `0x54` | `ArgusBehaviorStruct` | **Sensor** (`ArgusTcp.c`) | TCP/SSH keystroke-timing behavior detection — derived purely from packet inter-arrival dynamics |
| 17 *(shares slot)* | `ARGUS_COR_DSR` | `0x62` | `ArgusCorrelateStruct` | **Client** (`common/argus_client.c`) | Cross-record correlation metadata — requires seeing multiple related records, impossible for a single-packet-driven sensor |
| 18 | `ARGUS_HISTO_DSR` | `0x47` | `ArgusHistoObject` | **Client** (`rahisto`, `ratop`) | General-purpose histogram DSR used by client-side analysis/visualization tools |
| 18 *(shares slot)* | `ARGUS_COCODE_DSR` | `0x64` | `ArgusCountryCodeStruct` | **Client** (`ralabel` / `argus_label_geoip.c`) | Geo-IP country code lookup — external database, not derivable from packet content |
| 19 | `ARGUS_LABEL_DSR` | `0x66` | `ArgusLabelStruct` | **Client** (`common/argus_label.c`) | Free-form service/classification label attached during client-side labeling/enrichment |
| 20 | `ARGUS_ASN_DSR` | `0x32` | `ArgusAsnStruct` | **Client** (`argus_label.c`, `argus_label_geoip.c`) — **with one sensor exception**, see note below | Source/dest/intermediate Autonomous System numbers |
| 21 | `ARGUS_FLOW_HASH_DSR` | `0x07` | `ArgusFlowHashStruct` | **Sensor** | Legacy flow hash and index; stable for the same key and configured table size. The sensor uses a separate keyed hash for lookups. |
| 22 | `ARGUS_VXLAN_DSR` | `0x43` | `ArgusVxLanStruct` | **Sensor** | VXLAN VNI + inner flow, read directly from the VXLAN header |
| 23 | `ARGUS_GRE_DSR` | `0x41` | `ArgusGreStruct` | **Sensor** | GRE flags/proto + inner flow |
| 24 | `ARGUS_GENEVE_DSR` | `0x45` | `ArgusGeneveStruct` | **Sensor** | Geneve VNI/options + inner flow |
| 25 | `ARGUS_CONTEXT_DSR` | `0x52` | `ArgusContextStruct` | **Sensor** | Persistent flow creation timestamp (`ctime`, sticky across status-window resets; see §4.3) |
| 26 | `ARGUS_LOCAL_DSR` | `0x6A` | `ArgusNetspatialStruct` | **Sensor or client labeler** | Optional endpoint locality in report direction. Clients decode the type into their own slot 23. |

The sensor's locality DSR is 12 bytes: `6a 00 03 03`, a zero 16-bit `status`,
one byte each for `sloc` and `dloc`, and zero 16-bit `sorg` and `dorg`. Both
qualifier bits are present even for a zero score. Packet-derived scores use the
assignments known on the first observed packet of each report. Scores apply to the reported
endpoints after resolving a reversed flow key, like directional counters.
For example `6a 00 03 03 00 00 00 01 00 00 00 00` means interface source,
on-subnet destination. See [endpoint locality](configuration.md#endpoint-locality).

**sFlow source IDs (Transport DSR, index 0):** The address is the IPv4 or IPv6 agent address
from the sFlow datagram. With the `ARGUS_SFLOW_SUBAGENT` subtype bit (`0x04`) and the
`ARGUS_TYPE_INTERFACE` qualifier set, the four `inf` bytes immediately following the address
are the unsigned 32-bit sFlow `agentSubId` in network byte order. For example, `00 00 13 88`
means sub-agent 5000. Zero is a valid ID; Argus also uses zero for sFlow v2/v4, which omit
this field. Decode all four bytes as a number, even when they look printable. Without the
subtype bit, interface names retain their existing text interpretation. Older sFlow records
used the literal `sfl0` and do not identify the original sub-agent. Clients that assume `inf`
is always text may show an empty or incorrect interface for new sFlow records.

Raw IPv4/IPv6 sampled headers retain their IP tuples. Flow byte counts use
the sampled frame length minus stripped bytes; the header sample length bounds
all reads. No sampling-rate multiplier is applied.

Fragment tracker records use Network DSR `0x30/0x45`. Count and maximum fragment
length describe the reporting interval. The fragment ID, observed byte coverage
(current length) and terminal length, when known, stay with the datagram across
reports. Qualifier `0x20` indicates an out-of-order observation. Multi-byte fields
use network byte order. An attached child can contribute to a parent report rather
than producing a separate tracker record.

For IPv4 fragment flows and their parents, IP Attribute qualifier `0x40` records an overlap
observed in the reporting interval. `0x80` records a fragment with no usable byte range and
adds one trailing network-order word after the ordinary IP attributes: a sampled IPv4 ID
(high 16 bits) and flags/offset field (low 16 bits). Such packets count toward traffic totals
but cannot fill a gap or complete a datagram. Capture truncation alone is not an invalid range.
With user-data capture enabled, the parent receives the contiguous captured application prefix
in the appropriate direction, up to its capture limit. Missing bytes are never zero-filled.

**Note on `ARGUS_ASN_DSR` (index 20):** the sensor's `ArgusNetflow.c` (NetFlow *import* path) also
writes this DSR. This is not a counterexample to the sensor/client rule above — it's consistent with it: a
NetFlow v9 exporter (typically a router) can embed an ASN value that it derived from its own routing table
before ever sending the record to Argus. The Argus sensor is not deriving the ASN from packet content in
this case, it is simply passing through a field that arrived pre-populated in an externally-generated
NetFlow record. When Argus itself is the flow generator (packets captured directly off the wire, not
imported NetFlow), ASN population is exclusively a client-side (`ralabel`) operation.

**Every index-sharing case above (5, 17, 18) is explained** — each pair is either mutually exclusive
within the sensor (index 5) or split cleanly along the sensor/client boundary (17, 18), so there is no
genuine runtime ambiguity in the current codebase.

Additional type codes exist for less common protocols and were not individually verified here — confirm
current usage in source before relying on them: `ARGUS_IB_DSR (0x35)`,
`ARGUS_ISIS_DSR (0x36)`, `ARGUS_RSVP_DSR (0x37)`, `ARGUS_ESP_DSR (0x38)`, `ARGUS_LCP_DSR (0x39)`.

---

## 4.1 MAC DSR v0 and v2 PRP extension

The original MAC DSR is preserved exactly for non-PRP observations:

| MAC subtype | DSR length | Meaning |
|---|---:|---|
| `0x00` (`ARGUS_MAC_DSR_BASE`) | 5 words / 20 bytes | Legacy DSR header plus `ArgusMacFlow`; this is byte-for-byte the pre-extension format. |
| `0x02` (`ARGUS_MAC_DSR_V2`) | 17 words / 68 bytes | The same 20-byte legacy prefix followed by two compact PRP direction objects. |

MAC-v2 is a v5 `ARGUS_MAC_DSR` (`type=0x42`), not a legacy Argus-v2 DSR and not a new DSR-chain slot. Its
serialized layout, measured from the first byte of the MAC DSR, is:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | Normal DSR header (`type=0x42`, `subtype=0x02`, qualifier, `len=17`) |
| 4 | 16 | Existing `ArgusMacFlow` prefix |
| 20 | 24 | `src_prp` (`ArgusMacPrpDirection`) |
| 44 | 24 | `dst_prp` (`ArgusMacPrpDirection`) |

Each direction object contains a 32-bit `flags`, a 32-bit unsigned LAN A packet total, and a 32-bit unsigned
LAN B packet total, a 32-bit unsigned `matched_pairs` count and a signed 64-bit `skew_sum_us`.
All multi-byte fields in the PRP extension are in network byte order on the wire; the
retained legacy MAC prefix preserves its pre-existing wire behavior. Client aggregation promotes the two
packet totals and match count to 64-bit `long long` counters before combining records. Generated or modified client records
use the 23-word canonical MAC-v2 form; an unmodified raw record pass-through retains the sensor's 17-word
wire form.

The MAC DSR qualifier retains its existing multipath bits (`0x01` source, `0x02` destination). MAC-v2 adds
`0x04` when a source-direction PRP observation was emitted and `0x08` for a destination-direction observation.
The direction flags are:

| Flag | Meaning |
|---:|---|
| `0x00000001` | At least one valid LAN A RCT was observed in this report window. |
| `0x00000002` | At least one valid LAN B RCT was observed in this report window. |
| `0x00000004` | At least one recognized but malformed RCT was observed in this direction. |

The sensor recognizes PRP-1's six-byte RCT only on a fully captured Ethernet frame: a 16-bit sequence, a
LAN-ID/LSDU-size word (LAN A=`0xA`, LAN B=`0xB`), and suffix `0x88fb`. The LSDU size must match the frame after
excluding the Ethernet header, any VLAN headers, and an optional four-byte FCS. Argus tests both the
normal-tail and RCT-before-FCS placements. For Linux cooked (SLL) captures, Argus uses its synthetic Ethernet
header only to locate the trailer; the original SLL payload remains the physical metric length. A truncated
candidate, or a frame for which both placements are valid, is **unknown** and does not increment
any PRP total. A recognized suffix with an invalid LAN ID or LSDU size sets the malformed-RCT flag only in the
packet's canonical flow direction. The sensor emits MAC-v2 only if at least one LAN A or B
packet was counted in either direction in this report window. A malformed candidate alone
therefore emits the legacy MAC DSR; in a window with a valid RCT, the directional malformed
flags remain available.

PRP-0 uses a four-byte sequence and LAN/size trailer without the PRP-1 suffix.
By default Argus checks a known payload boundary (IPv4, non-jumbo IPv6, IEEE 802.3 length,
or a recognized version-zero supervision announcement). Zero padding on minimum-size frames
may precede or follow the trailer. On opaque EtherTypes `ARGUS_PRP0_HEURISTIC=yes` allows
tail-only recognition; it is off by default because payload bytes can match by coincidence.
Both versions use the same counters and wire layout.

Each flow direction has one pending (version, sequence, LAN, capture timestamp) slot. A valid opposite-LAN
copy of the same version and sequence within one second completes a match and clears the slot. A same-LAN repeat
keeps the first timestamp. A changed sequence, expired slot, or backwards timestamp replaces the slot.
Pending state survives status reports; the completing packet's report gets the match and signed
skew (LAN B minus LAN A, microseconds). `skew_sum_us / matched_pairs` is mean signed skew when matches
are nonzero; opposite signs can cancel. Across complete windows, `2 * matched_pairs / (lan_a + lan_b)`
is observed match coverage when the denominator is nonzero. Interleaving can overwrite a pending copy,
so low coverage does not establish packet loss. Capture timestamps must be comparable across LANs.
The PRP flags, counts, and skew sum are report-window values. A FAR status reset clears them and returns the MAC DSR
to the five-word v0 output form until another valid RCT is counted. Metric DSR packet and byte totals are not
deduplicated or trailer-adjusted: they continue to describe observed physical packets and bytes.

PRP trailers are parsed for every processed Ethernet packet regardless of configuration. Their data is emitted
only when `ARGUS_GENERATE_MAC_DATA=yes` (or `argus -m`) enables the MAC DSR; without that option, no MAC-v2
data is added to the output stream.

---

## 4.2 PRP supervision Network DSR

An Ethernet frame whose **post-VLAN** EtherType is `0x88fb` is a PRP supervision observation. Argus emits it
as an ordinary FAR with the existing `ARGUS_NETWORK_DSR` (`type=0x30`), subtype
`ARGUS_NETWORK_SUBTYPE_PRP` (`0x46`), and a fixed 11-word/44-byte layout. It does **not** create a new
top-level record type or a persistent topology database.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | DSR header (`type=0x30`, `subtype=0x46`, `len=11`) |
| 4 | 4 | Supervision flags |
| 8 | 2 | Supervision version |
| 10 | 2 | Supervision sequence, when the `HAS_SEQUENCE` flag is set |
| 12 | 1 | Path |
| 13 | 1 | Node mode (`20` duplicate-discard or `21` duplicate-accept), when observed |
| 14 | 6 | Reporter Ethernet source MAC |
| 20 | 6 | Claimed node MAC A |
| 26 | 6 | Claimed node MAC B |
| 32 | 6 | Claimed RedBox MAC |
| 38 | 6 | Claimed VDAN MAC |

The 32-bit flags, version, and sequence are network byte order on the wire. `PRESENT`, `VALID`,
`MALFORMED`, `TRUNCATED`, `HAS_SEQUENCE`, the five role-presence flags, `EOT`, `PADDING`, and
`CLAIM_CONFLICT` are defined as `ARGUS_PRP_SUPERVISION_*` in `include/argus_def.h`. The Ethernet source is
the **reporter**, while node A, node B, RedBox, and VDAN are distinct, unauthenticated claims. Consumers must
not merge equal MAC byte strings into a single asserted identity. Within a report window Argus retains the
first observed value for each role and sets `CLAIM_CONFLICT` if a later observation for that role differs.

PRP-1 supervision has a two-byte path/version header followed by a two-byte supervision sequence. PRP-0 has
the same path/version header but no sequence. Argus validates known TLVs: node types `20`/`21` have a 6- or
12-byte value, RedBox type `30` and VDAN type `31` have a 6-byte value, and EOT is exactly type `0`/length
`0`. Unknown TLVs are skipped only after their declared length is verified. EOT and Ethernet padding are
tolerated. A PRP-0 two-address node may be followed by a RedBox or VDAN announcement; a PRP-0 RedBox/VDAN
ends the TLV data and leaves the remainder as padding.

The parser never guesses that trailing bytes are an RCT boundary. It stops before a trailer only when the
regular PRP RCT parser has independently validated its LAN ID, LSDU size, and optional FCS placement; the
supervision sequence is therefore independent of an RCT sequence. Short captures set `TRUNCATED`; malformed
known TLVs set `MALFORMED`; neither condition represents a fully valid supervision body. With control-plane
capture enabled (`ARGUS_CAPTURE_FULL_CONTROL_DATA` / `argus -C`), the supervision body is also retained
through the existing User Data DSR path.

The Network DSR is independent of the optional MAC-v2 gate. It is a bounded report-window summary and is
dropped on the next status-window reset, so a later unrelated Ethernet observation cannot inherit stale PRP
supervision claims. Clients retain the same role separation when clustering records: they preserve the first
claim, set `CLAIM_CONFLICT` for incompatible later claims, and retain the latest supervision-header sequence.

---

## 4.3 Context DSR (`ARGUS_CONTEXT_DSR`, flow creation time)

Long-lived flows emit multiple status records over their lifetime; each report resets `ARGUS_TIME_DSR`
(slot 2) to the start and end packet timestamps of the current reporting window. `ARGUS_CONTEXT_DSR`
(`type=0x52`, slot `ARGUS_CONTEXT_INDEX = 25`, `struct ArgusContextStruct`) records the timestamp of the
first packet that created the flow model and preserves it across status-window resets (`ArgusZeroRecord()`
retains `ARGUS_CONTEXT_INDEX` alongside `ARGUS_FLOW_INDEX` and `ARGUS_TRANSPORT_INDEX`).

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | DSR header (`type=0x52`, `subtype=0x01` `ARGUS_TIME_ABSOLUTE_TIMESTAMP`, `qual=0x00`, `len=3`) |
| 4 | 4 | `ctime.tv_sec` (32-bit seconds, network byte order on wire) |
| 8 | 4 | `ctime.tv_usec` (32-bit fraction in the same units as the Time DSR: nanoseconds by default, microseconds with `--without-nanoseconds`, network byte order) |

All samples in an sFlow datagram share one observation time. For `sflow:<pcap>` this is the
capture timestamp of the enclosing UDP packet, even during `-T` replay. For a live `sflow://`
listener it is the sensor's receive time for that datagram.

Generation is enabled by default (`ARGUS_GENERATE_CREATION_TIME=yes`) and can be disabled with
`ARGUS_GENERATE_CREATION_TIME=no` in `argus.conf` (there is no command-line flag equivalent).

---

## 5. Version compatibility (v2 / v3 / v5)

This codebase carries **three parallel DSR type systems** for backward compatibility:

- **v5 (current default, `ARGUS_VERSION_5`)** — described above, defined in `include/argus_def.h`.
- **v3** — `include/argus_v3_def.h` (1082 lines), its own struct set (`ArgusV3MarStruct`,
  `ArgusV3AddrStruct`, `ArgusV3TransportStruct`, etc.), largely paralleling v5 but not binary compatible.
- **v2 (legacy)** — `include/argus_def_v2.h`, with an entirely distinct type-code namespace, e.g.
  `ARGUS_V2_TCP_DSR = 0x11`, `ARGUS_V2_MPLS_DSR = 0x28`, `ARGUS_V2_ARP_DSR = 0x20` — **these numeric values
  overlap/collide with unrelated v5 type codes** (e.g. v5 `ARGUS_ARP` semantics live inside the `ArgusFlow`
  union, not as a standalone DSR type 0x20 the way v2 encodes it). **Any parser, fuzzer, or security review
  must gate all type-code interpretation on the record's version field first** — interpreting a v2 record's
  bytes using v5 type-code meanings (or vice versa) will silently produce wrong data rather than an error.

The cookie values used to identify a MAR/stream as belonging to a given version are explicit constants:

```c
#define ARGUS_V2_COOKIE   0xE5617ACB
#define ARGUS_V3_COOKIE   0xE5712DCB
#define ARGUS_V5_COOKIE   0xE57150CB
#define ARGUS_COOKIE      ARGUS_V5_COOKIE   // current default
```

---

## 6. Management (MAR) and Event Records

Not every record is a flow. Two other top-level bodies matter for CONOPS/ops-health purposes:

**`ArgusMarStruct`** (`argus_out.h:855`) — periodic sensor status/heartbeat record. Notable fields:
`pktsRcvd`/`bytesRcvd`, `records`/`flows`/`dropped` (interval counts), `queue`/`output`/`clients`
(internal queue depth and connected client count), `fallow` (fallow-TCP-queue count — see recent commit
history on `ARGUS_TCP_FALLOW_TIMEOUT`), `interfaceType`/`interfaceStatus`. **This is the record type an
operator/CONOPS document should point to for "is my sensor healthy and keeping up" monitoring.**

For a complete unfiltered replay, sum interval counts across status MARs and the final
STOP MAR. A source that finishes between reports contributes its remaining counts to
the next report. Queue depths and client counts are snapshots.

The status and STOP MARs are each 128 bytes including the header. The sensor
does not emit an `ARGUS_DATASUP` record for flow-cache statistics.

**`ArgusEventStruct`** (`argus_out.h:847`) — carries transport + time + a `ArgusDataStruct` payload for
out-of-band system events/messages (not traffic flows).

---

## 7. Practical guidance for downstream work

For **CONOPS / data handling** documentation:
- The flow key (`ArgusFlow`) contains raw IP/MAC addresses and, depending on config, captured
  application-layer bytes (`ArgusDataStruct` via `ARGUS_DATA_DSR`). Any data-sensitivity/retention
  discussion needs to explicitly address whether `ARGUS_USER_DATA` capture (subtype `0x03`,
  `argus_def.h` ~1770) is enabled, since that is raw payload capture, not metadata.
- MAR records are the correct basis for sensor-health monitoring language in a CONOPS/runbook.
- **The sensor/client split (see top of this document) should shape the CONOPS deployment model directly.**
  If a downstream use case requires GeoIP labeling, ASN attribution, DNS labeling, cross-record correlation,
  or flow aggregation/clustering, those are **not** sensor features — they require deploying and operating
  the corresponding client-side tooling (`ralabel`, `radns`, `racluster`, `radium`, etc. from the clients
  repo) downstream of the sensor. The CONOPS should describe this as a two-tier architecture (sensor tier +
  enrichment/correlation tier), not assume the sensor alone produces analyst-ready enriched records.
- Conversely, anything the sensor *does* claim to produce (§4, "Sensor" column) is derivable purely from
  observed packet content/dynamics — useful for CONOPS language about what the sensor can attest to
  independent of any external data source or third-party database.

For **security review**:
- Highest-risk surface is anywhere raw packet bytes are used to populate the `ArgusFlow` union or
  `ArgusNetworkStruct` union in `ArgusModeler.c` and the protocol parsers — bounds/length validation on
  attacker-controlled TLV `len` fields (§3) should be reviewed first.
  Pay particular attention to the 20-bit bitfield packing in IPv6-family flow structs (§2) for
  endianness-dependent parsing bugs.
- The three-version type-code system (§5) is a review target in its own right: confirm every consumer of
  a DSR/record `type` byte first branches on record version before interpreting type codes.
- **Scoping note:** since this repo (the sensor) never parses or writes the client-only DSRs (`AGR`, `COR`,
  `HISTO`, `COCODE`, `LABEL`, and normally `ASN`), a security review of *this* codebase can exclude those
  code paths entirely — they don't exist here. They should instead be in scope for a separate review of the
  `argus-clients` repo. This meaningfully narrows the sensor's attack surface to the DSRs marked
  "Sensor" in §4, all of which are populated directly from untrusted packet bytes and are therefore the
  correct fuzzing/review priority for the sensor specifically.

---

## 8. Known gaps

1. Whether `ARGUS_ICMP_DSR` is ever written standalone vs. only ever nested inside
   `ArgusNetworkStruct`'s `net_union` is not fully confirmed — the type constant exists independently but
   current call sites (`ArgusIcmp.c:351`) suggest it may always be reached via the network-DSR union path.
2. `ARGUS_IB_DSR`, `ARGUS_ISIS_DSR`, `ARGUS_RSVP_DSR`, `ARGUS_ESP_DSR`, `ARGUS_LCP_DSR` were not
   individually re-verified for sensor-vs-client attribution — do so before relying on them.
3. This document has not been cross-checked against `man/man8/argus.8` for consistency.
