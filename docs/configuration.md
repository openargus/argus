# Argus Sensor Configuration Guide

**Scope:** Argus sensor only. Every variable below appears in the sensor's config-variable table
(`ArgusResourceFileStr[]` in `argus/argus.c`) and is cross-checked against `man/man5/argus.conf.5`, which
is the primary authoritative reference for variable semantics.

---

## 1. Configuration file format

See `man/man5/argus.conf.5` and `ArgusParseResourceFile()` in `argus/argus.c`:

```conf
VARIABLE=value
VARIABLE="compound value with spaces"

# Comment on its own line
VARIABLE=value // inline comment (space or tab before // is required)
```

Rules:
- No whitespace around `=`.
- Quotes are optional for simple values, required if the value needs an embedded comment or contains
  spaces.
- A config file is a flat list of `VARIABLE=value` lines — there is no nesting, sectioning, or includes
  beyond the `-F` command-line mechanism described next.

## 2. Configuration precedence

The sensor's configuration model is a simple two-step, single-pass process, from `main()`:

1. **`/etc/argus.conf` loads first, if it exists, unless `-F` or `-X` appears anywhere on the command line**
   — a preliminary scan of `argv` suppresses the implicit `/etc/argus.conf` load whenever `-F` or `-X` is
   present. `/etc/argus.conf` is the *only* automatically-searched config file.
2. **Command-line arguments are then parsed once, left to right**, via a single `getopt()` loop. `-F <file>`
   loads an explicit config file at the exact point it appears in the argument list, and `-X` clears prior
   configuration. Any flag appearing later on the command line overrides a value set earlier (by
   `/etc/argus.conf` or an earlier `-F` file).

```bash
# Because -F is present, /etc/argus.conf is skipped; site.conf loads at -F,
# then -i eth0 overrides whatever interface site.conf set because it comes later
argus -F /etc/argus/site.conf -i eth0
```

**There is no environment-variable configuration layer.** The `ARGUS_*` names are config-file variable
names, not shell environment variables — `export ARGUS_MONITOR_ID=...` has no effect.

One variable is easy to confuse with this: **`ARGUS_ENV`** is a real config-file directive, but it does the
opposite of what it sounds like — it calls `putenv()` to set an OS/library-level environment variable
*for other software* (documented use case: PF_RING support in libpcap), and explicitly does **not** affect
any internal Argus variable (`man/man5/argus.conf.5` says so directly: *"you can't set ARGUS_PATH using
this feature"*).

**There is no `$ARGUSPATH`/`$ARGUSHOME`/`$HOME` auto-search** for a config file in this version. The man
page for `argus.conf` documents this search as deprecated from earlier versions.

## 3. Complete list of configuration variables

This is the full set — every one of the following appears in `ArgusResourceFileStr[]`
(`argus/argus.c`), the sensor's exhaustive list of recognized config-file variables. **If a
variable is not in this list, the sensor's config-file parser does not recognize it at all.**

### Identity

| Variable | CLI equiv. | Purpose |
|---|---|---|
| `ARGUS_MONITOR_ID` | `-e <id>` | Source identifier embedded in every output record. v5 supports 128-bit values: unsigned int, IPv4/IPv6 address, 4-byte string, or UUID. Special values `` `hostname` `` and `` `hostuuid` `` resolve at runtime. Syntax: `[type:/]sid[/inf]` where `type` is `int`\|`str`\|`ipv4`\|`ipv6`\|`uuid`. |
| `ARGUS_MONITOR_ID_INCLUDE_INF` | none | If `yes`, folds the monitored interface name into the 160-bit srcid (sid + inf). Default `no`. |

### Daemon / process control

| Variable | CLI equiv. | Purpose |
|---|---|---|
| `ARGUS_DAEMON` | `-d` | Run as background daemon. |
| `ARGUS_SET_PID` | none | Write a locked PID file when daemonized (compiled default: no). |
| `ARGUS_PID_PATH` | none | PID directory (default `/var/run`). It must be owned by root or the starting account and must not be group- or other-writable. |
| `ARGUS_CHROOT_DIR` | `-c <dir>` | `chroot(2)` after startup — **note: output file paths become relative to this directory afterward.** |
| `ARGUS_SETUSER_ID` | `-u <user>` | Permanently switch to this account after privileged capture setup, before opening output files or starting event programs. |
| `ARGUS_SETGROUP_ID` | `-g <group>` | Primary runtime group. When selecting a non-root user, the default is its primary group. A root-started service clears supplementary groups when switching credentials. |

Install the executable with mode `0755`. A privileged service must be started
by an administrator; invocation with mismatched real and effective IDs is
rejected before configuration is read.

### Interfaces / capture

| Variable | CLI equiv. | Purpose |
|---|---|---|
| `ARGUS_INTERFACE` | `-i <interface>` | Interface(s) or live stream (`sflow://[host:]port`) to capture from. Supports rich syntax: `ind:` (independent tracking per interface), `dup:` (treat 2 interfaces as one half-duplex link), `bond:` (treat multiple interfaces as one source), grouping with `[...]`, and per-interface srcid override — see §4 below. |
| `ARGUS_INTERFACE_SCAN_INTERVAL` | none | Fallback interface scan interval for `ind:all` (1–60 seconds, default 2). Decimal `10`, octal `010` and hexadecimal `0x10` mean 10, 8 and 16 seconds. Values outside 1–60 are clamped after integer validation. Threaded macOS and Linux sensors use kernel notifications when available. `ind:all` includes loopback and interfaces without IP addresses. |
| `ARGUS_INTERFACE_ADDRESS` | none | Repeatable `source,address/prefix` fallback for [endpoint locality](#endpoint-locality). Does not configure an OS interface. |
| `ARGUS_SFLOW_MAX_EXPORTERS` | none | Maximum distinct (agent address, sub-agent ID) pairs per `sflow:<pcap>` or `sflow://` input (1–128, default 8). Ethernet and raw IPv4/IPv6 header samples can register a pair. At capacity, a new pair can replace one idle for at least 300 seconds of observation time. The `inf` field carries the numeric sub-agent ID. |
| `ARGUS_NETFLOW_MAX_EXPORTERS_PER_SENDER` | none | Maximum active NetFlow v9 exporter entries per sender IP on each `cisco:` input (1–256, default 32). All source IDs, UDP ports and collector addresses from that sender share the quota. |
| `ARGUS_NETFLOW_MAX_EXPANSION` | none | NetFlow v9 output allocation allowed per input datagram byte (default `512` bytes). The budget uses the in-memory record size, admits at least one record and retains the existing record-count ceilings. Dense datagrams may be partially reported. |
| `ARGUS_NETFLOW_QUEUE_BYTES` | none | Pace NetFlow importers when pending records in the shared input queue reach this many bytes (default `8388608`). A stalled destination at this threshold is closed when queuing another NetFlow record. The minimum is one in-memory record. Budget separately for the batch being delivered, one record per producer, and each destination's queue. |
| `ARGUS_GO_PROMISCUOUS` | (inverse of `-p`) | Whether to open interfaces in promiscuous mode. |
| `ARGUS_BIND_IP` | `-B` | Select the local IP address or addresses for an enabled `ARGUS_ACCESS_PORT`, comma-separated. Without this setting, an enabled access port listens only on `::1` and `127.0.0.1`; specify a non-loopback address explicitly for external TCP access. |
| `ARGUS_PCAP_BUF_SIZE` | none | libpcap capture buffer size; accepts `K`/`M`/`G` suffixes, e.g. `1G`. |
| `ARGUS_PCAP_DISPATCH_NUM` | none | Packets requested per `pcap_dispatch()` call; `-1` = full buffer. Default `1`. |
| `ARGUS_FILTER` | none | A BPF filter expression, max 2K. |
| `ARGUS_FILTER_OPTIMIZER` | `-O` (inverted) | Whether libpcap's filter optimizer is used. Default yes. |
| `ARGUS_PACKET_CAPTURE_FILE` | none | Write raw captured packets to a file in addition to generating flow records. |
| `ARGUS_PACKET_CAPTURE_ON_PROTO` | none | Limit raw packet capture to specific protocols. |
| `ARGUS_PACKET_CAPTURE_ON_ERROR` | none | Trigger raw packet capture on error conditions. |

Each `cisco:` input has 256 exporter slots. Existing sessions can refresh templates at capacity; a slot is reclaimed when all its templates have expired (30 minutes without a template refresh). Template count and byte limits still apply. Admission warnings distinguish sender and input-pool limits, with cumulative counts and a final summary when the input closes. NetFlow UDP sender addresses are not authenticated: restrict `cisco:` capture filters to expected exporters and enforce source-address filtering on the monitoring network. Exporters behind one NAT share a sender quota.

An sFlow agent address and sub-agent ID identify a source; they do not authenticate
it. Use the host firewall to restrict live collector traffic to the expected
exporters. If every slot contains an active exporter, the sensor rejects new
identities rather than displacing one.

`bond`/`dup`/`ind` are Argus's own interface-combination keywords — they are unrelated to OS-level
bonding or VLAN subinterfaces, which Argus treats as ordinary interface names if the OS exposes them
that way.

### Flow model

| Variable | CLI equiv. | Purpose |
|---|---|---|
| `ARGUS_FLOW_TYPE` | none | `Uni` or `Bi` (case-insensitive prefix match — `"Uni..."` / `"Bi..."`), i.e. unidirectional or bidirectional flow tracking. |
| `ARGUS_FLOW_KEY` | none | Defaults to `CLASSIC_5_TUPLE` when omitted. Each explicit definition requires exactly one base. See the combinations below. |
| `ARGUS_IP_TIMEOUT`, `ARGUS_TCP_TIMEOUT`, `ARGUS_ICMP_TIMEOUT`, `ARGUS_IGMP_TIMEOUT`, `ARGUS_FRAG_TIMEOUT`, `ARGUS_ARP_TIMEOUT`, `ARGUS_OTHER_TIMEOUT` | none | Per-protocol flow-cache idle timeout in seconds. Defaults: IP 30, TCP 60, ICMP 5, IGMP 30, Frag 5, ARP 5, Other 30. Max 65534. |
| `ARGUS_TCP_FALLOW_TIMEOUT` | none | Moves an idle TCP flow into an extended "fallow" timeout queue (instead of deleting it) when its last observed state was not LISTEN/CLOSED/CLOSING, to retain syn/synack-direction knowledge for long-lived, otherwise-quiet sessions. `0` (default) disables the feature; valid range when enabled is 1–65533 seconds. |
| `ARGUS_HASHTABLE_SIZE` | `-H <size>` | Bucket count per flow table. Compiled default: 16,777,216. Use a positive decimal integer. |
| `ARGUS_FLOW_CACHE_MAX_FLOWS` | none | Maximum live flow objects across all source models (default 1,000,000). Objects are allocated on demand. When full, the sensor declines new flows and continues tracking existing ones until slots are freed. |
| `ARGUS_TRACK_DUPLICATES` / `ARGUS_DEDUP` | none | Duplicate packet detection/handling. |
| `ARGUS_GENERATE_HASH_METRICS` | none | Export the flow hash value as a DSR (`ARGUS_FLOW_HASH_DSR` — see `docs/data-model.md`). |

Choose one base: `CLASSIC_5_TUPLE`, `LAYER_2_MATRIX` or `LAYER_3_MATRIX`.
Any base can include `VLAN` and one of `LOCAL_MPLS` or `COMPLETE_MPLS`.
`LAYER_2` can extend the classic or layer-3 base; `LAYER_2_MATRIX` already
includes those fields. Both MPLS names currently use the first label stack
entry, including its control bits and TTL. Neither compares the full stack.

Use complete, case-insensitive names in any order, separated by whitespace
or `+`. For example, `CLASSIC_5_TUPLE+VLAN` keeps conversations separate
within each VLAN, while `VLAN+LAYER_3_MATRIX` groups ports by address pair
and VLAN. Each line replaces the previous key. A missing base (`VLAN` alone),
conflicting or repeated terms, and empty terms such as `CLASSIC_5_TUPLE++VLAN`
stop startup with a configuration error.

Size each table for the flows active **at the same time**. Each source model, including
each sFlow exporter, has its own table. Exporter tables use at most 65,536 buckets
(512 KiB on a 64-bit system); their exported hash index still uses the configured
table size. For other source models on a 64-bit sensor the default array reserves
128 MiB of address space per model. The allocator can supply zero-filled pages on demand;
even a short capture with many distinct flows can touch most pages. Budget for the full
array separately from `ARGUS_FLOW_CACHE_MAX_FLOWS`.

The sample configurations explicitly select 4,096 or 8,192 buckets (32 or 64 KiB on
64-bit systems). These settings suit small working sets. More simultaneous flows per
bucket increase lookup costs. Changing the bucket count also changes the index in
the optional flow hash DSR. Keep the same setting when comparing those indices.

### Metrics / feature toggles

| Variable | CLI equiv. | Purpose |
|---|---|---|
| `ARGUS_GENERATE_RESPONSE_TIME_DATA` | `-R` | Report data suited to app-response-time / RTT calculation. |
| `ARGUS_GENERATE_PACKET_SIZE` | `-Z` | Generate packet-size data. |
| `ARGUS_PACKET_SIZE_HISTOGRAM` | none | Enable packet-size histogram DSR. |
| `ARGUS_GENERATE_JITTER_DATA` | `-J` | Generate jitter metrics (`ARGUS_JITTER_DSR`). |
| `ARGUS_JITTER_HISTOGRAM` | none | Reserved jitter histogram variable (parsed, currently a no-op in `ArgusParseResourceFile()`). |
| `ARGUS_GENERATE_MAC_DATA` | `-m` | Include the L2 MAC DSR. For recognized PRP-0/1 trailers, emit directional LAN A/B totals, matched pairs and signed skew; ordinary MAC DSRs remain v0. |
| `ARGUS_PRP0_HEURISTIC` | none | Also recognize suffixless trailers on opaque Ethernet payloads; default `no`. |
| `ARGUS_GENERATE_APPBYTE_METRIC` | `-A` | Application-byte counting. |
| `ARGUS_GENERATE_TCP_PERF_METRIC` | none | TCP performance metrics. |
| `ARGUS_GENERATE_BIDIRECTIONAL_TIMESTAMPS` | none | Separate src/dst timestamps. |
| `ARGUS_GENERATE_CREATION_TIME` | none | Emit persistent flow creation timestamp DSR (`ARGUS_CONTEXT_DSR`, slot 25) preserved across status-window resets. Default `yes`. |
| `ARGUS_GENERATE_LOCALITY` | none | Emit numeric `sloc` and `dloc` in `ARGUS_LOCAL_DSR` for IP endpoints, including IPv4 ARP. Default `no`. |
| `ARGUS_GENERATE_START_RECORDS` | none | Emit an explicit record at flow start (in addition to status/stop). |
| `ARGUS_CAPTURE_DATA_LEN` | `-U <bytes>` | Number of user/application payload bytes to capture (`ARGUS_DATA_DSR` — see `docs/data-model.md` §4). **Data-sensitivity implication: nonzero here means raw payload bytes, not just metadata, are captured.** |
| `ARGUS_ENCAPS_CAPTURE` | none | Capture encapsulation headers for debugging unknown tunnel types. Default `no`. |
| `ARGUS_CAPTURE_FULL_CONTROL_DATA` | `-C` | Full packet capture for specified control-plane protocols (`ARGUS_CONTROLPLANE_PROTO`). Performance-impacting above 100G per the man page. |
| `ARGUS_CONTROLPLANE_PROTO` | none | Protocol list (from `/etc/services` names) treated as control-plane when the above is enabled. |
| `ARGUS_KEYSTROKE` / `ARGUS_KEYSTROKE_CONF` | none | TCP/SSH keystroke-timing detection (`ARGUS_BEHAVIOR_DSR`) and its tunable thresholds (`DC_MIN`, `DC_MAX`, `GS_MAX`, `DS_MIN`, `DS_MAX`, `IC_MIN`, `LCS_MAX`, `GPC_MAX`, `ICR_MIN`, `ICR_MAX`). |
| `ARGUS_OS_FINGERPRINTING` | none | Includes `ARGUS_TCP_INIT` DSR data; **the sensor does not do the fingerprinting itself** — this only tags data that `ra*` clients use for pf.os/nmap-style fingerprinting. Consistent with the sensor/client boundary described in `docs/data-model.md`. |
| `ARGUS_TUNNEL_PARSING` / `ARGUS_TUNNEL_INFORMATION` / `ARGUS_TUNNEL_DISCOVERY` | none | Tunnel (GRE/VXLAN/Geneve/etc.) parsing behavior. |
| `ARGUS_SELF_SYNCHRONIZE` | none | Sensor self-synchronization behavior. |
| `ARGUS_EVENT_DATA` | none | Event-record generation/capture settings. |

Note: the sensor has no alerting concept — it emits flow records; alerting on patterns like SYN floods or
port scans is client/analyst tooling built on top of the record stream, not a sensor feature.

`ARGUS_GENERATE_MAC_DATA` controls **emission**, not PRP recognition. The Ethernet parser always validates
PRP-1 and boundary-validated PRP-0 trailers; `ARGUS_PRP0_HEURISTIC=yes` additionally enables
tail-only PRP-0 recognition on opaque EtherTypes (default: no). `-m` / MAC reporting is required before a
MAC-v2 PRP observation is included in a flow record. PRP accounting is flow-local and directional, while the
ordinary Metric DSR continues to count physical packets and bytes without PRP copy suppression.

PRP supervision frames (post-VLAN EtherType `0x88fb`) use the Network DSR and are emitted independently of
the MAC option. Enable `ARGUS_CAPTURE_FULL_CONTROL_DATA=yes` / `-C` when the bounded supervision metadata
must be accompanied by the captured supervision payload in the existing User Data DSR.

#### Endpoint locality

```ini
ARGUS_GENERATE_LOCALITY=yes
ARGUS_INTERFACE_ADDRESS=en0,192.0.2.10/24
ARGUS_INTERFACE_ADDRESS=en0,2001:db8:1::10/64
```

For each endpoint, an assigned address scores **0**, another address on an assigned
subnet scores **1**, and any other address scores **2**. No assignment for that
family means `2,2`; disabling labeling omits the DSR entirely. Specify a **host
address and prefix**, retaining host bits. `/32` and `/128` match only the host.
Live assignments (including aliases) take precedence over configured addresses
for the same interface and family. `ind:` sources are separate; `bond:` and
`dup:` use the union of their members' effective assignments.

Labels use the assignments known on the first observed packet counted in each
report. A later change does not relabel that interval. The first packet of the
next interval is scored again, even for the same flow. Live
inventory updates use interface notifications where available and
`ARGUS_INTERFACE_SCAN_INTERVAL` for fallback scans. For `-r`, use the exact input
path as the source name (without the `sflow:` or `cisco:` mode prefix). For a
live sFlow listener use its full `sflow://...` input name. Explicit assignments
on an import input apply to all its exporters; neither imports nor file replay
inherit addresses from the collector host. `-X` resets both settings.

When rewriting sensor records with `ralabel` 5.0.4, default direction correction
can swap the IPv4 or IPv6 endpoint scores even with `RALABEL_LOCALITY_OVERWRITE=no`.
To preserve the scores, put `RA_RECORD_CORRECTION=no` in the client configuration
passed to `ralabel -F`. Check `sloc` and `dloc` against `saddr` and `daddr`
after rewriting.

### Output

| Variable | CLI equiv. | Purpose |
|---|---|---|
| `ARGUS_OUTPUT_FILE` | `-w <file>` | Write to file. Supports up to 5 concurrent files, each with its own optional filter: `ARGUS_OUTPUT_FILE=/path/to/file "filter expr"`. |
| `ARGUS_OUTPUT_STREAM` | `-w argus-udp://host:port` | Write to a remote host over UDP (unregistered/unsolicited push), up to 5 concurrent streams, each with its own optional filter: `ARGUS_OUTPUT_STREAM="argus-udp://224.0.20.21:561 'filter'"`. |
| `ARGUS_ACCESS_PORT` | `-P <port>` | Enables a **listening** TCP port for clients to pull data. `0` disables the listener. With a positive port and no `ARGUS_BIND_IP`, Argus listens only on `::1` and `127.0.0.1`; external TCP access requires both a positive port and an explicit non-loopback bind address. This is distinct from `ARGUS_OUTPUT_STREAM`'s sensor-push model. |
| | `-P -1` | Listen on `/var/run/argus/argus.sock` inside the runtime root. Create the containing directory for the service account with mode `0700`, or allow traversal by intended clients. Group and other write permission on the directory are rejected. An occupied path stops startup. Orderly shutdown removes the socket; after an unclean exit confirm the service has stopped before removing a stale socket. |
| `ARGUS_FLOW_STATUS_INTERVAL` | `-S <secs>` | Status interval for active flows. Default 5 seconds. Fractional seconds are supported. |
| `ARGUS_MAR_STATUS_INTERVAL` | `-M <secs>` | Management/health record interval. Default 60 seconds. See `docs/data-model.md` §6. |
| `ARGUS_MAR_INTERFACE_INTERVAL` | none | Seconds between full [interface status snapshots](data-model.md#interface-observations). Default `0` (no periodic snapshots). Independent of transition reporting. |
| `ARGUS_MAR_INTERFACE_REPORTING` | none | `yes` reports observed interface transitions: carrier down/up, configuration changes and removal; it also reports the current inventory after missed notifications. Default `no`. Works with a zero status interval. |

Either interface setting enables one initial baseline per monitored live interface.
For example, to take a snapshot every ten seconds and report transitions between
snapshots, use the following settings with readers and relays that support
interface MAR body version 2:

```conf
ARGUS_MAR_INTERFACE_INTERVAL=10
ARGUS_MAR_INTERFACE_REPORTING=yes
```

Threaded macOS and Linux builds use kernel notifications when available.
The kernel can combine rapid changes, so even a threaded sensor can miss
a brief loss of carrier.
Non-threaded builds check the inventory at `ARGUS_INTERFACE_SCAN_INTERVAL`
and at snapshot deadlines. A change that reverses between scans can go
unobserved. A transition does not restart the periodic timer. If a change
coincides with a periodic deadline, both reasons are reported. On a capture
model the records travel with FARs on their normal status interval. Offline
replay emits neither kind.

**Note:** file output is `ARGUS_OUTPUT_FILE`, remote output is `ARGUS_OUTPUT_STREAM` — they are not
interchangeable via a single variable. `-S`/`ARGUS_FLOW_STATUS_INTERVAL` sets the flow-status report
interval in seconds; it is unrelated to socket/host configuration.

There is no file-rotation-by-size/time, output buffer-size tuning, or output compression variable in the
sensor's config system. See `docs/architecture.md` §6 for the output-capability description.

For external rotation of a named regular file, rename the old file and create an empty
replacement at the same path, writable by the sensor. Argus checks the device and inode
on output, at most once per second. Allow for complete records to reach the old file
until the switch. The empty replacement begins with a START management record.

### Security / access control

| Variable | CLI equiv. | Purpose |
|---|---|---|
| `ARGUS_BIND_IP` | `-B` | (see Interfaces table above) selects listener addresses. It is required with a non-loopback address to intentionally expose `ARGUS_ACCESS_PORT` beyond the local host. |
| `ARGUS_MIN_SSF` / `ARGUS_MAX_SSF` | none | Minimum and maximum SASL security strength factors for client connections. Defaults: `0` and `0`. |

When built with libwrap, Argus checks `/etc/hosts.allow` and `/etc/hosts.deny` for each incoming TCP
connection before sending the initial management record or starting SASL. The daemon name in these
rules is the executable basename (normally `argus`). Argus also refuses hosts that libwrap identifies
as `PARANOID` (hostname/address mismatch). Unix-domain sockets are outside this host-based policy.
`./configure` detects libwrap automatically; use `--with-wrappers` to require it or
`--without-wrappers` to disable it. SASL authentication is a separate build and configuration option.

### Debug / logging

| Variable | CLI equiv. | Purpose |
|---|---|---|
| `ARGUS_DEBUG_LEVEL` | `-D <n>` | Debug verbosity (requires debug-enabled build). Default 0. |
| `ARGUS_LOG_DISPLAY_PRIORITY` | `-k <level>` | Controls which syslog priority levels (0–7) are shown. |

### Miscellaneous

| Variable | CLI equiv. | Purpose |
|---|---|---|
| `ARGUS_ENV` | none | Sets an OS/library-level environment variable via `putenv()` for dependencies like PF_RING — **does not configure Argus itself.** See §2 above. |
| `ARGUS_TIMESTAMP_TYPE` | none | Packet timestamp source/type selection. |

## 4. Interface specification syntax (detail)

Since `ARGUS_INTERFACE` syntax is unusually rich and easy to get wrong, quoting the man page's own grammar
directly:

```
-i ind:all
-i ind:any/srcid
-i dup:en0,en1/srcid
-i bond:en0,en1/srcid
-i dup:[bond:en0,en1],en2/srcid
-i en0/srcid -i en1/srcid       (equivalent to '-i ind:en0/srcid,en1/srcid')
-i en0 en1                       (equivalent to '-i bond:en0,en1')
-i sflow://[host:]port           (live UDP sFlow v5 datagram listener)
```

- `ind:` — track each listed interface independently (separate flow state per interface).
- `dup:` — treat two interfaces as the two halves of one full-duplex link.
- `bond:` — treat multiple interfaces as a single combined packet source.
- Groups can nest with `[...]`.
- Per-interface `srcid` can override the global `ARGUS_MONITOR_ID`; an empty srcid (`//`) falls back to
  the global `ARGUS_MONITOR_ID`. The `inf` keyword substitutes the actual interface name into the srcid.

## 5. Example: minimal working sensor config

```conf
# /etc/argus.conf

ARGUS_MONITOR_ID=`hostname`
ARGUS_DAEMON=yes
ARGUS_INTERFACE=eth0
ARGUS_OUTPUT_FILE=/var/log/argus/argus.out
ARGUS_FLOW_STATUS_INTERVAL=60
```

For a sensor that also allows a client to pull data live (in addition to writing to a local file):

```conf
ARGUS_MONITOR_ID=`hostname`
ARGUS_DAEMON=yes
ARGUS_INTERFACE=eth0
ARGUS_OUTPUT_FILE=/var/log/argus/argus.out
ARGUS_ACCESS_PORT=561
ARGUS_BIND_IP="127.0.0.1,10.0.0.5"
```

For a sensor pushing directly to a remote collector instead of (or in addition to) writing locally:

```conf
ARGUS_MONITOR_ID=`hostname`
ARGUS_DAEMON=yes
ARGUS_INTERFACE=eth0
ARGUS_OUTPUT_STREAM="argus-udp://collector.example.com:561"
```

## 6. Validating configuration

There is no validate-only flag. To check startup and record generation without opening
a capture interface, replay a known pcap using a staging copy of the configuration.
Use a fresh output filename. Remove or redirect any configured raw packet dump, and
use paths and credentials appropriate to the staging host.

```bash
argus -X -F staging.conf -P 0 -r sample.pcap -w sample.argus
```

Check the exit status and startup diagnostics. This unpaced replay exercises configuration,
flow processing and file output. It does not exercise a live interface, the TCP access
port or periodic event programs.

## 7. Upgrading a 5.0.4 sensor

1. Save the executable, site configuration and service definition together. Retain the
   last pre-upgrade status timestamp and sensor ID so that a restart gap is identifiable.
2. Replay the same pcap with both versions into separate files. Compare the sensor ID,
   flow keys, packet/byte totals and metrics your site uses. The wire format remains v5;
   new optional data and corrected management counters can change record content.
3. Check the collector path. If a TCP collector previously relied on a wildcard bind,
   configure its intended **local sensor address** with `ARGUS_BIND_IP`. An enabled
   access port with no bind address now defaults to loopback. Preserve any required
   SASL and host-access settings.
4. Carry forward the site's table size and flow-key settings. The compiled bucket count
   remains 16,777,216; the packaged examples choose smaller tables. Check the
   [flow limit](#flow-model) against the expected concurrent flow count. MARs
   report capture drops; they do not report flow-cache admission refusals.
5. Before switching the production service, run the candidate with its own output path
   and port. Verify capture on the intended interfaces, delivery after a subscriber
   reconnects, external file rotation and a final STOP on graceful shutdown. At cutover,
   check the new START and advancing status and flow records at the collector. If those
   checks fail, restore the saved executable and configuration and document the gap.

## 8. Related documentation

- [`man/man5/argus.conf.5`](../man/man5/argus.conf.5) — the primary authoritative reference; this document
  is a curated/cross-referenced summary of it, not a replacement.
- [`docs/architecture.md`](architecture.md) — sensor process/component architecture.
- [`docs/data-model.md`](data-model.md) — wire format and DSR reference; several config variables above
  directly control which DSRs get populated (jitter, packet-size histogram, MAC/PRP, flow creation time,
  hash metrics, keystroke, data-capture length).

---

## Known gaps

1. `ARGUS_COLLECTOR` and `ARGUS_JITTER_HISTOGRAM` appear in `ArgusResourceFileStr[]` and are recognized by
   the config parser, but `ARGUS_COLLECTOR` has an empty `case` body (`break;`) and `ARGUS_JITTER_HISTOGRAM`
   has no `case` handler in `ArgusParseResourceFile()` — both are legacy or reserved no-ops.
2. The `ARGUS_MIN_SSF`/`ARGUS_MAX_SSF` bounds above are transcribed from the man page.
