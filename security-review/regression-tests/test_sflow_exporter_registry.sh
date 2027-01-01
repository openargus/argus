#!/bin/sh
# Regression test for bounded offline and live sFlow exporter registration.
#
# Exporters are owned by each sFlow input. A configured capacity must retain
# known IPv4/IPv6 exporters (including their numeric sub-agent IDs) while
# safely dropping a new exporter without allocating another
# source/model or indexing beyond the registry.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib.sh"

REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ARGUS_BIN="${ARGUS_BIN:-$REPO_ROOT/bin/argus}"

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/argus_regress_sflow_registry.XXXXXX")"
REGRESSION_FAIL_MARKER="$WORKDIR/fail"
PID=""

cleanup() {
   if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
      kill -TERM "$PID" 2>/dev/null
      wait_for_exit "$PID" 20 || kill -KILL "$PID" 2>/dev/null
   fi
   rm -rf "$WORKDIR"
}
trap cleanup EXIT HUP INT TERM

if [ ! -x "$ARGUS_BIN" ]; then
   echo "error: $ARGUS_BIN not found or not executable -- build it first (make -j4)" >&2
   exit 2
fi

cat >"$WORKDIR/argus.conf" <<'EOF'
ARGUS_HASHTABLE_SIZE=2
ARGUS_SFLOW_MAX_EXPORTERS=2
EOF
cp "$WORKDIR/argus.conf" "$WORKDIR/no-ctime.conf"
echo ARGUS_GENERATE_CREATION_TIME=no >>"$WORKDIR/no-ctime.conf"

python3 - "$WORKDIR" <<'PY'
import struct
import sys

workdir = sys.argv[1]

def u32(value):
    return struct.pack("!I", value)

def pad(data):
    return data + (b"\x00" * ((-len(data)) % 4))

def sampled_header(header, protocol, frame_length, stripped):
    return u32(protocol) + u32(frame_length or len(header)) + u32(stripped) + u32(len(header)) + header

def flow_sample(header, protocol, frame_length, stripped):
    body = b"".join(u32(value) for value in (1, 0, 1, 1, 0, 0, 0, 1))
    record = sampled_header(header, protocol, frame_length, stripped)
    body += u32(1) + u32(len(record)) + pad(record)
    return u32(1) + u32(len(body)) + body

def sflow_v5(agent_type, agent, sequence, header, sub_agent=0, protocol=1, frame_length=None, stripped=0):
    datagram = u32(5) + u32(agent_type) + agent
    datagram += u32(sub_agent) + u32(sequence) + u32(sequence) + u32(1)
    return datagram + flow_sample(header, protocol, frame_length, stripped)

def ethernet_ipv4_udp(source, destination, sport, dport):
    ethernet = bytes.fromhex("0200000000020200000000010800")
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 28, 0, 0, 64, 17, 0, source, destination,
    )
    udp = struct.pack("!HHHH", sport, dport, 8, 0)
    return ethernet + ipv4 + udp

def write_pcap(name, payloads, seconds=None):
    with open(f"{workdir}/{name}.pcap", "wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, payload in enumerate(payloads):
            udp = struct.pack("!HHHH", 6343, 6343, 8 + len(payload), 0)
            outer_ipv4 = struct.pack(
                "!BBHHHBBH4s4s",
                0x45, 0, 20 + len(udp) + len(payload), 0, 0, 64, 17, 0,
                b"\xc0\x00\x02\x01", b"\xc0\x00\x02\x02",
            )
            packet = bytes.fromhex("0200000000020200000000010800") + outer_ipv4 + udp + payload
            # Keep realtime replay short while ensuring a nonzero prior timestamp.
            output.write(struct.pack("<IIII", seconds[index] if seconds else 1, index * 1000, len(packet), len(packet)))
            output.write(packet)

def write_datagrams(name, payloads):
    with open(f"{workdir}/{name}.bin", "wb") as output:
        for payload in payloads:
            output.write(struct.pack("!I", len(payload)))
            output.write(payload)

headers = [
    ethernet_ipv4_udp(b"\x0a\x00\x00\x01", b"\x0a\x00\x01\x01", 1001, 2001),
    ethernet_ipv4_udp(b"\x0a\x00\x00\x02", b"\x0a\x00\x01\x02", 1002, 2002),
    ethernet_ipv4_udp(b"\x0a\x00\x00\x03", b"\x0a\x00\x01\x03", 1003, 2003),
    ethernet_ipv4_udp(b"\x0a\x00\x00\x04", b"\x0a\x00\x01\x04", 1004, 2004),
    ethernet_ipv4_udp(b"\x0a\x00\x00\x05", b"\x0a\x00\x01\x05", 1005, 2005),
    ethernet_ipv4_udp(b"\x0a\x00\x00\x06", b"\x0a\x00\x01\x06", 1006, 2006),
]

agent_v4 = b"\xc0\x00\x02\x0a"
agent_v6 = bytes.fromhex("20010db8000000000000000000000001")
agent_v6_peer = bytes.fromhex("20010db8000000000000000000000002")
agent_overflow = b"\xc0\x00\x02\x0b"
agent_v4_right = b"\xc0\x00\x02\x1a"
agent_v6_right = bytes.fromhex("20010db8000000000000000000000002")
agent_overflow_right = b"\xc0\x00\x02\x1b"

capacity_payloads = [
    # Empty datagrams from unrelated identities must not consume either slot.
    u32(2) + u32(1) + agent_v4_right + u32(1) + u32(1) + u32(0),
    u32(4) + u32(1) + agent_overflow + u32(1) + u32(1) + u32(0),
    sflow_v5(1, agent_v4, 1, headers[0]),
    sflow_v5(2, agent_v6, 2, headers[1]),
    sflow_v5(1, agent_overflow, 3, headers[2]),
    sflow_v5(2, agent_v6, 4, headers[3]),
]
# The IPv6 agents differ only in the final byte. Both must consume a slot.
ipv6_identity_payloads = [
    sflow_v5(2, agent_v6, 1, headers[0]),
    sflow_v5(2, agent_v6_peer, 2, headers[1]),
    sflow_v5(1, agent_overflow, 3, headers[2]),
    sflow_v5(2, agent_v6, 4, headers[3]),
]
concurrent_left_payloads = [
    sflow_v5(1, agent_v4, 1, headers[0]),
    sflow_v5(2, agent_v6, 2, headers[1]),
    sflow_v5(1, agent_overflow, 3, headers[2]),
]
concurrent_right_payloads = [
    sflow_v5(1, agent_v4_right, 1, headers[3]),
    sflow_v5(2, agent_v6_right, 2, headers[4]),
    sflow_v5(1, agent_overflow_right, 3, headers[5]),
]

write_pcap("capacity", capacity_payloads)
write_pcap("idle", [sflow_v5(1, agent_v4, 1, headers[0]),
                    sflow_v5(2, agent_v6, 2, headers[1]),
                    sflow_v5(1, agent_overflow, 3, headers[2])], [1, 299, 302])
raw4 = bytearray(headers[0][14:])
struct.pack_into('!H', raw4, 2, 500)
struct.pack_into('!H', raw4, 24, 480)
raw_samples = [sflow_v5(1, agent_v4, 1, raw4, protocol=11, frame_length=504, stripped=4)]
raw6 = struct.pack('!IHBB', 6 << 28, 460, 17, 64) + bytes.fromhex(
    '20010db800000000000000000000000120010db8000000000000000000000002')
raw6 += struct.pack('!4H', 1006, 2006, 460, 0)
raw_samples.append(sflow_v5(1, agent_v4, 2, raw6, protocol=12, frame_length=504, stripped=4))
write_pcap("raw", raw_samples)
write_datagrams("raw", raw_samples)
write_pcap("ipv6_identity", ipv6_identity_payloads)
write_pcap("concurrent_left", concurrent_left_payloads)
write_pcap("concurrent_right", concurrent_right_payloads)

write_datagrams("live_capacity", capacity_payloads)
write_datagrams("live_ipv6_identity", ipv6_identity_payloads)
write_datagrams("live_concurrent_left", concurrent_left_payloads)
write_datagrams("live_concurrent_right", concurrent_right_payloads)

# Interleave identical inner tuples from two sub-agents at one address. A
# third sub-agent is over quota, but the first keeps accumulating samples.
for family, agent, first, second in [(1, agent_v4, 1, 0x80000001),
                                     (2, agent_v6, int.from_bytes(b"sfl0", "big"), 0xffffffff)]:
    samples = [sflow_v5(family, agent, 1, headers[0], first),
               sflow_v5(family, agent, 1, headers[0], second),
               sflow_v5(family, agent, 1, headers[2], 5000),
               sflow_v5(family, agent, 2, headers[0], first)]
    name = f"subagents_{family}"
    write_pcap(name, samples)
    write_datagrams(name, samples)
PY

check_log() {
   label="$1"
   log_path="$2"

   if grep -Eqi "AddressSanitizer|UndefinedBehaviorSanitizer|ThreadSanitizer|runtime error:|heap-buffer-overflow|abort|SIGABRT|Segmentation" "$log_path"; then
      fail "$label logged a parser or sanitizer error (see $log_path)"
   else
      pass "$label logged no parser or sanitizer error"
   fi
}

assert_flow_tuples() {
   python3 - "$1" "$2" "$3" "$4" "$label" "$live_start" <<'PY'
from collections import Counter
from ipaddress import ip_address
import socket
import struct
import sys
import time

data = open(sys.argv[1], "rb").read()
label, live_start = sys.argv[5], int(sys.argv[6])

def flow_signature(spec):
    if '/' in spec:
        src, sport, dst, dport = spec.split('/')
        return ip_address(src).packed + ip_address(dst).packed + struct.pack('!IHH', 17 << 24, int(sport), int(dport))
    source, sport, destination, dport = spec.split(":")
    return (socket.inet_aton(source) + socket.inet_aton(destination) +
            bytes((17, 0)) + struct.pack("!HH", int(sport), int(dport)))

for spec in filter(None, sys.argv[3].split(",")):
    if flow_signature(spec) in data:
        print(f"unexpected overflow flow {spec}", file=sys.stderr)
        sys.exit(1)

def flow_dsrs(data):
    offset = 0
    while offset < len(data):
        kind, _, words = struct.unpack_from("!BBH", data, offset)
        end = offset + words * 4
        assert offset < end <= len(data), "invalid record length"
        offset += 4
        if kind & 0xf0 == 0x10:  # flow audit record
            fields = {}
            while offset < end:
                kind, subtype, qual, words = struct.unpack_from("!4B", data, offset)
                if kind & 0x80:
                    words = 1
                elif subtype & 0x80:
                    words = struct.unpack_from("!H", data, offset + 2)[0]
                following = offset + words * 4
                assert offset < following <= end, "invalid DSR length"
                fields[kind] = data[offset:following]
                offset = following
            yield fields
        offset = end

packets = Counter()
flows = Counter()
for fields in flow_dsrs(data):
    trans = fields.get(0x01)
    if trans is None or not trans[1] & 0x04:  # Offline input also models the outer UDP flow.
        continue
    assert trans[1] & 0x01 and trans[2] in (0x11, 0x12), "expected agent address + inf"
    address_end = 8 if trans[2] == 0x11 else 20
    assert len(trans) == address_end + 4 + (4 if trans[1] & 0x02 else 0)
    agent = ip_address(trans[4:address_end])
    sub_agent = struct.unpack_from("!I", trans, address_end)[0]
    # The first absolute Time DSR timestamp and the flow creation timestamp
    # must describe the same first observation, in the advertised units.
    timing = fields[0x03]
    assert timing[2] in (0x18, 0x19)
    scale = 1000 if timing[2] == 0x19 else 1
    sec, fraction = struct.unpack_from("!II", timing, 4)
    if label == "sflow_explicit_config":
        assert 0x52 not in fields, "creation time should be disabled after -X -F"
    else:
        assert fields[0x52][4:] == timing[4:12], "unexpected creation timestamp"
    if live_start:
        received = sec * 1000000 + fraction // scale
        assert live_start <= received <= time.time_ns() // 1000, (live_start, received)
    elif label in ("sflow_exporter_capacity", "sflow_exporter_realtime",
                   "sflow_explicit_config", "sflow_reset_config", "sflow_clean_config"):
        # Two empty datagrams precede the four sampled packets in capacity.pcap.
        sample = fields[0x02][7]  # last byte of sampled IPv4 source
        assert (sec, fraction) == (1, (sample + 1) * 1000 * scale), (sample, sec, fraction)
    # The fixtures send short, one-way UDP flows (16-bit packet and byte counts).
    meter = fields[0x10]
    assert meter[2] in (6, 10), "expected one-way packet count"
    if label in ('sflow_raw', 'sflow_live_raw'):
        assert struct.unpack_from('!HH', meter, 4) == (1, 500), meter
    packets[f"{agent}/{sub_agent}"] += struct.unpack_from("!H", meter, 4)[0]
    key = fields[0x02]
    flows[key[4:44] if key[2] & 0x1f == 2 else key[4:18]] += 1

expected_flows = Counter(flow_signature(spec) for spec in sys.argv[2].split(","))
if flows != expected_flows:
    sys.exit(f"sampled flow tuples: got {flows}, expected {expected_flows}")

expected = {}
for spec in sys.argv[4].split(","):
    identity, count = spec.split("=")
    expected[identity] = int(count)
if packets != expected:
    sys.exit(f"packets by exporter: got {dict(packets)}, expected {expected}")
PY
}

verify_case_results() {
   label="$1"
   log_path="$2"
   output_path="$3"
   expected_limit_logs="$4"
   expected_flows="$5"
   rejected_flows="$6"
   expected_exporters="$7"

   check_log "$label" "$log_path"

   limit_logs="$(grep -Fic "sFlow exporter limit 2 reached" "$log_path" || true)"
   if [ "$limit_logs" -eq "$expected_limit_logs" ]; then
      pass "$label logged $expected_limit_logs bounded exporter rejection(s)"
   else
      fail "$label logged $limit_logs bounded exporter rejection(s); expected $expected_limit_logs (see $log_path)"
   fi

   if [ -z "$expected_flows" ]; then
      return
   elif [ ! -f "$output_path" ]; then
      fail "$label did not create an Argus output file (see $log_path)"
   elif assert_flow_tuples "$output_path" "$expected_flows" "$rejected_flows" "$expected_exporters"; then
      pass "$label matched timestamps, flow records and per-sub-agent packet counts"
   else
      fail "$label produced unexpected timestamps, flows or exporter IDs (see $log_path)"
   fi
}

run_case() {
   label="$1"
   input_args="$2"
   expected_limit_logs="$3"
   expected_flows="$4"
   rejected_flows="$5"
   expected_exporters="$6"
   shift 6
   if [ "$#" -eq 0 ]; then
      set -- -F "$WORKDIR/argus.conf"
   fi
   live_start=0
   output_path="$WORKDIR/$label.argus"
   log_path="$WORKDIR/$label.log"

   # shellcheck disable=SC2086
   HOME=/tmp "$ARGUS_BIN" "$@" -r $input_args \
      -w "$output_path" -P 0 -D 0 >"$log_path" 2>&1 &
   PID=$!

   if wait_for_exit "$PID" 50; then
      if wait "$PID"; then
         pass "$label exited cleanly"
      else
         fail "$label exited non-zero (see $log_path)"
      fi
      PID=""
   else
      fail "$label did not exit within five seconds (see $log_path)"
      kill -TERM "$PID" 2>/dev/null
      wait_for_exit "$PID" 20 || kill -KILL "$PID" 2>/dev/null
      wait "$PID" 2>/dev/null
      PID=""
   fi

   verify_case_results "$label" "$log_path" "$output_path" "$expected_limit_logs" \
      "$expected_flows" "$rejected_flows" "$expected_exporters"
}

find_udp_ports() {
   python3 - "${1:-1}" <<'PY'
import socket
import sys

# Hold both sockets until the OS has assigned distinct ports.
sockets = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(int(sys.argv[1]))]
for sock in sockets:
    sock.bind(("127.0.0.1", 0))
print(*(sock.getsockname()[1] for sock in sockets))
PY
}

send_datagrams() {
   python3 - "$1" "$2" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
payload_path = sys.argv[2]
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
with open(payload_path, "rb") as source:
    while True:
        length_bytes = source.read(4)
        if not length_bytes:
            break
        length = struct.unpack("!I", length_bytes)[0]
        sock.sendto(source.read(length), ("127.0.0.1", port))
sock.close()
PY
}

run_live_case() {
   label="$1"
   targets="$2"
   expected_limit_logs="$3"
   expected_flows="$4"
   rejected_flows="$5"
   expected_exporters="$6"
   output_path="$WORKDIR/$label.argus"
   log_path="$WORKDIR/$label.log"
   input_args=""

   for entry in $targets; do
      port="${entry%%=*}"
      input_args="$input_args -i sflow://127.0.0.1:$port"
   done

   # shellcheck disable=SC2086
   HOME=/tmp "$ARGUS_BIN" -F "$WORKDIR/argus.conf" $input_args \
      -w "$output_path" -P 0 -D 0 >"$log_path" 2>&1 &
   PID=$!
   sleep 1

   if ! kill -0 "$PID" 2>/dev/null; then
      fail "$label exited before live sFlow datagrams were sent (see $log_path)"
      wait "$PID" 2>/dev/null
      PID=""
      return
   fi

   live_start="$(python3 -c 'import time; print(time.time_ns() // 1000)')"
   for entry in $targets; do
      port="${entry%%=*}"
      bin_name="${entry#*=}"
      send_datagrams "$port" "$WORKDIR/$bin_name.bin" || exit 1
   done

   sleep 0.5

   if kill -0 "$PID" 2>/dev/null; then
      kill -TERM "$PID" 2>/dev/null
      if wait_for_exit "$PID" 30; then
         wait "$PID" 2>/dev/null
         pass "$label shut down cleanly on SIGTERM"
      else
         fail "$label did not shut down within three seconds of SIGTERM (see $log_path)"
         kill -KILL "$PID" 2>/dev/null
         wait "$PID" 2>/dev/null
      fi
   else
      fail "$label exited unexpectedly after live sFlow datagrams (see $log_path)"
      wait "$PID" 2>/dev/null
   fi
   PID=""

   verify_case_results "$label" "$log_path" "$output_path" "$expected_limit_logs" \
      "$expected_flows" "$rejected_flows" "$expected_exporters"
}

capacity="sflow:$WORKDIR/capacity.pcap"
accepted="10.0.0.1:1001:10.0.1.1:2001,10.0.0.2:1002:10.0.1.2:2002,10.0.0.4:1004:10.0.1.4:2004"
third="10.0.0.3:1003:10.0.1.3:2003"
exporters="192.0.2.10/0=1,2001:db8::1/0=2"
run_case "sflow_idle" "sflow:$WORKDIR/idle.pcap" 0 \
    "10.0.0.1:1001:10.0.1.1:2001,10.0.0.2:1002:10.0.1.2:2002,$third" "" \
    "192.0.2.10/0=1,2001:db8::1/0=1,192.0.2.11/0=1"
raw_tuples="10.0.0.1:1001:10.0.1.1:2001,2001:db8::1/1006/2001:db8::2/2006"
run_case "sflow_raw" "sflow:$WORKDIR/raw.pcap" 0 "$raw_tuples" "" "192.0.2.10/0=2"
port=$(find_udp_ports) || exit 1
run_live_case "sflow_live_raw" "$port=raw" 0 "$raw_tuples" "" "192.0.2.10/0=2"
run_case "sflow_exporter_capacity" "$capacity" 1 "$accepted" "$third" "$exporters"
run_case "sflow_exporter_realtime" "$capacity" 1 "$accepted" "$third" "$exporters" \
    -F "$WORKDIR/argus.conf" -T 1
run_case "sflow_explicit_config" "$capacity" 1 "$accepted" "$third" "$exporters" \
    -X -F "$WORKDIR/no-ctime.conf"
# Clearing the file must restore both creation timestamps and admission of the third exporter.
run_case "sflow_clean_config" "$capacity" 0 "$accepted,$third" "" "$exporters,192.0.2.11/0=1" \
    -X -H 16
run_case "sflow_reset_config" "$capacity" 0 "$accepted,$third" "" "$exporters,192.0.2.11/0=1" \
    -F "$WORKDIR/no-ctime.conf" -X -H 16
run_case "sflow_exporter_ipv6_identity" "sflow:$WORKDIR/ipv6_identity.pcap" 1 \
    "10.0.0.1:1001:10.0.1.1:2001,10.0.0.2:1002:10.0.1.2:2002,10.0.0.4:1004:10.0.1.4:2004" \
    "10.0.0.3:1003:10.0.1.3:2003" \
    "2001:db8::1/0=2,2001:db8::2/0=1"
run_case "sflow_exporter_concurrent" "sflow:$WORKDIR/concurrent_left.pcap sflow:$WORKDIR/concurrent_right.pcap" 2 \
    "10.0.0.1:1001:10.0.1.1:2001,10.0.0.2:1002:10.0.1.2:2002,10.0.0.4:1004:10.0.1.4:2004,10.0.0.5:1005:10.0.1.5:2005" \
    "10.0.0.3:1003:10.0.1.3:2003,10.0.0.6:1006:10.0.1.6:2006" \
    "192.0.2.10/0=1,2001:db8::1/0=1,192.0.2.26/0=1,2001:db8::2/0=1"

LIVE_PORT_CAPACITY="$(find_udp_ports)" || exit 1
run_live_case "sflow_live_exporter_capacity" "${LIVE_PORT_CAPACITY}=live_capacity" 1 \
    "10.0.0.1:1001:10.0.1.1:2001,10.0.0.2:1002:10.0.1.2:2002,10.0.0.4:1004:10.0.1.4:2004" \
    "10.0.0.3:1003:10.0.1.3:2003" \
    "192.0.2.10/0=1,2001:db8::1/0=2"

LIVE_PORT_IPV6="$(find_udp_ports)" || exit 1
run_live_case "sflow_live_exporter_ipv6_identity" "${LIVE_PORT_IPV6}=live_ipv6_identity" 1 \
    "10.0.0.1:1001:10.0.1.1:2001,10.0.0.2:1002:10.0.1.2:2002,10.0.0.4:1004:10.0.1.4:2004" \
    "10.0.0.3:1003:10.0.1.3:2003" \
    "2001:db8::1/0=2,2001:db8::2/0=1"

ports="$(find_udp_ports 2)" || exit 1
LIVE_PORT_LEFT="${ports% *}"
LIVE_PORT_RIGHT="${ports#* }"
run_live_case "sflow_live_exporter_concurrent" "${LIVE_PORT_LEFT}=live_concurrent_left ${LIVE_PORT_RIGHT}=live_concurrent_right" 2 \
    "10.0.0.1:1001:10.0.1.1:2001,10.0.0.2:1002:10.0.1.2:2002,10.0.0.4:1004:10.0.1.4:2004,10.0.0.5:1005:10.0.1.5:2005" \
    "10.0.0.3:1003:10.0.1.3:2003,10.0.0.6:1006:10.0.1.6:2006" \
    "192.0.2.10/0=1,2001:db8::1/0=1,192.0.2.26/0=1,2001:db8::2/0=1"

tuple="10.0.0.1:1001:10.0.1.1:2001"
overflow="10.0.0.3:1003:10.0.1.3:2003"
for family in 1 2; do
   if [ "$family" = 1 ]; then
      counts="192.0.2.10/1=2,192.0.2.10/2147483649=1"
   else
      counts="2001:db8::1/1936092208=2,2001:db8::1/4294967295=1"
   fi
   name="subagents_$family"
   run_case "sflow_$name" "sflow:$WORKDIR/$name.pcap" 1 "$tuple,$tuple" "$overflow" "$counts"
   port="$(find_udp_ports)" || exit 1
   run_live_case "sflow_live_$name" "$port=$name" 1 "$tuple,$tuple" "$overflow" "$counts"
done

if [ -s "$REGRESSION_FAIL_MARKER" ]; then
   exit 1
fi
exit 0
