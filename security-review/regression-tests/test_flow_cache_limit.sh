#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
. security-review/regression-tests/lib.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-flow-limit.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
run_sensor_fixture flow_cache_limit "$tmp"

# One slot: an existing UDP flow keeps updating even when a second flow or
# an IPv4/IPv6 fragment child cannot be admitted.
python3 - "$tmp" <<'PY'
import struct
import sys
from pathlib import Path

ethernet = bytes.fromhex('020000000002020000000001')
udp = struct.pack('!4H', 10000, 9000, 8, 0)
udp_first_fragment = struct.pack('!4H', 10000, 9000, 16, 0)
v4 = bytes.fromhex('08004500001c0019')
v4_addrs = bytes.fromhex('40110000c0000201c6336402')
v4_plain = v4 + b'\x00\x00' + v4_addrs
v6 = bytes.fromhex('86dd60000000')
v6_addrs = bytes.fromhex('20010db800000000000000000000000120010db8000000000000000000000002')
captures = {
    'input': [v4_plain + udp, v4_plain + struct.pack('!4H', 10001, 9000, 8, 0), v4_plain + udp],
    'frag4': [v4 + b'\x20\x00' + v4_addrs + udp_first_fragment, v4_plain + udp],
    'frag6': [v6 + bytes.fromhex('00102c40') + v6_addrs + struct.pack('!BBHI', 17, 0, 1, 25) + udp_first_fragment,
              v6 + bytes.fromhex('00081140') + v6_addrs + udp],
}
for name, packets in captures.items():
    with (Path(sys.argv[1]) / (name + '.pcap')).open('wb') as out:
        out.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for tick, packet in enumerate(packets):
            frame = ethernet + packet
            out.write(struct.pack('<4I', 1000, tick, len(frame), len(frame)) + frame)
PY

printf '%s\n' ARGUS_FLOW_CACHE_MAX_FLOWS=1 ARGUS_HASHTABLE_SIZE=16 > "$tmp/argus.conf"
for name in input frag4 frag6; do
   bin/argus -F "$tmp/argus.conf" -M 0 -r "$tmp/$name.pcap" -w "$tmp/$name.argus"
   python3 - "$tmp/$name.argus" "$name" <<'PY'
import struct
import sys

data = open(sys.argv[1], 'rb').read()
offset = 0
packet_counts = []
refusals = []
fragment_seen = False
report_time = None
while offset < len(data):
    kind, cause, words = struct.unpack_from('!BBH', data, offset)
    size = 4 * words
    assert size >= 4 and offset + size <= len(data)
    if offset == 0:
        assert kind & 0xf0 == 0x80 and cause == 0x10 and words == 32
    if report_time is not None:
        assert kind & 0xf0 == 0x80 and cause in (0x20, 0x30)
    if kind & 0xf0 == 0x10:  # FAR
        pos = offset + 4
        while pos < offset + size:
            dsr, subtype, qual, length = struct.unpack_from('!4B', data, pos)
            if dsr == 0x10:  # source-only 16-bit packet and byte counters
                assert qual == 6
                packet_counts.append(struct.unpack_from('!H', data, pos + 4)[0])
            if dsr == 0x48 and qual & 0x10:  # source sent a fragment
                fragment_seen = True
            assert length > 0
            pos += 4 * length
    if kind & 0xf0 == 0x60 and cause == 0x91:  # flow-cache MAR supplement
        assert words == 7
        sec, usec, active, limit, refused = struct.unpack_from('!IIIIQ', data, offset + 4)
        report_time = (sec, usec)
        assert active <= limit == 1
        refusals.append(refused)
    if kind & 0xf0 == 0x80 and cause in (0x20, 0x30):
        assert words == 32 and struct.unpack_from('!II', data, offset + 32) == report_time
        report_time = None
    offset += size
assert packet_counts == [2] and 1 in refusals, (packet_counts, refusals)
assert fragment_seen == sys.argv[2].startswith('frag')
assert report_time is None
PY
done

for value in 0 -1 2MiB 999999999999999999999; do
   echo "ARGUS_FLOW_CACHE_MAX_FLOWS=$value" > "$tmp/invalid.conf"
   if bin/argus -F "$tmp/invalid.conf" -r "$tmp/input.pcap" -w /dev/null > "$tmp/log" 2>&1; then
      echo "FAIL: accepted invalid limit '$value'"; exit 1
   fi
   grep -q 'ARGUS_FLOW_CACHE_MAX_FLOWS must be an integer' "$tmp/log"
done
echo 'PASS: argus.conf enforces a positive limit, existing flows update, and MARs report refusals'
