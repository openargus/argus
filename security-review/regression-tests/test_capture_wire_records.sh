#!/bin/sh
# Decode emitted v5 records from ordinary encapsulated packets.
set -eu
cd "$(dirname "$0")/../.."
python3 - <<'PY'
import os
import struct
import subprocess


def replay(link, frame, wire=None):
    capture = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, link)
    capture += struct.pack('<IIII', 100, 0, len(frame), wire or len(frame)) + frame
    record = subprocess.check_output([os.environ.get('ARGUS_BIN', 'bin/argus'), '-X', '-H', '16',
                                     '-U', '32', '-P', '0', '-M', '0', '-r', '-', '-w', '-'], input=capture, timeout=5)
    flows = []
    stops = []
    pos = 0
    while pos < len(record):
        kind, cause, words = struct.unpack_from('!BBH', record, pos)
        end = pos + words * 4
        assert pos < end <= len(record)
        pos += 4
        if kind >> 4 == 1:
            fields = {}
            while pos < end:
                dsr, subtype, _, words = record[pos:pos+4]
                if dsr & 128:
                    words = 1
                elif subtype & 128:
                    words = int.from_bytes(record[pos+2:pos+4], 'big')
                assert words and pos + words * 4 <= end
                fields[dsr] = record[pos:pos+words*4]
                pos += words * 4
            flows.append(fields)
        elif kind >> 4 == 8 and cause >> 4 == 3:
            stops.append(end)
        pos = end
    assert stops == [len(record)], stops
    assert len(flows) == 1, flows
    return flows[0]


macs = bytes.fromhex('020000000002020000000001')
addresses = bytes.fromhex('c0000201c0000202')
udp = struct.pack('!4H', 12000, 13000, 8, 0)
ip = struct.pack('!BBHHHBBH', 0x45, 0, 28, 1, 0, 64, 17, 0) + addresses + udp
key = addresses + b'\x11\0' + udp[:4]
ether = macs + b'\x08\x00' + ip
for link, frame in [(178, b'MGC\0' + ether), (104, b'\x0f\0\x08\x00' + ip),
                    (7, b'\x01\x02\xf0' + ip), (7, b'\x01\x02\xd4\0\0\1' + ip),
                    (100, bytes.fromhex('aaaa030000000800') + ip)]:
    assert replay(link, frame)[2][4:18] == key, link

wlan = b'\x40\x00\x00\x00' + macs + macs[:6] + bytes(2) + b'\x00\x04test'
avs = struct.pack('!II', 0x80211001, 68) + bytes(60)
plain = replay(105, wlan)[2]
for link, prefix in [(119, bytes(144)), (119, avs), (163, avs)]:
    assert replay(link, prefix + wlan)[2] == plain, link
    data_header = b'\x08\x00\x00\x00' + macs + macs[:6] + bytes(2)
    assert replay(link, prefix + data_header + bytes.fromhex('aaaa030000000800') + ip)[2][4:18] == key
    # A frame captured through the MAC header still has the same WLAN endpoints.
    assert replay(link, prefix + data_header, wire=len(prefix + data_header) + 16)[2][4:22] == plain[4:22]
for protocol in (b'\x21', b'\x00\x21'):
    session = struct.pack('!BBHH', 0x11, 0, 1, len(protocol) + len(ip)) + protocol + ip
    assert replay(1, macs + b'\x88\x64' + session + bytes(24))[2][4:18] == key

for pdu in (18, 20):  # Level 1 and Level 2 LSP
    common = bytes([0x83, 27, 1, 0, pdu, 1, 0, 0])
    lsp = struct.pack('!HH8sIHB', 27, 600, b'ARGUS-ID', 0x12345678, 0x1248, 3)
    llc = b'\xfe\xfe\x03' + common + lsp
    record = replay(1, macs + struct.pack('!H', len(llc)) + llc)
    key = record[2]
    assert key[2] & 0x1f == 10 and int.from_bytes(key[4:8], 'big') == pdu, key.hex()
    assert key[24:36] == b'ARGUS-ID\x12\x34\x56\x78', key.hex()
    # The packed IS-IS union is 14 bytes; the checksum precedes two alignment bytes.
    assert int.from_bytes(key[38:42], 'big') == 0x1248 and 0x10 in record, key.hex()

for version in (4, 6):
    tcp = struct.pack('!HHIIBBHHH', 12000, 13000, 1, 0, 6 << 4, 0x18, 2048, 0, 0) + bytes(4) + b'data'
    if version == 4:
        ip = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(tcp), 2, 0, 64, 6, 0) + addresses
    else:
        ip = struct.pack('!IHBB', 6 << 28, len(tcp), 6, 64) + bytes.fromhex(
            '20010db800000000000000000000000120010db8000000000000000000000002')
    packet = macs + (b'\x08\x00' if version == 4 else b'\x86\xdd') + ip + tcp
    assert replay(1, packet)[0x50][8:12] == b'data'
    truncated = replay(1, packet[:-6], wire=len(packet))
    assert 0x50 not in truncated and truncated[0x30][1] == 0
print('PASS: Juniper, Cisco HDLC, ATM, PPPoE and IS-IS v5 wire records and final STOP')
PY
