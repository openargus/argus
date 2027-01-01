#!/bin/sh
# Check the emitted parent flow, not just the fragment tracker's in-memory state.
set -eu
cd "$(dirname "$0")/../.."
python3 - <<'PY'
import os
import struct
import subprocess
import tempfile

sensor = os.environ.get('ARGUS_BIN', 'bin/argus')
data = bytes(range(64))
udp = struct.pack('!4H', 12000, 13000, 8 + len(data), 0)

def frame(offset, payload, more=False, reverse=False, ident=71, trim=0, protocol=17):
    addresses = bytes.fromhex('c0000201c6336402')
    if reverse:
        addresses = addresses[4:] + addresses[:4]
    flags = offset // 8 | (0x2000 if more else 0)
    header = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(payload), ident, flags, 64, protocol, 0) + addresses
    checksum = sum(struct.unpack('!10H', header))
    checksum = (checksum & 0xffff) + (checksum >> 16)
    header = header[:10] + struct.pack('!H', ~checksum & 0xffff) + header[12:]
    packet = bytes.fromhex('0200000000020200000000010800') + header + payload
    return packet[:len(packet) - trim], len(packet)

def replay(packets, limit=128, extra=(), timestamps=None, raw=False):
    capture = bytearray(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101 if raw else 1))
    for i, (packet, wire) in enumerate(packets):
        sec = timestamps[i] if timestamps else 1000
        if raw:
            packet, wire = packet[14:], wire - 14
        capture.extend(struct.pack('<4I', sec, i * 1000, len(packet), wire) + packet)
    p = subprocess.run([sensor, '-X', '-P', '0', '-M', '0', '-U', str(limit), *extra, '-r', '-', '-w', '-'],
                       input=capture, stdout=subprocess.PIPE, check=True, timeout=10)
    records = []
    pos = 0
    while pos < len(p.stdout):
        kind, cause, words = struct.unpack_from('!BBH', p.stdout, pos)
        end = pos + 4 * words
        assert pos < end <= len(p.stdout)
        if kind & 0xf0 == 0x10:
            record = {'src': b'', 'dst': b'', 'attr': 0, 'pkts': 0}
            at = pos + 4
            while at < end:
                dsr, subtype, qual, size = struct.unpack_from('!4B', p.stdout, at)
                if dsr & 0x80:
                    size = 1
                elif subtype & 0x80:
                    size = struct.unpack_from('!H', p.stdout, at + 2)[0]
                assert size and at + 4 * size <= end
                if dsr == 0x50:
                    count = struct.unpack_from('!H', p.stdout, at + 6)[0]
                    assert count <= size * 4 - 8
                    record['src' if subtype & 0x10 else 'dst'] = p.stdout[at+8:at+8+count]
                elif dsr == 0x48:
                    record['attr'] = qual
                    if qual & 0x80:
                        record['invalid'] = struct.unpack_from('!HH', p.stdout, at + 4 * size - 4)
                elif dsr == 0x10 and qual == 6:
                    record['pkts'] = struct.unpack_from('!H', p.stdout, at + 4)[0]
                elif dsr == 0x6a:
                    assert qual == 3 and size == 3
                    record['locality'] = tuple(p.stdout[at+6:at+8])
                elif dsr == 0x30 and subtype == 0x45:
                    assert size == 5
                    record['frag_flags'] = qual
                    record['fragment'] = struct.unpack_from('!IIHHHH', p.stdout, at + 4)
                elif dsr == 2 and qual & 0x80:
                    width = 2 if qual & 31 == 1 else 4
                    record['flow_id'] = int.from_bytes(p.stdout[at+4*size-width:at+4*size], 'big')
                at += 4 * size
            records.append(record)
        pos = end
    return records

def one(packets, **kwargs):
    records = replay(packets, **kwargs)
    assert len(records) == 1, records
    return records[0]

first = frame(0, udp + data[:32], more=True)
last = frame(40, data[32:])
whole = frame(0, udp + data)
assert one([whole])['src'] == data
for packets in ([first, last], [last, first]):
    r = one(packets)
    assert (r['src'], r['pkts'], r['attr'] & 0xd0) == (data, 2, 0x10), r
    assert one(packets, limit=41)['src'] == data[:41]
    assert one(packets, limit=0)['src'] == b''
    assert one(packets, raw=True)['src'] == data

# Packet/fragment tracking stays on without locality and without payload capture.
with tempfile.NamedTemporaryFile(mode='w') as config:
    config.write('ARGUS_GENERATE_LOCALITY=yes\nARGUS_INTERFACE_ADDRESS=-,192.0.2.1/32\n')
    config.flush()
    for packets in ([first, last], [last, first]):
        off = one(packets, limit=0)
        on = one(packets, limit=0, extra=('-F', config.name))
        assert on.pop('locality') == (0, 2) and on == off
        assert off['pkts'] == 2 and off['attr'] & 0x10

# A hole on the wire and a snaplen hole both leave only a captured prefix.
for packets, prefix in (([first, frame(48, data[40:])], 32),
                        ([frame(0, udp + data[:32], True, trim=5), last], 27),
                        ([frame(40, data[32:], trim=12), first], 52)):
    r = one(packets)
    assert r['src'] == data[:prefix], r
    assert not r['attr'] & 0x80, r

# A later copy of bytes already observed reports overlap on the parent,
# without duplicating app bytes. An empty range is observable but covers nothing.
overlap = frame(24, data[16:32], more=True)
r = one([first, overlap, last])
assert r['src'] == data and r['attr'] & 0x40 and r['pkts'] == 3, r
empty = frame(40, b'', more=True)
r = one([first, empty, last])
assert r['src'] == data and r['pkts'] == 3 and r['invalid'] == (71, 0x2005), r
orphan = one([empty])
assert orphan['pkts'] == 1 and orphan['invalid'] == (71, 0x2005), orphan
orphan = one([frame(24, data[16:40], True), overlap])
assert orphan['attr'] & 0x40 and orphan['pkts'] == 2, orphan
assert orphan['fragment'][:2] == (2, 71) and orphan['fragment'][-1] == 0, orphan

def frame6(offset, payload, more=False, ident=0x10203040):
    fragment = struct.pack('!BBHI', 17, 0, offset | int(more), ident) + payload
    header = struct.pack('!IHBB', 6 << 28, len(fragment), 44, 64) + bytes.fromhex(
        '20010db800000000000000000000000120010db8000000000000000000000002')
    frame = bytes.fromhex('02000000000202000000000186dd') + header + fragment
    return frame, len(frame)

# Distinct datagrams share endpoints and protocol. Only the first is observed
# out of order; each tracker exports its own flow key, coverage and identifier.
for make, ident in [(frame, 0x1234), (frame6, 0x10203040)]:
    fragments = [make(32, data[32:48], ident=ident), make(16, data[16:32], ident=ident+1),
                 make(16, data[16:32], more=True, ident=ident)]
    records = {r['flow_id']: r for r in replay(fragments)}
    assert records[ident]['fragment'] == (2, ident, 48, 32, 16, 0), records
    assert records[ident]['frag_flags'] & 0x20, records
    assert records[ident+1]['fragment'] == (1, ident+1, 32, 16, 16, 0), records
    assert not records[ident+1]['frag_flags'] & 0x20, records

# Incomplete datagrams still hand off contiguous later bytes and observations
# when the parent reports. The next report must not repeat the prefix or flags.
middle = frame(40, data[32:48], True)
tick = frame(0, struct.pack('!4H', 12001, 13001, 9, 0) + b'!')
records = replay([first, middle, overlap, tick, frame(56, data[48:])],
                 extra=('-S', '1'), timestamps=[1000, 1000, 1000, 1001, 1001])
windows = [r for r in records if r['src'] != b'!']
assert [(r['src'], r['pkts'], r['attr'] & 0x40) for r in windows] == [
    (data[:48], 3, 0x40), (data[48:], 1, 0)], records
expired = replay([first, middle, tick], extra=('-S', '1'), timestamps=[1000, 1000, 1004])
assert [(r['src'], r['pkts']) for r in expired if r['src'] != b'!'] == [(data[:48], 2)], expired
late_parent = replay([last, tick, first], extra=('-S', '1'), timestamps=[1000, 1001, 1001])
assert [(r['src'], r['pkts']) for r in late_parent if r['src'] != b'!'] == [(data[32:], 1), (data, 1)], late_parent

# Once an incomplete UDP datagram ages out, capture should still reflect
# the arrival of its first fragment before other packets on the same flow.
r = one([first, whole])
assert r['src'] == data[:32] + data, r

# Cover an actual TCP application cursor and capture across page boundaries.
large = bytes(range(256)) * 5
tcp = struct.pack('!HHIIBBHHH', 12000, 13000, 1, 0, 5 << 4, 0x18, 1000, 0, 0)
segments = [frame(0, tcp + large[:492], True, protocol=6), frame(512, large[492:], protocol=6)]
for packets in (segments, segments[::-1]):
    assert one(packets, limit=1100)['src'] == large[:1100]

# Reversing the UDP endpoints on an established bidirectional parent must
# deliver the reconstructed bytes to duser, not suser.
reply = struct.pack('!4H', 13000, 12000, 72, 0)
r = one([whole, frame(40, data[32:], reverse=True), frame(0, reply + data[:32], True, reverse=True)])
assert r['src'] == data and r['dst'] == data, r
rdata = data[::-1]
r = one([first, frame(40, rdata[32:], reverse=True), last, frame(0, reply + rdata[:32], True, reverse=True)])
assert r['src'] == data and r['dst'] == rdata and not r['attr'] & 0x40, r

# Ports are available for control-plane selection only after fragment zero.
with tempfile.NamedTemporaryFile(mode='w') as config:
    config.write('ARGUS_CONTROLPLANE_PROTO="udp:13000"\n')
    config.flush()
    options = ('-F', config.name, '-C')
    assert one([last, first], limit=0, extra=options)['src'] == data
    unselected = struct.pack('!4H', 12001, 13001, 72, 0)
    early = frame(40, data[32:], ident=13000)
    assert one([early], limit=0, extra=options)['src'] == b''
    assert one([early, frame(0, unselected + data[:32], True, ident=13000)], limit=0, extra=options)['src'] == b''
print('PASS: IPv4 fragment capture, attribution, overlap and empty-range accounting')
PY
