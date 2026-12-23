#!/bin/sh
# Exercise the final reporting batches and the separate follow-mode reader.
set -eu
cd "$(dirname "$0")/../.."
if [ -z "${ARGUS_BIN:-}" ]; then
    . security-review/regression-tests/lib.sh
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-drain.XXXXXX")
    trap 'rm -rf "$tmp"' EXIT
    run_sensor_fixture output_drain "$tmp"
fi
python3 - <<'PY'
from ipaddress import IPv6Address
import os
from pathlib import Path
import resource
import select
import signal
import struct
import subprocess
import tempfile

sensor = os.environ.get('ARGUS_BIN', 'bin/argus')
header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
ethernet = bytes.fromhex('0200000000020200000000010800')
ip = bytes.fromhex('4500001c0001000040110000c0000201c6336402')

def packet(index, second=1000):
    frame = ethernet + ip + struct.pack('!4H', 12000 + index, 9000, 8, 0)
    return struct.pack('<4I', second, index, len(frame), len(frame)) + frame

def records(data):
    offset = 0
    while offset < len(data):
        kind, cause, words = struct.unpack_from('!BBH', data, offset)
        end = offset + 4 * words
        assert offset < end <= len(data)
        yield kind, cause, data[offset:end]
        offset = end

def flows(data, record_type=0x15):
    for kind, _, record in records(data):
        if kind == record_type:
            fields = {}
            pos = 4
            while pos < len(record):
                dsr, subtype, qual, length = struct.unpack_from('!4B', record, pos)
                following = pos + 4 * length
                assert pos < following <= len(record)
                fields[dsr] = record[pos:following]
                pos = following
            yield fields

def check_udp(data, count, buckets, concurrent=False):
    ports = []
    for fields in flows(data):
        ports.append(struct.unpack_from('!H', fields[2], 14)[0])
        assert struct.unpack_from('!HH', fields[0x10], 4) == (1, 42)
        value, index = struct.unpack_from('!II', fields[7], 4)
        assert index == value % (buckets - 1)
    assert len(ports) == count, (len(ports), count)
    if concurrent:
        ports.sort()
    assert ports == list(range(12000, 12000 + count)), 'missing, reordered or repeated flow'
    check_management(data, (count, 42 * count, count), 1)

def check_management(data, expected, linktype):
    # Management records contain interval deltas. Include a source's outstanding
    # counters even if its capture thread exits before the first status report.
    packets = octets = created = stops = 0
    for kind, cause, record in records(data):
        assert not stops, 'record after STOP'
        if kind == 0x85 and cause in (0x20, 0x30):
            assert len(record) == 128
            pkts, size = struct.unpack_from('!QQ', record, 48)
            if struct.unpack_from('!I', record, 64)[0]:
                assert record[42] == linktype, (record[42], linktype)
            assert struct.unpack_from('!I', record, 80)[0] == 0, 'unexpected capture drops'
            packets += pkts
            octets += size
            created += struct.unpack_from('!I', record, 76)[0]
            stops += cause == 0x30
    assert stops == 1
    assert (packets, octets, created) == expected, (packets, octets, created)

with tempfile.TemporaryDirectory() as tmp:
    conf = Path(tmp) / 'argus.conf'
    capture = Path(tmp) / 'input.pcap'

    # ARGUS-520-009: GCC -O2 used to emit the original Transport length
    # before the interface and sequence words were added to the record.
    capture.write_bytes(header + packet(1))
    conf.write_text('ARGUS_GENERATE_CREATION_TIME=yes\n')
    # Replay by basename so the four-byte interface ID is always "icap"
    # (from input.pcap), independent of the temporary directory.
    executable = os.path.abspath(sensor) if os.path.dirname(sensor) else sensor
    args = [executable, '-X', '-F', conf.name, '-P', '0', '-r', capture.name, '-w', '-', '-H', '16']
    for monitor, subtype, qual, srcid in [
            ('99', 3, 0x30, struct.pack('!I', 99)),
            ('99/ctl0', 0x13, 0x30, struct.pack('!I', 99)),
            ('2001:db8::10', 3, 0x12, IPv6Address('2001:db8::10').packed)]:
        data = subprocess.check_output(args + ['-e', monitor], cwd=tmp, timeout=5)
        record, = (r for k, _, r in records(data) if k == 0x15)
        words = 3 + len(srcid) // 4
        assert record[4:8] == bytes([1, subtype, qual, words]), (monitor, record[4:8].hex())
        assert record[4 + 4 * words] == 2, 'Flow must immediately follow Transport'
        fields, = flows(data)
        assert fields[1][4:] == srcid + b'icap' + struct.pack('!I', 1), (monitor, fields[1].hex())
        assert fields[2] == bytes.fromhex('02010105c0000201c633640211002ee123280000')
        fraction = {0x18: 1, 0x19: 1000}[fields[3][2]]
        assert fields[3][4:] == fields[0x52][4:] == struct.pack('!II', 1000, fraction)
        assert fields[0x10][4:] == struct.pack('!HH', 1, 42)
        check_management(data, (1, 42, 1), 1)
    print('PASS: Transport length, monitor ID, interface, sequence and following v5 fields')

    command = [sensor, '-X', '-F', str(conf), '-P', '0', '-r', str(capture), '-w', '-']
    conf.write_text('ARGUS_GENERATE_HASH_METRICS=yes\n')
    count = 2 * 4096 + 17
    capture.write_bytes(header + b''.join(packet(i) for i in range(count)))
    for interval, buckets, options in [('60', 16777216, []), ('0.5', 8192, ['-H', '8192'])]:
        # Check the unbatched pipe and regular-file paths with identical input.
        args = command + ['-S', interval] + options
        stream = subprocess.check_output(args, timeout=15)
        check_udp(stream, count, buckets)
        path = Path(tmp) / f'{interval}.argus'
        args[args.index('-w') + 1] = str(path)
        subprocess.run(args, check=True, timeout=15)
        saved = path.read_bytes()
        check_udp(saved, count, buckets)
        assert [r for k, _, r in records(stream) if k == 0x15] == [
            r for k, _, r in records(saved) if k == 0x15], 'pipe and file flow records differ'
    print('PASS: all 8209 pending flows reported once in order, with default and explicit hash indices')

    # A partial batch followed by EFBIG must fail the replay without retrying
    # the prefix or terminating the process before the pipe drains.
    def limit_output():
        if hasattr(signal, 'SIGXFSZ'):
            signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
        resource.setrlimit(resource.RLIMIT_FSIZE, (8193, 8193))

    limited = Path(tmp) / 'limited.argus'
    result = subprocess.run(command + ['-H', '8192', '-w', str(limited)],
                            capture_output=True, preexec_fn=limit_output, timeout=15)
    assert result.returncode == 1, (result.returncode, result.stderr)
    check_udp(result.stdout, count, 8192)
    assert limited.read_bytes() == result.stdout[:8193], 'partial output differs from the pipe prefix'
    print('PASS: file-size limit reports failure and the healthy pipe drains through STOP')

    paths = []
    count = 0
    for n, size in enumerate((1, 2, 1, 3, 4097, 1, 1, 2)):
        path = Path(tmp) / f'source{n}.pcap'
        path.write_bytes(header + b''.join(packet(i) for i in range(count, count + size)))
        count += size
        paths.append(str(path))
    for interval in ('0', '60'):
        result = subprocess.run([sensor, '-X', '-F', str(conf), '-P', '0', '-H', '8192',
                                 '-M', interval, '-r', *paths, '-w', '-'],
                                stdout=subprocess.PIPE, check=True, timeout=15)
        check_udp(result.stdout, count, 8192, concurrent=True)
    print('PASS: eight input files preserve individual flows, management totals and a single final STOP')

    # Raw ERF has no pcap handle but still contributes management deltas.
    erf = Path(tmp) / 'input.erf'
    frame = packet(0)[16:]
    erf.write_bytes(struct.pack('<Q', 1000 << 32) +
                    struct.pack('!BBHHH', 2, 0, 18 + len(frame), 0, len(frame)) + bytes(2) + frame)
    args = command + ['-H', '16']
    args[args.index('-r') + 1] = str(erf)
    check_udp(subprocess.check_output(args, timeout=5), 1, 16)
    print('PASS: raw ERF preserves flow and management counters')

    # DLT_IPV6 starts at the IPv6 header. Use unequal directions so that a
    # swapped counter or a spurious Ethernet header changes the result.
    neighbor = IPv6Address('2001:db8:1::99').packed
    host = IPv6Address('2001:db8:1::10').packed
    exchange = [(neighbor, host, 12000, 9000, 0x51b9, b''),
                (host, neighbor, 9000, 12000, 0xf5b9, b'reply!'),
                (neighbor, host, 12000, 9000, 0x69d7, b'test')]
    with capture.open('wb') as out:
        out.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 229))
        for i, (src, dst, sport, dport, checksum, payload) in enumerate(exchange):
            udp = struct.pack('!4H', sport, dport, 8 + len(payload), checksum) + payload
            frame = struct.pack('!IHBB', 6 << 28, len(udp), 17, 64) + src + dst + udp
            out.write(struct.pack('<4I', 1000, 100 * i, len(frame), len(frame)) + frame)
    conf.write_text('ARGUS_GENERATE_LOCALITY=yes\n'
                    f'ARGUS_INTERFACE_ADDRESS={capture},2001:db8:1::10/64\n')
    data = subprocess.check_output(command + ['-H', '16', '-M', '0', '-e', '99'], timeout=5)
    fields, = flows(data)
    flow = fields[2]
    assert (flow[1] & 0x3f, flow[2] & 0x1f, flow[36]) == (1, 2, 17)
    sport, dport = struct.unpack_from('!HH', flow, 40)
    endpoints = ((flow[4:20], sport), (flow[20:36], dport))
    if flow[1] & 0x40:  # ARGUS_REVERSE
        endpoints = endpoints[::-1]
    assert endpoints == ((neighbor, 12000), (host, 9000)), endpoints
    assert fields[0x10][4:] == bytes([2, 100, 1, 54])
    assert fields[0x6a][2] == 3 and fields[0x6a][6:8] == bytes([1, 0])
    check_management(data, (3, 154, 1), 229)
    print('PASS: raw IPv6 preserves UDP direction, locality and management totals through STOP')

    # ARGUS-520-007: two router solicitations with identical type/code must
    # remain distinct even when locality is disabled. Use UDP as a control.
    local = IPv6Address('fe80::1234').packed
    peer = IPv6Address('fe80::5678').packed
    routers = IPv6Address('ff02::2').packed
    mac = {local: ethernet[6:12], peer: ethernet[:6], routers: bytes.fromhex('333300000002')}

    def frame6(src, dst, proto, body, cooked):
        if cooked:
            link = struct.pack('!HHH8sH', 2 if dst == routers else 0, 1, 6, mac[src], 0x86dd)
        else:
            link = mac[dst] + mac[src] + b'\x86\xdd'
        return link + struct.pack('!IHBB', 6 << 28, len(body), proto, 255) + src + dst + body

    def replay6(proto, packets, locality='yes', options='', cooked=False, snaplen=None):
        linktype = 113 if cooked else 1
        frame_size = 64 if cooked else 62
        with capture.open('wb') as out:
            out.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype))
            for i, (src, dst, body) in enumerate(packets):
                frame = frame6(src, dst, proto, bytes.fromhex(body), cooked)
                assert len(frame) == frame_size
                captured = frame[:snaplen]
                out.write(struct.pack('<4I', 1000, i * 100, len(captured), frame_size) + captured)
        conf.write_text(f'ARGUS_GENERATE_LOCALITY={locality}\n'
                        f'ARGUS_INTERFACE_ADDRESS={capture},fe80::1234/64\n' + options)
        data = subprocess.check_output(command + ['-H', '16', '-S', '60', '-M', '0', '-e', '99'], timeout=5)
        rows = {}
        for fields in flows(data):
            flow = fields[2]
            assert (flow[1] & 0x3f, flow[2], flow[3], flow[36]) == (1, 2, 11, proto)
            pair = flow[4:20], flow[20:36]
            # The last word is either two ports or ICMPv6 type, code and ID.
            detail = struct.unpack_from('!HH' if proto == 17 else '!BBH', flow, 40)
            if flow[1] & 0x40:
                pair = pair[::-1]
                if proto == 17:
                    detail = detail[::-1]
            key = (*pair, detail)
            assert key not in rows, key
            if locality == 'yes':
                scores = {local: 0, peer: 1, routers: 2}
                assert fields[0x6a] == struct.pack('!4B2x2B4x', 0x6a, 0, 3, 3,
                                                   scores[pair[0]], scores[pair[1]])
            else:
                assert 0x6a not in fields
            metric = fields[0x10]
            if metric[2] == 6:  # source only, short counters
                counts = struct.unpack('!HH', metric[4:]) + (0, 0)
            else:
                assert metric[2] == 1  # both directions, byte counters
                counts = struct.unpack('!4B', metric[4:])
            rows[key] = counts
        check_management(data, (len(packets), frame_size * len(packets), len(rows)), linktype)
        return rows

    single = (1, 62, 0, 0)
    # ARGUS-520-010: SLL metrics count the IP packet only, while MARs
    # include the 16-byte cooked header. No synthetic Ethernet bytes count.
    cooked_single = (1, 48, 0, 0)
    for proto, detail, first, second in [(17, (12000, 9000), '2ee0232800089e1c', '2ee02328000859d8'),
                                         (58, (133, 0, 0), '85006b0300000000', '850026bf00000000')]:
        packets = [(local, routers, first), (peer, routers, second)]
        for enabled in ('no', 'yes'):
            rows = replay6(proto, packets, enabled)
            assert rows == {(src, routers, detail): single for src in (local, peer)}, (proto, enabled, rows)
        rows = replay6(proto, packets, cooked=True)
        assert rows == {(src, routers, detail): cooked_single for src in (local, peer)}, (proto, rows)

    # Interleave two IDs on the same endpoints. The second request for
    # 0x1234 changes sequence number but stays in the original flow.
    request = (peer, local, '800007da12340001')
    reply = (local, peer, '810006da12340001')
    again = (peer, local, '800007d912340002')
    other = (peer, local, '8000c39556780001')
    other_reply = (local, peer, '8100c29556780001')
    echo = (128, 0, 0x1234)
    for enabled in ('no', 'yes'):
        rows = replay6(58, [request, other, reply, again], enabled)
        assert rows == {(peer, local, echo): (2, 124, 1, 62),
                        (peer, local, (128, 0, 0x5678)): single}, rows
    # First observation determines report direction independently for each ID.
    assert replay6(58, [request, other_reply, reply, other, again]) == {
        (peer, local, echo): (2, 124, 1, 62),
        (local, peer, (128, 0, 0x5678)): (1, 62, 1, 62)}
    assert replay6(58, [reply, request, again]) == {
        (local, peer, echo): (1, 62, 2, 124)}
    opposite = (local, peer, request[2])
    assert replay6(58, [request, opposite]) == {
        (peer, local, echo): single, (local, peer, echo): single}
    assert replay6(58, [request, reply], options='ARGUS_FLOW_TYPE=Unidirectional\n') == {
        (peer, local, echo): single, (local, peer, (129, 0, 0x1234)): single}
    print('PASS: ICMPv6 solicitation identity, UDP control, echo IDs and direction, locality and final STOP')

    assert replay6(58, [request, other, reply, again], cooked=True) == {
        (peer, local, echo): (2, 96, 1, 48),
        (peer, local, (128, 0, 0x5678)): cooked_single}
    assert replay6(58, [reply, request, again], cooked=True) == {
        (local, peer, echo): (1, 48, 2, 96)}
    # One missing echo byte prevents classification. MARs still count the wire length.
    assert replay6(58, [request], cooked=True, snaplen=63) == {}
    assert replay6(58, [request], cooked=True, snaplen=64) == {(peer, local, echo): cooked_single}
    print('PASS: Linux cooked IPv6 UDP, solicitations and echoes preserve payload and capture totals')

    # ARGUS-520-011: match protocols within one packet and save the original
    # link header, even when the modeler parses a synthetic Ethernet frame.
    dump = Path(tmp) / 'saved.pcap.input.pcap'
    args = [executable, '-X', '-F', conf.name, '-P', '0', '-H', '16', '-e', '99',
            '-r', capture.name, '-w', '-']

    def check_dump(linktype, frames, control):
        def packet_records(filtered=False, scale=1):
            return b''.join(struct.pack('=4I', 1000, i * 100 * scale, len(f), len(f)) + f
                            for i, f in enumerate(frames) if not filtered or f != control)

        capture.write_bytes(struct.pack('=IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype)
                            + packet_records())
        reports = []
        for filtered in (False, True):
            conf.write_text('ARGUS_PACKET_CAPTURE_FILE=saved.pcap\n' +
                            ('ARGUS_PACKET_CAPTURE_ON_PROTO=udp\n' if filtered else ''))
            data = subprocess.check_output(args, cwd=tmp, timeout=5)
            check_management(data, (len(frames), sum(map(len, frames)), len(frames)), linktype)
            reports.append([r for k, _, r in records(data) if k == 0x15])
            assert len(reports[-1]) == len(frames)
            case = (linktype, filtered, [len(f) for f in frames])
            if not packet_records(filtered):
                assert not dump.exists(), ('unexpected dump for ICMPv6 alone', case)
                continue
            assert dump.exists(), ('missing dump', case)
            raw = dump.read_bytes()
            dump.unlink()
            magic, saved_link = struct.unpack_from('=I16xI', raw)
            assert saved_link == linktype
            scale = {0xa1b2c3d4: 1, 0xa1b23c4d: 1000}[magic]
            assert raw[24:] == packet_records(filtered, scale), ('wrong dump bytes or order', case)
        assert reports[0] == reports[1], 'dump filter changed flow records'

    for linktype in (1, 113):
        cooked = linktype == 113
        link = struct.pack('!HHH8sH', 0, 1, 6, mac[local], 0x0800) if cooked else ethernet
        udp4 = link + ip[:12] + bytes.fromhex('c000020ac000024d2ee0232800080000')
        udp = bytes.fromhex('2ee0232800089e1c')
        udp6 = frame6(local, routers, 17, udp, cooked)
        solicitation = frame6(local, routers, 58, bytes.fromhex('85006b0300000000'), cooked)
        # Destination Options followed by UDP.
        options6 = frame6(local, routers, 60, bytes([17]) + bytes(7) + udp, cooked)
        mixed = [udp4, udp6, solicitation]
        for frames in ([udp4], [udp6], [solicitation], mixed, mixed[::-1], [options6, solicitation]):
            check_dump(linktype, frames, solicitation)
        if not cooked:
            # PPP serial and Cisco HDLC advance the parser beyond the link header.
            for dlt, prefix in [(50, 'ff030057'), (104, '0f0086dd')]:
                frames = [bytes.fromhex(prefix) + f[14:] for f in (udp6, solicitation)]
                check_dump(dlt, frames, frames[1])
    print('PASS: UDP dumps preserve IPv4/IPv6 frame bytes, order, flow records and final STOP')

    # NetFlow v9 fields 178/179 give type/code. Field 11 (L4_DST_PORT)
    # overlaps the captured echo ID slot, but has no echo ID semantics.
    template = [(1, 4), (2, 4), (4, 1), (27, 16), (28, 16),
                (7, 2), (11, 2), (178, 1), (179, 1), (5, 1)]
    definitions = b''.join(struct.pack('!HH', *entry) for entry in template)
    exports = [(133, routers), (128, local)]
    rows = b''.join(struct.pack('!IIB16s16sHHBBB', 62, 1, 58, peer, dst, 0, typ << 8, typ, 0, 0)
                    for typ, dst in exports)
    v9 = struct.pack('!HHIIII', 9, 1 + len(exports), 1000, 1700000000, 1, 100)
    v9 += struct.pack('!4H', 0, 8 + len(definitions), 256, len(template)) + definitions
    v9 += struct.pack('!HH', 256, 4 + len(rows)) + rows
    udp = struct.pack('!4H', 2055, 2055, 8 + len(v9), 0) + v9
    frame = ethernet + ip[:2] + struct.pack('!H', len(ip) + len(udp)) + ip[4:] + udp
    capture.write_bytes(header + struct.pack('<4I', 1700000000, 0, len(frame), len(frame)) + frame)
    conf.write_text('')
    args = command + ['-H', '16', '-M', '0', '-e', '99']
    args[args.index('-r') + 1] = 'cisco:' + str(capture)
    data = subprocess.check_output(args, timeout=5)
    imported = [fields[2] for fields in flows(data, 0x35)]
    # Preserve the RC's native-order destination port on imported records.
    expected = [bytes.fromhex('0201020b') + peer + dst + struct.pack('!IBB', 58 << 24, typ, 0)
                + struct.pack('=H', typ << 8) for typ, dst in exports]
    assert imported == expected, [flow.hex() for flow in imported]
    check_management(data, (1, len(frame), 1), 1)
    print('PASS: NetFlow v9 ICMPv6 imports preserve destination-port bytes for solicitation and echo')

    # A single dispatch delivers two packets and encounters a partial third.
    # Wait for both reports before finishing the third and appending a fourth.
    conf.write_text('ARGUS_GENERATE_HASH_METRICS=yes\nARGUS_PCAP_DISPATCH_NUM=16\n')
    third = packet(2, 1002)
    capture.write_bytes(header + packet(0) + packet(1, 1001) + third[:-8])
    with subprocess.Popen(command + ['-H', '16', '-f', '-N', '4', '-S', '0'],
                          stdout=subprocess.PIPE) as proc:
        try:
            data = bytearray()
            reports = 0
            while reports < 2:
                assert select.select([proc.stdout], [], [], 5)[0], 'no report before append'
                chunk = os.read(proc.stdout.fileno(), 4096)
                assert chunk, 'follow mode exited before append'
                data.extend(chunk)
                offset = reports = 0
                while offset + 4 <= len(data):
                    kind, _, words = struct.unpack_from('!BBH', data, offset)
                    assert words
                    offset += 4 * words
                    if kind == 0x15 and offset <= len(data):
                        reports += 1
            with capture.open('ab') as out:
                out.write(third[-8:] + packet(3, 1003) + packet(4, 1004))
            data.extend(proc.communicate(timeout=5)[0])
            assert proc.returncode == 0
            check_udp(data, 4, 16)
        finally:
            if proc.poll() is None:
                proc.kill()
    print('PASS: -f resumes a growing capture without skipping or repeating packets')

    # Two UDP tuples between the same endpoints, each with a reverse packet.
    # An explicit classic base keeps both tuples; matrix bases group ports.
    def keyed_flows(key, encapsulation, second_encapsulation=None, reset=False):
        conf.write_text(f'ARGUS_FLOW_KEY={key}\n' if key else '')
        frames = bytearray(header)
        for tick, (port, reverse) in enumerate(((12000, False), (12000, True),
                                                (12001, False), (12001, True))):
            mac = ethernet[6:12] + ethernet[:6] if reverse else ethernet[:12]
            addresses = ip[16:] + ip[12:16] if reverse else ip[12:]
            ports = (9000, port) if reverse else (port, 9000)
            encap = second_encapsulation if port == 12001 and second_encapsulation else encapsulation
            frame = mac + bytes.fromhex(encap) + ip[:12] + addresses + struct.pack('!4H', *ports, 8, 0)
            frames.extend(struct.pack('<4I', 1000, tick, len(frame), len(frame)) + frame)
        capture.write_bytes(frames)
        args = command.copy()
        if reset:
            args.insert(args.index('-F') + 2, '-X')
        data = subprocess.check_output(args + ['-H', '16'], timeout=5)
        return [(fields[2], fields[0x10][4:]) for fields in flows(data)]

    classic = keyed_flows('CLASSIC_5_TUPLE', '0800')
    assert keyed_flows(None, '0800') == classic
    assert keyed_flows('LAYER_3_MATRIX', '0800', reset=True) == classic
    for key, encap in [('VLAN', '810000070800'), ('LAYER_2', '0800'),
                       ('VLAN+LAYER_2', '810000070800'), ('LOCAL_MPLS', '884700007140'),
                       ('COMPLETE_MPLS', '884700007140')]:
        observed = keyed_flows('CLASSIC_5_TUPLE+' + key, encap)
        assert observed == keyed_flows(f'"{key.lower()}  +  classic_5_tuple" // key', encap), key
        assert sorted(struct.unpack_from('!H', flow, 14)[0] for flow, _ in observed) == [12000, 12001], key
        size = 40 + len(bytes.fromhex(encap))
        assert all(metric == bytes([1, size, 1, size]) for _, metric in observed), key
    for key in ('LAYER_2_MATRIX', 'LAYER_3_MATRIX'):
        (_, metric), = keyed_flows(key, '0800')
        assert metric == bytes([2, 84, 2, 84]), key
        (_, metric), = keyed_flows('VLAN+' + key, '810000070800')
        assert metric == bytes([2, 92, 2, 92]), key
        # Moving the second conversation to another VLAN must split the matrix.
        split = keyed_flows(key + '+VLAN', '810000070800', '810000080800')
        assert [metric for _, metric in split] == [bytes([1, 46, 1, 46])] * 2, key
    replacement = 'LAYER_3_MATRIX\nARGUS_FLOW_KEY=VLAN\tCLASSIC_5_TUPLE'
    assert keyed_flows(replacement, '810000070800') == keyed_flows('CLASSIC_5_TUPLE+VLAN', '810000070800')
    print('PASS: explicit classic and matrix keys preserve grouping regardless of term order')

    # Exercise both sizes of the private flow allocation and the v5 Behavior DSR.
    with capture.open('wb') as out:
        out.write(header)
        for i in range(60):
            client = i % 2 == 0
            sport, dport = (12000, 8080) if client else (8080, 12000)
            addresses = ip[12:] if client else ip[16:] + ip[12:16]
            seq, ack = 1 + (i // 2) * 48, 1 + ((i + 1) // 2) * 48
            tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 80, 0x18, 8192, 0, 0)
            frame = ethernet + bytes.fromhex('450000580001000040060000') + addresses + tcp + bytes(48)
            out.write(struct.pack('<4I', 1000 + i // 20, 50000 * (i % 20), len(frame), len(frame)) + frame)
    for subtype, mode in enumerate(('no', 'tcp', 'ssh')):
        conf.write_text(f'ARGUS_KEYSTROKE={mode}\n')
        result = subprocess.run(command + ['-H', '16'], stdout=subprocess.PIPE, check=True, timeout=5)
        fields, = flows(result.stdout)
        if subtype:
            assert fields[0x54] == struct.pack('!4BII', 0x54, subtype, 0, 3, 19, 0)
        else:
            assert 0x54 not in fields
    print('PASS: optional TCP history preserves the configured Behavior DSR')
PY
