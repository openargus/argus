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

def flows(data):
    for kind, _, record in records(data):
        if kind == 0x15:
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
    conf.write_text('ARGUS_GENERATE_HASH_METRICS=yes\n')
    command = [sensor, '-X', '-F', str(conf), '-P', '0', '-r', str(capture), '-w', '-']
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

    # ARGUS-520-007: Ethernet router solicitations from two different hosts.
    local = IPv6Address('fe80::1234').packed
    peer = IPv6Address('fe80::5678').packed
    routers = IPv6Address('ff02::2').packed

    def ipv6_exchange(packets, proto=58, locality='yes', direction='Bidirectional'):
        frames = bytearray(header)
        for i, (src, dst, body) in enumerate(packets):
            mac = bytes.fromhex('3333000000020200000000') + bytes([i + 1]) if dst == routers else ethernet[:12]
            frame = mac + b'\x86\xdd' + struct.pack('!IHBB', 6 << 28, len(body), proto, 255) + src + dst + body
            frames.extend(struct.pack('<4I', 1000, i * 100, len(frame), len(frame)) + frame)
        capture.write_bytes(frames)
        conf.write_text(f'ARGUS_GENERATE_LOCALITY={locality}\nARGUS_FLOW_TYPE={direction}\n'
                        f'ARGUS_INTERFACE_ADDRESS={capture},fe80::1234/64\n')
        data = subprocess.check_output(command + ['-H', '16', '-e', '99', '-S', '60', '-M', '0'], timeout=5)
        rows = list(flows(data))
        check_management(data, (len(packets), sum(54 + len(p[2]) for p in packets), len(rows)), 1)
        for fields in rows:
            flow = fields[2]
            assert (flow[1] & 0x3f, flow[2] & 0x1f, flow[3], flow[36]) == (1, 2, 11, proto)
            src, dst = flow[4:20], flow[20:36]
            # Addresses in the key are canonical; counters and locality follow
            # the direction of the first packet, including a reply seen first.
            if flow[1] & 0x40:
                src, dst = dst, src
            if locality == 'yes':
                scores = {local: 0, peer: 1, routers: 2}
                assert fields[0x6a] == struct.pack('!4B2x2B4x', 0x6a, 0, 3, 3, scores[src], scores[dst])
            else:
                assert 0x6a not in fields
            yield src, dst, flow[40:44], fields[0x10]

    one_packet = bytes.fromhex('100106020001003e')
    for proto, first, second in [(17, '2ee0232800089e1c', '2ee02328000859d8'),
                                 (58, '85006b0300000000', '850026bf00000000')]:
        for enabled in ('no', 'yes'):
            packets = [(local, routers, bytes.fromhex(first)), (peer, routers, bytes.fromhex(second))]
            rows = list(ipv6_exchange(packets, proto, enabled))
            assert len(rows) == 2 and {r[:2] for r in rows} == {(local, routers), (peer, routers)}, rows
            assert all(r[3] == one_packet for r in rows)
            if proto == 58:
                assert all(r[2] == bytes([133, 0, 0, 0]) for r in rows)
    print('PASS: ICMPv6 router solicitations and UDP controls preserve both senders with locality on and off')

    def echo(src, dst, kind, ident, seq):
        return (src, dst, struct.pack('!BBHHH', kind, 0, 0, ident, seq))

    request = echo(peer, local, 128, 0x1234, 1)
    reply = echo(local, peer, 129, 0x1234, 1)
    another = echo(peer, local, 128, 0x1234, 2)
    separate = echo(peer, local, 128, 0x5678, 1)
    echo_key = bytes.fromhex('80001234')
    assert sorted(ipv6_exchange([request, reply, another, separate])) == [
        (peer, local, echo_key, bytes([0x10, 1, 1, 2, 2, 124, 1, 62])),
        (peer, local, bytes.fromhex('80005678'), one_packet)]
    assert list(ipv6_exchange([reply, request, another])) == [
        (local, peer, echo_key, bytes([0x10, 1, 1, 2, 1, 62, 2, 124]))]
    opposite = echo(local, peer, 128, 0x1234, 1)
    assert sorted(ipv6_exchange([request, opposite])) == [
        (local, peer, echo_key, one_packet), (peer, local, echo_key, one_packet)]
    assert sorted(ipv6_exchange([request, reply], direction='Unidirectional')) == [
        (local, peer, bytes.fromhex('81001234'), one_packet), (peer, local, echo_key, one_packet)]
    print('PASS: ICMPv6 echoes retain identifiers, first-observed direction and unidirectional types')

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
