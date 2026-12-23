"""Generate a small capture, sensor config and labeled v5 stream in an empty directory."""
import ipaddress
import os
from pathlib import Path
import struct
import subprocess
import sys


root = Path(__file__).resolve().parents[3]
directory = Path(sys.argv[1]).resolve()
sensor = root / "bin/argus"
capture = directory / "locality.pcap"
config = directory / "locality.conf"
output = directory / "locality.argus"
host, neighbor, remote = "192.0.2.10", "192.0.2.77", "198.51.100.4"
host6, neighbor6 = "2001:db8:1::10", "2001:db8:1::99"
ether = bytes.fromhex("020000000002020000000001")


def address(text):
    return ipaddress.ip_address(text).packed


def packet(src, dst, sport, dport, payload=b""):
    udp = struct.pack("!4H", sport, dport, 8 + len(payload), 0) + payload
    if ":" in src:
        header = struct.pack("!IHBB", 6 << 28, len(udp), 17, 64)
        return ether + b"\x86\xdd" + header + address(src) + address(dst) + udp
    header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0)
    return ether + b"\x08\x00" + header + address(src) + address(dst) + udp


arp = ether + bytes.fromhex("08060001080006040001") + ether[6:] + address(host) + bytes(6) + address(neighbor)
reply = ether + bytes.fromhex("08060001080006040002") + ether[6:] + address(remote) + ether[:6] + address(host)
with capture.open("xb") as f:
    f.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for i, frame in enumerate([packet(host, neighbor, 1400, 2400), packet(neighbor, host, 2400, 1400),
                               packet(remote, host, 1500, 2500), packet(neighbor6, host6, 1600, 2600),
                               arp, reply, ether + b"\x88\xb5" + bytes(46)]):
        f.write(struct.pack("<IIII", 100 + i, 0, len(frame), len(frame)) + frame)


def run(*args, check=True):
    return subprocess.run([sensor, "-X", *args, "-H", "16", "-S", "1", "-P", "0",
                           "-r", capture, "-w", "-"], capture_output=True, timeout=10, check=check)


def records(data):
    offset = 0
    while offset < len(data):
        kind, cause, words = struct.unpack_from("!BBH", data, offset)
        end = offset + 4 * words
        assert offset < end <= len(data)
        if kind >> 4 in (1, 3):
            dsrs = {}
            i = offset + 4
            while i < end:
                key, subtype, qual, size = data[i:i+4]
                if key & 0x80:
                    size = 1
                elif subtype & 0x80:
                    size += qual << 8
                assert size and i + size * 4 <= end
                dsrs[key] = data[i:i + size * 4]
                i += size * 4
            yield dsrs
        offset = end


def check(data, mapped):
    seen = set()
    scores = {host: 0, neighbor: 1, host6: 0, neighbor6: 1} if mapped else {}
    for dsrs in records(data):
        flow = dsrs[2]
        family = flow[2] & 31
        if family == 4:  # IPv4 ARP
            src, dst = flow[12:16], flow[16:20]
            if not flow[1] & 0x40:
                assert flow[3] == 7 and flow[20:28] == ether[6:] + bytes(2)
        elif family in (1, 2):
            width = 4 if family == 1 else 16
            src, dst = flow[4:4+width], flow[4+width:4+2*width]
        else:
            assert 0x6a not in dsrs
            seen.add("non-IP")
            continue
        if flow[1] & 0x40:
            src, dst = dst, src
        src, dst = str(ipaddress.ip_address(src)), str(ipaddress.ip_address(dst))
        sloc, dloc = scores.get(src, 2), scores.get(dst, 2)
        assert dsrs[0x6a] == struct.pack("!BBBBHBBHH", 0x6a, 0, 3, 3, 0, sloc, dloc, 0, 0), (src, dst, dsrs)
        seen.add((family, src, dst))
    assert {(1, host, neighbor), (1, remote, host), (2, neighbor6, host6),
            (4, host, neighbor), (4, remote, host), "non-IP"} <= seen, seen


enable = "ARGUS_GENERATE_LOCALITY=yes\n"
config.write_text(enable)
check(run("-F", config).stdout, False)
config.write_text(enable + "ARGUS_GENERATE_START_RECORDS=yes\n" +
                  "".join(f"ARGUS_INTERFACE_ADDRESS={capture},{cidr}\n" for cidr in
                          (host + "/24", "192.0.2.200/24", host6 + "/64")))
output.write_bytes(run("-F", config).stdout)
check(output.read_bytes(), True)
for options in [(), ("-F", config, "-X")]:
    rows = list(records(run(*options).stdout))
    assert rows and all(0x6a not in row for row in rows)
enable_only = directory / "enable.conf"
enable_only.write_text(enable)
check(run("-F", config, "-X", "-F", enable_only).stdout, False)
invalid = directory / "invalid.conf"
for value in ("en0,192.0.2.10/33", "en0,::1/-1", "en0,::1/64junk", "en0,garbage/0", ",::1/128"):
    invalid.write_text(f"ARGUS_INTERFACE_ADDRESS={value}\n")
    assert run("-F", invalid, check=False).returncode != 0
print("PASS: v5 locality, both directions and families, IPv4 ARP, non-IP, missing assignments and -X")

# Linux cooked capture: two port pairs share one IPv6 address pair, and a
# third endpoint must have its own matrix key even with the same ports.
matrix_capture = directory / "matrix6.pcap"
other6 = "2001:db8:2::99"
with matrix_capture.open("xb") as f:
    f.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 113))
    for tick, (src, dst, sport, dport) in enumerate([
        (neighbor6, host6, 1600, 2600), (host6, neighbor6, 2600, 1600),
        (neighbor6, host6, 1700, 2700), (host6, other6, 2600, 1600),
    ]):
        frame = packet(src, dst, sport, dport, bytes(16))
        cooked = struct.pack("!HHH8sH", 0, 1, 6, ether[6:], 0x86dd) + frame[14:]
        f.write(struct.pack("<4I", 100, tick, len(cooked), len(cooked)) + cooked)

for direction in ("Bidirectional", "Unidirectional"):
    rc = directory / f"matrix6-{direction}.conf"
    rc.write_text(enable + f"ARGUS_FLOW_TYPE={direction}\nARGUS_FLOW_KEY=LAYER_3_MATRIX\n"
                  f"ARGUS_INTERFACE_ADDRESS={matrix_capture},{host6}/64\n")
    stream = directory / f"matrix6-{direction}.argus"
    subprocess.run([sensor, "-X", "-F", rc, "-H", "16", "-P", "0", "-r", matrix_capture,
                    "-w", stream], check=True, timeout=10)
    # (sloc, dloc, spkts, dpkts), in reported direction.
    expected = {(neighbor6, host6): (1, 0, 2, 1), (host6, other6): (0, 2, 1, 0)}
    if direction == "Unidirectional":
        expected[neighbor6, host6] = (1, 0, 2, 0)
        expected[host6, neighbor6] = (0, 1, 1, 0)
    for dsrs in records(stream.read_bytes()):
        flow = dsrs[2]
        assert (flow[1] & 63, flow[2] & 31, flow[3]) == (3, 2, 9)
        src, dst = (str(ipaddress.ip_address(flow[i:i+16])) for i in (4, 20))
        if flow[1] & 0x40:
            src, dst = dst, src
        metric = dsrs[0x10]
        if metric[2] == 1:  # both directions, byte counters
            spkts, dpkts = metric[4], metric[6]
        else:
            assert metric[2] == 6  # source only, short counters
            spkts, dpkts = struct.unpack_from("!H", metric, 4)[0], 0
        sloc, dloc = dsrs[0x6a][6:8]
        assert (src, dst) in expected, (src, dst, direction)
        assert (sloc, dloc, spkts, dpkts) == expected.pop((src, dst))
    assert not expected, expected
print("PASS: IPv6 matrix addresses, grouping, direction and locality on Linux cooked input")

# Each imported inner flow uses the input's explicit assignment. Its exporter
# address and the addresses of the enclosing UDP packet are unrelated.
inner = packet(host, neighbor, 1400, 2400)
sample = struct.pack("!4I", 1, len(inner), 0, len(inner)) + inner
sample += bytes(-len(sample) % 4)
body = struct.pack("!10I", 1, 0, 1, 1, 0, 0, 0, 1, 1, len(inner) + 16) + sample
sflow = struct.pack("!7I", 5, 1, 0xcb007101, 7, 1, 1000, 1) + struct.pack("!II", 1, len(body)) + body
netflow = struct.pack("!HHIIIIBBH", 5, 1, 1000, 100, 0, 1, 0, 0, 0)
netflow += struct.pack("!4s4sIHHIIIIHHBBBBHHBBH", address(host), address(neighbor),
                       0, 1, 2, 1, 60, 100, 200, 1400, 2400, 0, 0, 17, 0, 0, 0, 24, 24, 0)
for mode, port, payload in [("sflow", 6343, sflow), ("cisco", 2055, netflow)]:
    path = directory / (mode + ".pcap")
    frame = packet("203.0.113.1", "203.0.113.2", port, port, payload)
    path.write_bytes(capture.read_bytes()[:24] + struct.pack("<4I", 100, 0, len(frame), len(frame)) + frame)
    for assigned in (False, True):
        rc = directory / (mode + ".conf")
        rc.write_text(enable + (f"ARGUS_INTERFACE_ADDRESS={path},{host}/24\n" if assigned else ""))
        data = subprocess.check_output([sensor, "-X", "-F", rc, "-H", "16", "-P", "0",
                                        "-r", f"{mode}:{path}", "-w", "-"], timeout=10)
        inner_records = [r for r in records(data) if r[2][4:12] == address(host) + address(neighbor)]
        assert inner_records, mode
        for r in inner_records:
            expect = (0, 1) if assigned else (2, 2)
            if r[2][1] & 0x40:
                expect = expect[::-1]
            assert tuple(r[0x6a][6:8]) == expect, (mode, r)
print("PASS: sampled sFlow and imported NetFlow use only explicit input assignments")

# Clients are a separate distribution; enable the interop check with explicit binaries.
if os.environ.get("RA_BIN") and os.environ.get("RALABEL_BIN"):
    locality = directory / "ralocality.conf"
    locality.write_text("RALABEL_LOCALITY_OVERWRITE=no\n192.0.2.0/24 90\n198.51.100.0/24 60\n")
    labeler = directory / "ralabel.conf"
    labeler.write_text(f'RALABEL_LOCALITY=yes\nRALABEL_LOCALITY_FILE="{locality}"\n')
    reader = directory / "rarc"
    reader.write_text("RA_RECORD_CORRECTION=no\n")
    forwarded = directory / "forwarded.argus"
    subprocess.run([os.environ["RALABEL_BIN"], "-F", reader, "-f", labeler, "-r", output,
                    "-w", forwarded], check=True)
    for stream in (output, forwarded):
        text = subprocess.check_output([os.environ["RA_BIN"], "-F", reader, "-n", "-r", stream,
                                        "-c", ",", "-s", "saddr,daddr,sloc,dloc"], text=True)
        pairs = set()
        scores = {host: "0", neighbor: "1", remote: "2", host6: "0", neighbor6: "1"}
        for row in text.splitlines():
            src, dst, sloc, dloc = row.split(",")
            if src in scores:
                assert (sloc, dloc) == (scores[src], scores[dst]), (stream, row)
                pairs.add(frozenset((src, dst)))
        assert pairs == {frozenset((host, neighbor)), frozenset((remote, host)),
                         frozenset((host6, neighbor6))}, pairs
        arp_rows = subprocess.check_output([os.environ["RA_BIN"], "-F", reader, "-n", "-r", stream,
                                            "-c", ",", "-s", "saddr,daddr,sloc,dloc", "--", "arp"], text=True)
        assert f"{host},{neighbor},0,1" in arp_rows, arp_rows
    print("PASS: ra numeric locality and ralabel fill-if-empty round trip")
