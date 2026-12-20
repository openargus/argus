#!/bin/sh
# Check playback speed separately from capture timestamps in the output records.
set -eu
cd "$(dirname "$0")/../.."
python3 - <<'PY'
import os
import struct
import subprocess
import time

sensor = os.environ.get('ARGUS_BIN', 'bin/argus')
command = [sensor, '-X', '-H', '16', '-P', '0', '-S', '60', '-r', '-', '-w', '-']
ethernet = bytes.fromhex('0200000000020200000000010800')
ip = bytes.fromhex('4500001c0001000040110000c0000201c6336402')
udp = struct.pack('!4H', 10001, 10002, 8, 0)

def timestamp(offset, scale=1):
    sec, usec = divmod(999500 + offset, 1000000)
    return 1000 + sec, usec * scale

def pcap(offsets, raw=False):
    packet = (b'' if raw else ethernet) + ip + udp
    capture = bytearray(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101 if raw else 1))
    for offset in offsets:
        capture += struct.pack('<4I', *timestamp(offset), len(packet), len(packet)) + packet
    return capture

def replay(offsets, speed=None, raw=False):
    args = command if speed is None else command + ['-T', str(speed)]
    start = time.monotonic()
    result = subprocess.run(args, input=pcap(offsets, raw), stdout=subprocess.PIPE,
                            check=True, timeout=3)
    elapsed = time.monotonic() - start
    assert ip[12:] + bytes((17, 0)) + udp[:4] in result.stdout, 'missing UDP flow'
    # Check the absolute Time DSR range across a seconds boundary, in either build.
    assert any(struct.pack('!4B4I', 3, 2, qual, 5, *timestamp(offsets[0], scale),
                           *timestamp(offsets[-1], scale)) in result.stdout
               for qual, scale in ((0x18, 1), (0x19, 1000))), 'changed capture timestamps'
    return elapsed

# The original nanosecond build waited nearly a second per millisecond gap.
offsets = range(0, 6000, 1000)
baseline = replay(offsets)
short = replay(offsets, 1)
assert short < baseline + 1, (baseline, short)
# Include a gap larger than INT_MAX nanoseconds and a fractional speed.
fast = replay([0, 3200000], 4)
slow = replay([0, 500000], 0.5, raw=True)
assert 0.75 <= fast < baseline + 1.6 and 0.95 <= slow < baseline + 1.8, (baseline, fast, slow)
print(f'PASS: unpaced {baseline:.3f}s, 5 ms {short:.3f}s, 4x {fast:.3f}s, 0.5x raw IP {slow:.3f}s')

# SIGTERM during a long wait should not have to wait for the next packet.
with subprocess.Popen(command + ['-T', '1'], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
    try:
        proc.communicate(input=pcap([0, 60000000]), timeout=1)
        raise AssertionError('replay exited before SIGTERM')
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise
        assert proc.returncode == 0, proc.returncode
print('PASS: SIGTERM interrupted a 60-second playback gap')
PY
