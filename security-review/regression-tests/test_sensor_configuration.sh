#!/bin/sh
# F-2, F-3, F-5, F-32, F-33 and CodeQL #12/#20: helpers and sensor output.
set -eu
cd "$(dirname "$0")/../.."
. security-review/regression-tests/lib.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-config.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
run_sensor_fixture sensor_configuration "$tmp"

python3 - <<'PY'
from itertools import combinations, product
from pathlib import Path
import struct
import subprocess
import tempfile

def run(config, *args):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'argus.conf'
        path.write_text(config + '\n')
        return subprocess.run(
            ['bin/argus', '-X', '-F', str(path), '-H', '16', '-P', '0', '-M', '0',
             *args, '-r', 'security-review/regression-tests/fixtures/lsp-ping-timestamp.pcap',
             '-w', '-'], capture_output=True, timeout=5)

def reject_key(value):
    p = run(f'# flow model\nARGUS_FLOW_KEY={value}')
    assert p.returncode == 1 and not p.stdout, (value, p.returncode, p.stderr)
    assert b'argus.conf:2: ARGUS_FLOW_KEY' in p.stderr, (value, p.stderr)

# Check all subsets against the supported combinations, including the empty set.
bases = ('CLASSIC_5_TUPLE', 'LAYER_2_MATRIX', 'LAYER_3_MATRIX')
terms = bases + ('VLAN', 'LAYER_2', 'LOCAL_MPLS', 'COMPLETE_MPLS')
allowed = set()
for base in bases:
    layer2 = ('',) if base == 'LAYER_2_MATRIX' else ('', 'LAYER_2')
    for modifiers in product(('', 'VLAN'), layer2, ('', 'LOCAL_MPLS', 'COMPLETE_MPLS')):
        allowed.add((base,) + tuple(filter(None, modifiers)))
for count in range(len(terms) + 1):
    for parts in combinations(terms, count):
        value = '+'.join(parts)
        if parts in allowed:
            p = run(f'ARGUS_FLOW_KEY={value}')
            assert p.returncode == 0 and p.stdout, (value, p.stderr)
        else:
            reject_key(value)

for value in ('""', '"  "', '+CLASSIC_5_TUPLE', 'CLASSIC_5_TUPLE+',
              'CLASSIC_5_TUPLE++VLAN', 'CLASSIC_5_TUPLE + + VLAN',
              'CLASSIC_5_TUPL', 'LAYER_3_MATRIX_OTHER', 'CLASSIC_5_TUPLE+VLANx',
              'CLASSIC_5_TUPLE+LOCAL_MPLSX', 'CLASSIC_5_TUPLE+UNKNOWN',
              'CLASSIC_5_TUPLE+classic_5_tuple', 'VLAN+LAYER_3_MATRIX+vlan',
              '"CLASSIC_5_TUPLE"+VLAN', 'VLAN+LAYER_2+LAYER_2_MATRIX'):
    reject_key(value)
print('PASS: explicit flow keys require one compatible base and complete, distinct terms')

for proto in ('IP', 'TCP', 'ICMP', 'IGMP', 'FRAG', 'ARP', 'OTHER'):
    name = f'ARGUS_{proto}_TIMEOUT'
    p = run(f'{name}=65534')
    assert p.returncode == 0, (name, p.stderr)
    p = run(f'{name}=65535')
    assert p.returncode == 1 and name.encode() in p.stderr and not p.stdout, (name, p.stderr)
print('PASS: ordinary protocol timeouts accept 65534 and reject 65535')

for value in ('0x10junk', '08', '999999999999999999999'):
    p = run(f'ARGUS_INTERFACE_SCAN_INTERVAL={value}')
    assert p.returncode == 1 and b'ARGUS_INTERFACE_SCAN_INTERVAL' in p.stderr and not p.stdout, p.stderr
print('PASS: malformed and overflowing interface scan intervals are rejected')

for value in (-1, 65534):
    p = run(f'ARGUS_TCP_FALLOW_TIMEOUT={value}')
    assert p.returncode == 1 and not p.stdout, p.stderr
    assert f'value {value} out of range [0, 65533]'.encode() in p.stderr, p.stderr
p = run('ARGUS_MONITOR_ID=`badcommand`')
assert p.returncode == 1 and not p.stdout, p.stderr
assert b'argus.conf) unsupported command `badcommand` line 1' in p.stderr, p.stderr
print('PASS: invalid fallow timeouts and unsupported monitor commands report configuration errors')

p = run('ARGUS_MONITOR_ID=`hostname`')
assert p.returncode == 0, p.stderr
name = subprocess.check_output(['hostname']).rstrip(b'\n')
if name.endswith(b'.local'):
    name = name[:-6]
assert p.stdout[108:124] == name[:4].ljust(16, b'\0')
print('PASS: expanded hostname is copied into the initial MAR')

p = run('ARGUS_TCP_FALLOW_TIMEOUT=65533', '-e', '"alpha"')
assert p.returncode == 0, p.stderr
offset = 0
causes = set()
while offset < len(p.stdout):
    kind, cause, words = struct.unpack_from('!BBH', p.stdout, offset)
    end = offset + words * 4
    assert offset < end <= len(p.stdout)
    if kind == 0x85:  # v5 management record: 16-byte ID union precedes record_len
        assert words == 32 and p.stdout[end-20:end-4] == b'alph' + bytes(12)
        causes.add(cause & 0xf0)
    offset = end
assert {0x10, 0x20} <= causes, causes
print('PASS: maximum fallow timeout accepted; initial and status MARs retain the four-byte ID')
PY
