#!/bin/sh
# F-2, F-3, F-5, F-32, F-33 and CodeQL #12/#20: helpers and sensor output.
set -eu
cd "$(dirname "$0")/../.."
. security-review/regression-tests/lib.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-config.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
run_sensor_fixture sensor_configuration "$tmp"

python3 - <<'PY'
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
