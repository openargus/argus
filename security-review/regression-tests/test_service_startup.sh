#!/bin/sh
# Exercise the actual startup and shutdown paths without using the host's socket.
set -eu
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-service.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
make -s -C argus -f Makefile -f - TEST_DIR="$tmp" service-fixture <<'MAKE'
service-fixture: $(OBJ) ../lib/argus_common.a
	$(CC) $(CFLAGS) -DARGUS_SOCKET_DIR='"runtime"' -c ArgusOutput.c -o "$(TEST_DIR)/output.o"
	$(CC) $(CFLAGS) $(filter-out ArgusOutput.o,$(OBJ)) "$(TEST_DIR)/output.o" $(LDFLAGS) $(LIB) -o "$(TEST_DIR)/argus"
MAKE
python3 - "$tmp" <<'PY'
import fcntl
import grp
import os
from pathlib import Path
import pwd
import signal
import socket
import struct
import subprocess
import sys
import time


def wait_for(check):
    deadline = time.monotonic() + 8
    while not check():
        if time.monotonic() >= deadline:
            raise AssertionError(f'timed out waiting for {check}')
        time.sleep(.05)


def stream_ends_in_stop(path):
    data = path.read_bytes()
    pos, stops = 0, []
    while pos < len(data):
        kind, cause, words = struct.unpack_from('!BBH', data, pos)
        assert words and pos + words * 4 <= len(data)
        pos += words * 4
        if kind >> 4 == 8 and cause >> 4 == 3:
            stops.append(pos)
    return stops == [len(data)]


def slot_released(path):
    try:
        return not path.read_bytes()
    except FileNotFoundError:
        return True


threaded = '#define ARGUS_THREADS ' in Path('include/argus_config.h').read_text()
os.chdir(sys.argv[1])
Path('runtime').mkdir(mode=0o700)
Path('pids').mkdir(mode=0o700)
Path('capture').write_bytes(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
path = Path('runtime/argus.sock')
config = Path('sensor.conf')
config.write_text('ARGUS_SET_PID=yes\nARGUS_PID_PATH=pids\n')
identity = pwd.getpwnam('nobody') if os.getuid() == 0 else pwd.getpwuid(os.getuid())
uid, gid = identity.pw_uid, identity.pw_gid
args = ['./argus', '-X', '-F', str(config), '-P', '-1', '-H', '16', '-T', '1', '-M', '0.2',
        '-f', '-r', 'capture', '-u', identity.pw_name]
if os.getuid() == 0:
    os.chmod('.', 0o711)
    os.chown('runtime', uid, gid)
    for drop_effective in (lambda: os.seteuid(uid), lambda: os.setegid(gid)):
        refused = subprocess.run(['./argus', '-F', 'absent.conf'], capture_output=True,
                                 preexec_fn=drop_effective, timeout=5)
        assert refused.returncode == 1 and b'setuid/setgid execution is unsupported' in refused.stderr
    if threaded:
        Path('identity.sh').write_text('#!/bin/sh\nid -u > runtime/uid\nid -G > runtime/groups\n')
        os.chmod('identity.sh', 0o755)
        with config.open('a') as out:
            out.write('ARGUS_EVENT_DATA="prog:./identity.sh:1s"\n')

for attempt in range(2):
    output = Path(f'runtime/flow{attempt}')
    expected_gid = gid
    options = []
    if os.getuid() == 0 and attempt == 1:
        group = grp.getgrnam('daemon')
        expected_gid = group.gr_gid
        options = ['-g', group.gr_name]
        Path('runtime/groups').unlink(missing_ok=True)
    proc = subprocess.Popen(args + options + ['-w', str(output)])
    try:
        wait_for(path.is_socket)
        assert output.stat().st_uid == uid and path.stat().st_uid == uid
        if attempt == 0:
            before = path.stat().st_ino
            collision = subprocess.run(args + ['-w', 'runtime/collision'], capture_output=True, timeout=5)
            assert collision.returncode != 0 and path.stat().st_ino == before
            with socket.socket(socket.AF_UNIX) as peer:
                peer.settimeout(5)
                peer.connect(str(path))
                assert peer.recv(4)[0] >> 4 == 8
            output.rename('runtime/rotated')
            wait_for(output.exists)
            assert output.stat().st_uid == uid
        if os.getuid() == 0 and threaded:
            wait_for(lambda: Path('runtime/groups').exists() and Path('runtime/groups').stat().st_size)
            assert int(Path('runtime/uid').read_text()) == uid
            assert set(map(int, Path('runtime/groups').read_text().split())) == {expected_gid}
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    assert proc.returncode == 0 and not path.exists() and stream_ends_in_stop(output)

# Two daemons with the same input must retain distinct locked slots.
slot = Path('pids/argus.capture.0.pid')
subprocess.run(args + ['-d', '-w', 'runtime/daemon'], check=True, timeout=5)
pid = int(slot.read_text())
try:
    with slot.open('r+') as handle:
        try:
            fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise AssertionError('daemon did not retain PID lock')
    second = Path('pids/argus.capture.1.pid')
    subprocess.run(args + ['-P', '0', '-d', '-w', 'runtime/second'], check=True, timeout=5)
    pid2 = int(second.read_text())
    try:
        assert pid2 != pid and int(slot.read_text()) == pid
    finally:
        os.kill(pid2, signal.SIGTERM)
        wait_for(lambda: slot_released(second))
    assert stream_ends_in_stop(Path('runtime/second'))
finally:
    os.kill(pid, signal.SIGTERM)
    wait_for(lambda: not path.exists() and slot_released(slot))
assert stream_ends_in_stop(Path('runtime/daemon'))
print('PASS: listener ownership, occupied path, rotation, restart, locked PID and final STOP')
if os.getuid() != 0:
    print('SKIP: root-to-service credential transition requires privileged test runner')
elif threaded:
    print('PASS: service account owns outputs before and after rotation; event UID and group match')
PY
