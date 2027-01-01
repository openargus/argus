#!/bin/sh
# Use fresh local SASL connections and a test-only password verifier.
set -eu
cd "$(dirname "$0")/../.."
. security-review/regression-tests/lib.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/argus-sasl-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

if ! grep -q '^#define ARGUS_SASL' include/argus_config.h; then
   echo ARGUS_MAX_SSF=128 > "$tmp/argus.conf"
   bin/argus -X -F "$tmp/argus.conf" -B 127.0.0.1 -P 56101 -f \
         -r security-review/regression-tests/fixtures/lsp-ping-timestamp.pcap -w "$tmp/flows" > "$tmp/log" 2>&1 &
   pid=$!
   if ! wait_for_exit "$pid" 50; then
      kill -KILL "$pid" 2>/dev/null || :
      wait "$pid" 2>/dev/null || :
      echo 'Listener startup did not reject the SASL requirement' >&2
      exit 1
   fi
   if wait "$pid"; then
      echo 'SASL configuration accepted without SASL support' >&2
      exit 1
   fi
   grep -q 'SASL requested but not compiled in' "$tmp/log"
   echo 'PASS: non-SASL build rejects an authentication requirement'
   exit 0
fi

run_sensor_fixture sasl_authentication "$tmp"

# An interrupted login must be closed by the listener, without taking the
# daemon down. The credential checks above exercise the successful path too.
python3 - "$tmp" <<'PY'
import pathlib
import socket
import subprocess
import sys
import time

tmp = pathlib.Path(sys.argv[1])
config = tmp / 'argus.conf'
config.write_text('ARGUS_MAX_SSF=128\n')
with socket.socket() as reserve:
    reserve.bind(('127.0.0.1', 0))
    port = reserve.getsockname()[1]
proc = subprocess.Popen(['bin/argus', '-X', '-F', str(config), '-B', '127.0.0.1',
                         '-P', str(port), '-f', '-r',
                         'security-review/regression-tests/fixtures/lsp-ping-timestamp.pcap',
                         '-w', str(tmp / 'flows')])
try:
    deadline = time.monotonic() + 8
    while True:
        try:
            client = socket.create_connection(('127.0.0.1', port), timeout=4)
            break
        except ConnectionRefusedError:
            if proc.poll() is not None or time.monotonic() >= deadline:
                raise
            time.sleep(0.05)
    with client, client.makefile('rb') as stream:
        header = stream.read(4)
        assert len(header) == 4 and header[0] >> 4 == 8, 'expected initial MAR'
        size = int.from_bytes(header[2:4], 'big') * 4
        assert size >= 4 and len(stream.read(size - 4)) == size - 4
        assert stream.readline().startswith(b'S: '), 'expected SASL mechanism list'
        with socket.create_connection(('127.0.0.1', port), timeout=4) as second, second.makefile('rb') as peer:
            header = peer.read(4)
            size = int.from_bytes(header[2:4], 'big') * 4
            assert size >= 4 and len(peer.read(size - 4)) == size - 4
            assert peer.readline().startswith(b'S: '), 'pending login blocked the second client'
        client.settimeout(8)
        assert stream.read(1) == b'', 'expected the incomplete login to expire'
    assert proc.poll() is None, 'listener exited on incomplete login'
finally:
    proc.terminate()
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
print('PASS: a pending SASL login permits a second client and expires without a client disconnect')
PY
