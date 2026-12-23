"""Optional three-minute replay with compressed events and a paused reader."""
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time
import zlib


SENSOR = Path(os.environ.get("ARGUS_BIN", "bin/argus")).resolve()
PACKETS = 36000
FIRST_PORT = 12000


def capture(path):
    header = bytes.fromhex("02000000000202000000000108004500001c0001000040110000c0000201c6336402")
    with path.open("xb") as out:
        out.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i in range(PACKETS):
            out.write(struct.pack("<4I", 1000 + i // 200, (i % 200) * 5000, 42, 42))
            out.write(header + struct.pack("!4H", FIRST_PORT + i, 9000, 8, 0))


def replay(directory):
    source = directory / "input.pcap"
    event = directory / "event"
    config = directory / "argus.conf"
    output = directory / "output.argus"
    capture(source)
    event.write_bytes(b"synthetic event\n" * 20)
    config.write_text(f'ARGUS_EVENT_DATA="file:{event}:1s:compress"\n'
                      'ARGUS_FLOW_CACHE_MAX_FLOWS=8192\nARGUS_IP_TIMEOUT=10\n')
    command = [SENSOR, "-X", "-F", config, "-T", "1", "-P", "0", "-H", "8192",
               "-S", "1", "-M", "1", "-r", source, "-w", output, "-w", "-"]
    sender, reader = socket.socketpair()
    stream = bytearray()
    with sender, reader:
        sender.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
        deadline = time.monotonic() + 210
        with subprocess.Popen(command, stdout=sender) as process:
            sender.close()
            try:
                time.sleep(5)
                while True:
                    reader.settimeout(max(0, deadline - time.monotonic()))
                    chunk = reader.recv(65536)
                    if not chunk:
                        break
                    stream.extend(chunk)
                status = process.wait(timeout=10)
                assert status == 0, status
            finally:
                if process.poll() is None:
                    process.kill()
    assert stream == output.read_bytes(), "file and socket differ"
    return stream, f"file={event}\n".encode() + event.read_bytes()


def check(stream, expected_event):
    ports = []
    offset = events = packets = octets = stops = 0
    while offset < len(stream):
        assert not stops, "record after STOP"
        kind, cause, words = struct.unpack_from("!BBH", stream, offset)
        end = offset + 4 * words
        assert offset < end <= len(stream)
        if kind == 0x85:
            if cause in (0x20, 0x30):
                count, size = struct.unpack_from("!QQ", stream, offset + 48)
                packets += count
                octets += size
                stops += cause == 0x30
        else:
            fields = {}
            pos = offset + 4
            while pos < end:
                key, subtype, qualifier, length = stream[pos:pos+4]
                if subtype & 0x80:
                    length += qualifier << 8
                following = pos + length * 4
                assert pos < following <= end
                fields[key] = stream[pos:following]
                pos = following
            if kind == 0x15:
                ports.append(struct.unpack_from("!H", fields[2], 14)[0])
                assert struct.unpack_from("!HH", fields[0x10], 4) == (1, 42)
            else:
                assert kind == 0x45
                data = fields[0x50]
                size, count = struct.unpack_from("!HH", data, 4)
                assert size == len(expected_event) and count <= len(data) - 8
                assert zlib.decompress(data[8:8+count]) == expected_event
                events += 1
        offset = end
    assert sorted(ports) == list(range(FIRST_PORT, FIRST_PORT + PACKETS))
    assert (packets, octets, stops) == (PACKETS, PACKETS * 42, 1)
    assert events > 1, "expected recurring events"
    print(f"PASS: identical outputs, {packets} packets, {octets} bytes, {events} events, one STOP")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(*replay(Path(tmp)))
