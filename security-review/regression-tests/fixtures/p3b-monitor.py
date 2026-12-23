#!/usr/bin/env python3
"""Aggregate v5 management counters. On macOS observe one existing sensor.

    python3 -I p3b-monitor.py PID SECONDS

Run from a fresh directory on the sensor host. The subscription requests MARs
only from localhost:562. No raw records or endpoint data are saved on macOS.
"""
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time


clock = time.monotonic
milestones = (3600, 21600, 43200, 86400)


def utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def save(name, data):
    path = Path(name)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    tmp.replace(path)


def append(name, data):
    with open(name, "a") as out:
        print(json.dumps(data), file=out)


def read_record(stream):
    header = stream.read(4)
    if not header:
        return None
    words = struct.unpack("!BBH", header)[2]
    if words == 0:
        raise ValueError("zero record length")
    body = stream.read(4 * (words-1))
    if len(body) != 4 * (words-1):
        raise EOFError("short record")
    return header + body


class Management:
    names = ("packets", "octets", "interfaces", "fallow", "records", "flows",
             "drops", "queue", "output", "clients", "buffers", "allocated_bytes")

    def __init__(self):
        self.start = self.last = clock()
        self.state = dict(status=0, stops=0, max_gap=0, packets=0, octets=0,
                          flows=0, records=0, drops=0, latest={}, peak={})

    def update(self, record):
        if record[0] != 0x85 or record[1] not in (0x20, 0x30) or len(record) != 128:
            return
        now = clock()
        gap = round(now - self.last, 3)
        self.last = now
        row = dict(zip(self.names, struct.unpack_from("!QQ10I", record, 48)))
        st = self.state
        st["max_gap"] = max(st["max_gap"], gap)
        st["stops" if record[1] == 0x30 else "status"] += 1
        st["latest"] = row
        for key, value in row.items():
            if key in ("packets", "octets", "flows", "records", "drops"):
                st[key] += value
            else:
                st["peak"][key] = max(st["peak"].get(key, 0), value)
        append("management.jsonl", dict(utc=utc(), elapsed=round(now-self.start, 3),
                                        gap=gap, cause=record[1], **row))


def sample_mac(pid):
    def ps(*args):
        return subprocess.check_output(["/bin/ps", *args, "-p", pid], text=True).strip()
    elapsed, rss, cpu, name = ps("-o", "etime=,rss=,%cpu=,comm=").split(None, 3)
    if Path(name).name != "argus":
        raise ValueError("sensor PID changed")
    threads = len(ps("-M", "-o", "pid=").splitlines())
    return dict(rss_kib=int(rss), cpu_pct=float(cpu), threads=threads, uptime=elapsed)


def monitor(pid, seconds):
    check = Management()
    start = check.start
    end = start + seconds
    due = start
    marks = list(milestones)
    errors = connections = 0
    while clock() < end:
        try:
            with socket.create_connection(("127.0.0.1", 562), timeout=16) as client, \
                    client.makefile("rb") as stream:
                if read_record(stream)[:4] != b"\x85\x10\x00\x20":
                    raise ValueError("expected v5 startup")
                client.sendall(b"FILTER: mar")
                if stream.read(2) != b"OK":
                    raise ValueError("MAR filter rejected")
                connections += 1
                client.sendall(b"START: ")
                while clock() < end:
                    record = read_record(stream)
                    if not record:
                        raise EOFError("sensor closed connection")
                    check.update(record)
                    if clock() >= due:
                        due += 60
                        try:
                            resources = sample_mac(pid)
                        except (ValueError, subprocess.SubprocessError):
                            resources = None
                            errors += 1
                        row = dict(utc=utc(), elapsed=round(clock()-start, 2), errors=errors,
                                   connections=connections, resources=resources, mar=check.state)
                        append("samples.jsonl", row)
                        save("progress.json", row)
                        while marks and clock()-start >= marks[0]:
                            save(f"hour-{marks.pop(0)//3600}.json", row)
        except (OSError, EOFError, ValueError, TypeError, struct.error) as exc:
            errors += 1
            append("errors.jsonl", dict(utc=utc(), error=type(exc).__name__))
            time.sleep(5)
    save("final.json", dict(utc=utc(), elapsed=round(clock()-start, 2), errors=errors,
                            connections=connections, mar=check.state))


if __name__ == "__main__":
    if sys.platform != "darwin" or len(sys.argv) != 3 or not sys.argv[1].isdigit():
        raise SystemExit("Expected PID and duration in seconds on macOS")
    monitor(sys.argv[1], int(sys.argv[2]))
