#!/usr/bin/env python3
"""P3b live soak. Run in a fresh directory with the P3a and P3b helpers.

    sudo unshare --net /usr/bin/python3 -I p3b-linux.py /path/to/bin/argus [SECONDS]

Uses iproute2 and Python 3.12+. Only the private sensor is stopped. A successful
accounting check still needs review of trends, gaps and the sensor log.
"""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback


base = Path(__file__).resolve().parent
net = runpy.run_path(str(base / "p3a-linux.py"))
wire = runpy.run_path(str(base / "p3a-check.py"))
health = runpy.run_path(str(base / "p3b-monitor.py"))
append, save, utc = (health[key] for key in ("append", "save", "utc"))
clock = time.monotonic
paths = (("ctl0", "192.0.2.10", "192.0.2.77", 32100, 0, 1),
         ("dyn0", "2001:db8:1::10", "2001:db8:1::77", 32100, 0, 1))
listener = ("127.0.0.1", 15662)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


class Audit:
    def __init__(self):
        self.mar = health["Management"]()
        self.sha = hashlib.sha256()
        self.stats = dict(fars=0, starts=0, octets=0, errors=0, created=0,
                          fixed_reports=[0, 0], directions=[[0]*4, [0]*4])
        self.last = {}
        self.received = Counter()

    def error(self, detail):
        if self.stats["errors"] < 20:
            append("discrepancies.jsonl", dict(utc=utc(), detail=str(detail)))
        self.stats["errors"] += 1

    def accept(self, record):
        st = self.stats
        self.sha.update(record)
        st["octets"] += len(record)
        if self.mar.state["stops"]:
            self.error("data following STOP")
        if record[0] == 0x85:
            if record[1] == 0x10:
                st["starts"] += 1
            self.mar.update(record)
            return
        if record[0] != 0x15:
            self.error(("record type", record[0]))
            return
        st["fars"] += 1
        port, key, counts, context = wire["flow"](wire["fields"](record))
        family = paths.index(key)
        size = (74, 94)[family]
        sp, sb, dp, db = counts
        if sb != size*sp or db != (size+32)*dp:
            self.error(("frame size", key, port, counts))
        index = (family, port)
        if self.last.get(index) != context:
            if port == 32200 and index in self.last:
                self.error(("changed creation on continuous flow", index))
            self.last[index] = context
            st["created"] += 1
        if port == 32200:
            st["fixed_reports"][family] += 1
        elif counts != (1, size, 1, size+32):
            self.error(("transient flow", index, counts))
        self.received[family, port, 0] += sp
        self.received[family, port, 1] += dp
        for j, value in enumerate(counts):
            st["directions"][family][j] += value

    def drain(self, reader):
        try:
            with reader, reader.makefile("rb") as stream:
                while record := health["read_record"](stream):
                    try:
                        self.accept(record)
                    except (ValueError, KeyError, IndexError, struct.error) as exc:
                        self.error(repr(exc))
        except Exception:
            self.error(traceback.format_exc())

    def finish(self, sent, seconds, cycles):
        st = self.stats
        expected = Counter({(i, p, d): n for (i, p), n in sent.items() for d in (0, 1)})
        if expected != self.received:
            self.error(("missing", (expected-self.received).most_common(5),
                        "extra", (self.received-expected).most_common(5)))
        mar = self.mar.state
        for key, value in dict(packets=seconds*200, octets=seconds*20000, drops=0,
                               flows=seconds*20+2, stops=1).items():
            if mar[key] != value:
                self.error((key, mar[key], value))
        if st["created"] != seconds*20+2 or st["starts"] != 1 or not mar["status"]:
            self.error("flow lifetimes or missing management records")
        if min(st["fixed_reports"]) < 2 or sum(sent.values()) != seconds*100:
            self.error("incomplete sender or missing periodic reports")
        if self.sha.hexdigest() != digest(Path("output.argus")):
            self.error("healthy output digest mismatch")
        if cycles != (seconds+3599)//3600:
            self.error(("incomplete stall cycles", cycles))


def channel(family, port):
    _, local, remote, service, *_ = paths[family]
    s = socket.socket((socket.AF_INET, socket.AF_INET6)[family], socket.SOCK_DGRAM)
    s.settimeout(2)
    s.bind((local, port))
    s.connect((remote, service))
    return s


def queued(client):
    remote = client.getsockname()[1]
    for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
        cols = line.split()
        if (int(cols[1][-4:], 16), int(cols[2][-4:], 16)) == (listener[1], remote):
            return int(cols[4].split(":")[0], 16)
    return 0


def slow_reader():
    s = socket.socket()
    s.settimeout(5)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
    s.connect(listener)
    initial = s.recv(128, socket.MSG_WAITALL)
    if len(initial) != 128 or initial[:2] != b"\x85\x10":
        raise ValueError("expected startup MAR from private listener")
    s.sendall(b"START: ")
    return s


def resources(sensor):
    threads, fds, rss, hwm = net["snapshot"](sensor)
    fields = Path(f"/proc/{sensor.pid}/stat").read_text().split()
    cpu = (int(fields[13])+int(fields[14]))/os.sysconf("SC_CLK_TCK")
    return dict(threads=threads, fds=fds, rss_kib=rss, hwm_kib=hwm, cpu_seconds=cpu)


def exercise(binary, peer, seconds):
    indexes = [net["pair"](name, peer) for name in ("ctl0", "dyn0")]
    net["number"]("10")
    cfg = Path("sensor.conf")
    cfg.write_text("ARGUS_GENERATE_LOCALITY=yes\nARGUS_GENERATE_CREATION_TIME=yes\n"
                   "ARGUS_INTERFACE_SCAN_INTERVAL=1\nARGUS_IP_TIMEOUT=10\n"
                   "ARGUS_FLOW_CACHE_MAX_FLOWS=8192\n")
    command = [str(binary), "-X", "-F", str(cfg), "-i", "ind:all", "-H", "8192",
               "-e", "99", "-S", "5", "-M", "5", "-w", "output.argus", "-w", "-",
               "-B", listener[0], "-P", str(listener[1]), "udp and port 32100"]
    save("setup.json", dict(utc=utc(), command=command, seconds=seconds,
                            sensor_sha256=digest(binary)))
    sender, reader = socket.socketpair()
    with sender, open("sensor.log", "xb") as log:
        sensor = subprocess.Popen(command, stdout=sender, stderr=log)
    audit = Audit()
    thread = threading.Thread(target=audit.drain, args=(reader,), daemon=True)
    thread.start()
    sent = Counter()
    fixed = []
    slow = None
    cycles = 0
    max_lag = 0
    start = clock()
    try:
        net["wait_for"](sensor, lambda _: all(net["bound"](n) for n in [1, *indexes]),
                        "live capture")
        time.sleep(1)
        fixed = [channel(i, 32200) for i in range(2)]
        slow = slow_reader()
        start = clock()
        save("start.json", dict(utc=utc(), seconds=seconds, resources=resources(sensor)))
        limit = min(90, seconds-5)
        for t in range(seconds):
            if t % 3600 == 0:
                if t:
                    slow = slow_reader()
                before = audit.stats["octets"]
                before_file = Path("output.argus").stat().st_size
                peak = 0
            for j in range(50):
                due = start + t + j/50
                time.sleep(max(0, due-clock()))
                lag = clock()-due
                max_lag = max(max_lag, lag)
                if lag > 5:
                    raise RuntimeError(f"pacing slipped by {lag:.2f} seconds")
                port = 33000 + 10*(t % 60) + j if j < 10 else 32200
                payload = struct.pack("!QQ16x", port, 50*t+j)
                for i in range(2):
                    sock = fixed[i] if port == 32200 else channel(i, port)
                    try:
                        sock.send(payload)
                        if sock.recv(256) != payload + bytes(32):
                            raise ValueError("echo mismatch")
                        sent[i, port] += 1
                    finally:
                        if port != 32200:
                            sock.close()
            elapsed = t+1
            if slow is not None and (elapsed % 10 == 0 or t % 3600 + 1 == limit):
                peak = max(peak, queued(slow))
                if t % 3600 + 1 == limit:
                    slow.close()
                    slow = None
                    live = audit.stats["octets"] - before
                    written = Path("output.argus").stat().st_size - before_file
                    append("stalls.jsonl", dict(utc=utc(), second=elapsed, send_queue_peak=peak,
                                                socket_growth=live, file_growth=written))
                    if min(peak, live, written) <= 0:
                        audit.error(("stall or progress unconfirmed", elapsed, peak, live, written))
                    cycles += 1
            if elapsed in (5, 15, 30, 95) or elapsed % 60 == 0:
                if not thread.is_alive():
                    raise RuntimeError("healthy socket closed")
                if shutil.disk_usage(".").free < 1024**3:
                    raise RuntimeError("less than 1 GiB free")
                row = dict(utc=utc(), elapsed=round(clock()-start, 3), exchanges=sum(sent.values()),
                           max_lag=round(max_lag, 3), cycles=cycles, resources=resources(sensor),
                           file_bytes=Path("output.argus").stat().st_size, wire=audit.stats,
                           mar=audit.mar.state)
                append("samples.jsonl", row)
                save("progress.json", row)
                if elapsed in health["milestones"]:
                    save(f"hour-{elapsed//3600}.json", row)
    finally:
        if slow is not None:
            slow.close()
        for sock in fixed:
            sock.close()
        time.sleep(1)
        if sensor.poll() is None:
            sensor.terminate()
        else:
            audit.error("unexpected sensor exit")
        try:
            sensor.wait(timeout=20)
        except subprocess.TimeoutExpired:
            sensor.kill()
            sensor.wait()
            audit.error("shutdown timeout")
        thread.join(10)
        if sensor.returncode or thread.is_alive():
            audit.error(("sensor status", sensor.returncode, "draining", thread.is_alive()))
        save("sender.json", {f"{i}/{p}": n for (i, p), n in sent.items()})
        audit.finish(sent, seconds, cycles)
        save("final.json", dict(utc=utc(), elapsed=round(clock()-start, 3), status=sensor.returncode,
                                exchanges=sum(sent.values()), max_lag=round(max_lag, 3),
                                cycles=cycles, wire=audit.stats, mar=audit.mar.state,
                                socket_sha256=audit.sha.hexdigest(),
                                file_sha256=digest(Path("output.argus"))))
    if audit.stats["errors"]:
        raise SystemExit("Review discrepancies.jsonl")


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit("Expected sensor path and optional duration in seconds")
    seconds = int(sys.argv[2]) if len(sys.argv) == 3 else 86400
    if not 30 <= seconds <= 86400 or 0 < seconds % 3600 < 95:
        raise SystemExit("Use whole hours up to 24 or leave 95+ seconds for the last cycle")
    if (os.geteuid() != 0 or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net")
            or socket.if_nameindex() != [(1, "lo")]):
        raise SystemExit("Refusing to run outside a new, empty root network namespace")
    binary = Path(sys.argv[1]).resolve(strict=True)
    os.umask(0o022)
    Path("soak").mkdir()
    os.chdir("soak")
    try:
        net["ip"]("link", "set", "lo", "up")
        parent, child = socket.socketpair()
        peer = os.fork()
        if peer == 0:
            parent.close()
            try:
                net["echo"](child)
            finally:
                os._exit(0)
        child.close()
        try:
            parent.settimeout(5)
            if parent.recv(1) != b"Y":
                raise RuntimeError("peer namespace failed")
            exercise(binary, peer, seconds)
        finally:
            parent.close()
            os.waitpid(peer, 0)
    except Exception:
        Path("error.log").write_text(traceback.format_exc())
        raise


if __name__ == "__main__":
    main()
