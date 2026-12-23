#!/usr/bin/env python3
"""Run in a fresh Linux network namespace with a threaded build, iproute2 and Python 3.12+.

    sudo unshare --net /usr/bin/python3 -I p3a-linux.py /path/to/bin/argus

All links are private to the sensor and peer namespaces. A run leaves a fresh
directory containing the raw stream, event log, sender observations and samples.
Run p3a-check.py DIRECTORY without privileges to check the wire records.
"""
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

SERVICE = 32100
CONTROL = 32200
CYCLES = 100
V4 = "198.51.100."
V6 = "2001:db8:1::"
clock = time.monotonic


def echo(ready):
    os.unshare(os.CLONE_NEWNET)
    servers = []
    for family, addr in [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")]:
        s = socket.socket(family, socket.SOCK_DGRAM)
        if family == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((addr, SERVICE))
        servers.append(s)
    ready.send(b"Y")
    while True:
        for s in select.select(servers + [ready], [], [])[0]:
            if s is ready:
                return
            data, src = s.recvfrom(256)
            s.sendto(data + bytes(32), src)


def ip(*args, peer=None):
    prefix = ["nsenter", "-t", str(peer), "-n"] if peer else []
    subprocess.run(prefix + ["ip", *args], check=True, timeout=5)


def pair(name, peer):
    other = name[:3] + "1"
    ip("link", "add", name, "type", "veth", "peer", "name", other, "netns", str(peer))
    ip("link", "set", name, "up")
    ip("link", "set", other, "up", peer=peer)
    if name == "ctl0":
        ip("addr", "add", "192.0.2.10/24", "dev", name)
        ip("addr", "add", "192.0.2.77/24", "dev", other, peer=peer)
    else:
        ip("addr", "add", V4 + "77/24", "dev", other, peer=peer)
        ip("-6", "addr", "add", V6 + "77/64", "dev", other, "nodad", peer=peer)
    return socket.if_nametoindex(name)


def number(host):
    # Host routes retain connectivity as the live prefixes narrow and widen.
    for family, prefix, bits, full in [("-4", V4, 24, 32), ("-6", V6, 64, 128)]:
        ip(family, "addr", "flush", "dev", "dyn0", "scope", "global")
        suffix = full if host == "11" else bits
        flags = ["nodad"] if family == "-6" else []
        ip(family, "addr", "add", f"{prefix}{host}/{suffix}", "dev", "dyn0", *flags)
        if suffix == full:
            ip(family, "route", "replace", f"{prefix}77/{full}", "dev", "dyn0")


def exchange(host, dest, port, n, observed, stop=None):
    with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.bind((host, port))
        s.connect((dest, SERVICE))
        count = 0
        while stop is None or not stop.is_set():
            if stop is None and count >= n:
                break
            msg = struct.pack("!QQ16x", port, count)
            s.send(msg)
            if s.recv(256) != msg + bytes(32):
                raise ValueError("echo mismatch")
            count += 1
            observed[port] = observed.get(port, 0) + 1
            if stop is not None:
                stop.wait(.05)


def snapshot(proc):
    if proc.poll() is not None:
        raise RuntimeError(f"sensor exited with {proc.returncode}")
    root = Path(f"/proc/{proc.pid}")
    mem = {line.split(":")[0]: int(line.split()[1]) for line in
           (root / "status").read_text().splitlines() if line.startswith(("VmRSS:", "VmHWM:"))}
    return [len(list((root / "task").iterdir())), len(list((root / "fd").iterdir())),
            mem["VmRSS"], mem["VmHWM"]]


def wait_for(proc, condition, label, seconds=6):
    start = clock()
    while True:
        sample = snapshot(proc)
        if condition(sample):
            return round(clock() - start, 3)
        if clock() - start > seconds:
            raise RuntimeError(f"timeout waiting for {label}, last sample {sample}")
        time.sleep(.025)


def bound(index):
    return any(int(line.split()[4]) == index for line in
               Path("/proc/net/packet").read_text().splitlines()[1:])


def exercise(sensor, directory, peer, events):
    ctl = pair("ctl0", peer)
    cfg = directory / "sensor.conf"
    cfg.write_text("ARGUS_GENERATE_LOCALITY=yes\nARGUS_GENERATE_CREATION_TIME=yes\n"
                   "ARGUS_INTERFACE_SCAN_INTERVAL=1\nARGUS_IP_TIMEOUT=60\n")
    # Keep -P between -w and the pcap expression. A filter immediately
    # after the file name would apply to the output and suppress STOP.
    proc = subprocess.Popen([sensor, "-X", "-F", cfg, "-i", "ind:all",
                             "-H", "1024", "-e", "99", "-S", "1", "-M", "2",
                             "-w", directory / "output.argus", "-P", "0", "udp and port 32100"],
                            stdout=events, stderr=events)
    observed, cycles, errors = {}, [], []
    stop = threading.Event()

    def control():
        try:
            exchange("192.0.2.10", "192.0.2.77", CONTROL, 0, observed, stop)
        except Exception as e:
            errors.append(repr(e))

    thread = threading.Thread(target=control)
    started = clock()
    try:
        wait_for(proc, lambda s: bound(ctl) and bound(1), "control and loopback capture")
        time.sleep(.8)
        thread.start()
        time.sleep(1)
        baseline = snapshot(proc)
        print("Control ifindex", ctl, "baseline [threads, fds, RSS KiB, HWM KiB]", baseline, flush=True)
        for i in range(CYCLES):
            before = clock()
            idx = pair("dyn0", peer)
            number("10")
            wait_for(proc, lambda s: bound(idx) and s[0] > baseline[0], f"dyn0 {idx}")
            time.sleep(.25)
            opened = snapshot(proc)
            latency = round(clock() - before, 3)
            if i == 0:
                for j, host in enumerate(["10", "11", "10"]):
                    if j:
                        number(host)
                        time.sleep(.65)
                    for k, network in enumerate([V4, V6]):
                        exchange(network + host, network + "77", 32300 + 2*j + k, 5, observed)
                    time.sleep(2.1)
                for j in range(3):
                    # Peer link down changes carrier without deleting the device.
                    ip("link", "set", "dyn1", "down", peer=peer)
                    time.sleep(.7)
                    ip("link", "set", "dyn1", "up", peer=peer)
                    ip("-6", "addr", "replace", V6 + "77/64", "dev", "dyn1", "nodad", peer=peer)
                    time.sleep(.7)
                    if socket.if_nametoindex("dyn0") != idx or not bound(idx):
                        raise RuntimeError("lost dyn0 on carrier change")
                    exchange(V4 + "10", V4 + "77", 32304, 5, observed)
                    exchange(V6 + "10", V6 + "77", 32305, 5, observed)
                    time.sleep(.4)
            for k, network in enumerate([V4, V6]):
                exchange(network + "10", network + "77", 33000 + 2*i + k, 3, observed)
            # Leave some flows pending at deletion and let others report live.
            time.sleep(2.1 if i % 10 == 0 else .35)
            ip("link", "del", "dyn0")
            elapsed = wait_for(proc, lambda s: not bound(idx) and s[:2] == baseline[:2],
                               f"retirement of dyn0 {idx}")
            # Ignore transient descriptors from inventory refresh.
            time.sleep(.1)
            sample = snapshot(proc)
            cycles.append([idx, latency, elapsed, opened, sample, observed.get(CONTROL, 0)])
            if not bound(ctl):
                raise RuntimeError("lost control capture socket")
            if errors:
                raise RuntimeError(errors)
            if i == 0 or (i+1) % 10 == 0:
                print("Cycle", i+1, cycles[-1], flush=True)
    finally:
        stop.set()
        if thread.ident is not None:
            thread.join(5)
        time.sleep(.8)
        proc.terminate()
        try:
            proc.wait(12)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            errors.append("SIGTERM timeout")
        result = dict(elapsed=round(clock()-started, 2), status=proc.returncode,
                      errors=errors, cycles=cycles, observed=observed)
        (directory / "run.json").write_text(json.dumps(result, indent=2) + "\n")
        print("Sensor status", proc.returncode, "duration", result["elapsed"], flush=True)


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Expected a path to the threaded sensor")
    if os.geteuid() != 0:
        raise SystemExit("Run via sudo unshare --net")
    if os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net") or socket.if_nameindex() != [(1, "lo")]:
        raise SystemExit("Refusing to run outside a new, empty network namespace")
    directory = Path(tempfile.mkdtemp(prefix="run-", dir=Path.cwd()))
    directory.chmod(0o755)
    print("Output", directory, flush=True)
    ip("link", "set", "lo", "up")
    parent, child = socket.socketpair()
    peer = os.fork()
    if peer == 0:
        parent.close()
        echo(child)
        os._exit(0)
    child.close()
    try:
        parent.settimeout(5)
        if parent.recv(1) != b"Y":
            raise RuntimeError("Cannot initialize peer namespace")
        with (directory / "sensor.log").open("xb") as log:
            exercise(Path(sys.argv[1]).resolve(), directory, peer, log)
    finally:
        parent.close()
        os.waitpid(peer, 0)
        for name in ("output.argus", "run.json", "sensor.log", "sensor.conf"):
            path = directory / name
            if path.is_file():
                path.chmod(0o644)


if __name__ == "__main__":
    main()
