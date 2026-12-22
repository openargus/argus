#!/usr/bin/env python3
"""Verify the raw v5 output against the p3a-linux.py UDP echo observations."""
from collections import Counter, defaultdict
from ipaddress import ip_address
import json
from pathlib import Path
from struct import unpack_from
import sys


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def records(data):
    pos = 0
    while pos < len(data):
        kind, cause, n = unpack_from("!BBH", data, pos)
        end = pos + 4*n
        require(pos < end <= len(data), ("bad length", pos, n))
        yield kind, cause, data[pos:end]
        pos = end


def fields(record):
    dsrs = {}
    pos = 4
    while pos < len(record):
        key, subtype, qual, words = unpack_from("!4B", record, pos)
        if key == 1:
            require(words == 4, ("expected four-word Transport DSR", words))
        if key & 0x80:
            words = 1
        elif subtype & 0x80:
            words += qual << 8
        end = pos + 4*words
        require(pos < end <= len(record), ("bad DSR", pos, key, words))
        dsrs[key] = record[pos:end]
        pos = end
    return dsrs


def flow(dsrs):
    src = dsrs[1]
    require(src[2] & 16 and unpack_from("!I", src, 4)[0] == 99, ("source", src.hex()))
    require(len(src) == 16 and src[1] & 2, ("transport length/sequence", src.hex()))
    require(len(dsrs[0x52]) == 12, "missing creation timestamp")
    inf = src[8:12].decode()
    f = dsrs[2]
    width = {1: 4, 2: 16}[f[2] & 31]
    require(f[1] & 63 == 1 and f[4+2*width] == 17, ("flow", f.hex()))
    a = str(ip_address(f[4:4+width]))
    b = str(ip_address(f[4+width:4+2*width]))
    p, q = unpack_from("!HH", f, 14 if width == 4 else 40)
    if f[1] & 64:
        a, b, p, q = b, a, q, p
    metric = dsrs[0x10]
    side, fmt = divmod(metric[2]-1, 4)
    require(metric[1] == 1 and side in (0, 1, 2), ("metric", metric.hex()))
    values = unpack_from("!" + "BHIQ"[fmt] * (2 if side else 4), metric, 4)
    if side == 1:
        values += (0, 0)
    if side == 2:
        values = (0, 0) + values
    return p, (inf, a, b, q, *dsrs[0x6a][6:8]), values, dsrs[0x52][4:]


def expected():
    cases = {32200: (("ctl0", "192.0.2.10", "192.0.2.77", 32100, 0, 1), None)}
    for base, host, n in [(32300, "10", 5), (32302, "11", 5), (32304, "10", 20)] + [
            (33000+2*i, "10", 3) for i in range(100)]:
        for j, prefix in enumerate(["198.51.100.", "2001:db8:1::"]):
            key = ("dyn0", prefix+host, prefix+"77", 32100, 0, 2 if host == "11" else 1)
            cases[base+j] = (key, n)
    return cases


def check(directory):
    run = json.loads((directory/"run.json").read_text())
    cycles = run["cycles"]
    observed = {int(port): n for port, n in run["observed"].items()}
    cases = expected()
    problems = []
    print("Sensor exit", run["status"], "errors", run["errors"], "seconds", run["elapsed"])
    if run["errors"] or run["status"] != 0:
        problems.append("sensor/control failure")
    if len(cycles) != 100 or len({row[0] for row in cycles}) != 100:
        problems.append("incomplete cycles or repeated interface index")
    if cycles:
        print("Cycles", len(cycles), "ifindex", cycles[0][0], "to", cycles[-1][0])
        for j in (3, 4):
            values = [row[j] for row in cycles]
            print("Active" if j == 3 else "Retired", "threads, fds, RSS KiB, high-water KiB",
                  "first", values[0], "last", values[-1],
                  "peak", [max(col) for col in zip(*values)])
        print("Maximum seconds to traffic readiness (includes settle delay), retirement",
              max(row[1] for row in cycles), max(row[2] for row in cycles))
        if any(b[5] <= a[5] for a, b in zip(cycles, cycles[1:])):
            problems.append("control stopped during churn")
        if any(row[4][:2] != cycles[0][4][:2] for row in cycles):
            problems.append("workers or descriptors remained after deletion")
        if any(row[3][0] != row[4][0] + 1 for row in cycles):
            problems.append("expected one additional capture thread while dyn0 was active")

    totals = defaultdict(lambda: [0, 0, 0, 0])
    created = defaultdict(set)
    reports = Counter()
    locality = Counter()
    mar = [0, 0, 0, 0]
    stops = status = 0
    tracked = []
    for kind, cause, record in records((directory/"output.argus").read_bytes()):
        require(not stops, "record after STOP")
        if kind == 0x85:
            if cause in (0x20, 0x30):
                require(len(record) == 128, "unexpected management length")
                delta = (*unpack_from("!QQ", record, 48), *unpack_from("!II", record, 76))
                mar = [x+y for x, y in zip(mar, delta)]
                tracked.append(unpack_from("!II", record, 96))
                status += cause == 0x20
                stops += cause == 0x30
            continue
        require(kind == 0x15, ("unexpected kind", kind))
        port, key, counts, context = flow(fields(record))
        # The short bursts can drain after the device is retired. Locality
        # uses the inventory at reporting time. Longer cases must score live.
        short = 33000 <= port < 33200 and ((port - 33000) // 2) % 10 != 0
        locality[("short" if short else "live", *key[-2:])] += 1
        if port not in cases or key[:4] != cases[port][0][:4]:
            problems.append(("identity", port, key, cases.get(port)))
        elif key[-2:] != cases[port][0][-2:] and not (short and key[-2:] == (2, 2)):
            problems.append(("locality", port, key, cases[port]))
        totals[port] = [x+y for x, y in zip(totals[port], counts)]
        created[port].add(context)
        reports[port] += 1

    packets = octets = 0
    for p, (key, count) in cases.items():
        n = observed.get(p, 0)
        size = 94 if ":" in key[1] else 74
        want = [n, n*size, n, n*(size+32)]
        packets += 2*n
        octets += n*(2*size+32)
        if not n or (count and n != count) or totals[p] != want:
            problems.append(("accounting", p, totals[p], want, "planned pairs", count))
        if len(created[p]) != 1:
            problems.append(("creation time count", p, len(created[p])))
    if set(observed) != set(cases) or reports[32200] < 2:
        problems.append("unexpected sender ports or missing periodic control reports")
    sums = [sum(col) for col in zip(*totals.values())]
    print("Locality by window", dict(locality))
    print("Control reports", reports[32200], "control directional totals", totals[32200])
    print("FARs", sum(reports.values()), "directional totals", sums)
    print("Status", status, "STOP", stops, "MAR packets, bytes, creations, drops", mar)
    print("Expected packets, bytes, creations, drops", [packets, octets, len(cases), 0])
    if tracked:
        print("MAR allocation snapshots first and last", tracked[0], tracked[-1])
    if not status or stops != 1 or mar != [packets, octets, len(cases), 0]:
        problems.append("management accounting or STOP")
    if problems:
        for problem in problems[:15]:
            print("FAIL", problem)
        raise SystemExit(f"{len(problems)} discrepancies")
    print("PASS: 100 veth cycles, control, locality, flow identity, directional and management totals")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
