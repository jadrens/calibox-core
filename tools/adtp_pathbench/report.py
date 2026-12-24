#!/usr/bin/env python3
"""Markdown tables from run.py results: median over seeds, with the range. report.py FILE..."""

import gzip
import json
import sys
from bisect import bisect_right
from collections import defaultdict
from statistics import median

WARM = 5.0  # seconds of a datagram stream left out of its main figures


def counters(trace, a, b):
    """What the emulator counted between two instants, per direction."""
    ts = [r[0] for r in trace]
    i, j = (max(bisect_right(ts, x) - 1, 0) for x in (a, b))
    d = [y - x for x, y in zip(trace[i], trace[j])]
    names = ("in", "bytes", "lost", "overflow")
    return dict(zip(names, d[1:5])), dict(zip(names, d[6:10]))


def bulk(c):
    b, w = c["out"], c["out"]["bin_ns"] / 1e9
    x = [n * 8 / w / 1e6 for n in b["bytes"][:-1]]
    steady = sum(x[len(x) // 2:]) / (len(x) - len(x) // 2)
    k = int(1 / w)
    t90 = next((i * w for i in range(len(x) - k) if sum(x[i:i + k]) / k >= 0.9 * steady), float("nan"))
    got = sum(b["bytes"])
    down, up = counters(c["trace"], b["start"], b["end"])
    return {"Mbit/s": steady, "whole": sum(x) / len(x), "t90 s": t90,
            "cost": down["bytes"] / got, "back": up["bytes"] / got, "queue drops": down["overflow"],
            "CPU s/GB": sum(b["cpu_s"]) / got * 1e9}


def udp(c):
    u = c["out"]
    base = float(c["spec"]["path"]["delay"][:-2])
    first = {}
    for s, d in u["arrived"]:
        first.setdefault(s, d / 1000 - base)
    skip = int(WARM * u["pps"])
    n = u["sent"] - skip
    late = sorted(d for s, d in first.items() if s >= skip)
    at = lambda q: late[min(int(q * n), len(late) - 1)] if int(q * n) < len(late) else float("inf")
    _, up = counters(c["trace"], u["start"] + WARM * 1e9, u["end"] + 0.1e9)
    warm = sum(1 for s in first if s < skip)
    return {"lost %": 100 * (1 - len(late) / n), "lost or +50 ms %": 100 * (1 - bisect_right(late, 50) / n),
            "first 5 s lost %": 100 * (1 - warm / skip),
            "cost": up["bytes"] / (n * u["size"]), "added p50 ms": at(0.5), "p99 ms": at(0.99), "p99.9 ms": at(0.999)}


def num(v):
    return f"{v:.0f}" if abs(v) >= 100 else f"{v:.1f}" if abs(v) >= 10 else f"{v:.2f}"


def fetch(c):
    q = sorted(c["out"]["small_ms"])
    return {"p50 ms": q[len(q) // 2], "p90 ms": q[len(q) * 9 // 10], "max ms": q[-1], "failed": c["out"]["small_failed"]}


def main():
    groups, order = defaultdict(list), {}
    for f in sys.argv[1:]:
        for line in gzip.open(f, "rt"):
            c = json.loads(line)
            if "error" in c or "pps" not in c["out"] and c["spec"]["stack"]["kind"] == "probe":
                continue
            suite, path, stack, _ = c["spec"]["key"].split("/")
            order.setdefault((suite, path), len(order))
            row = {"download": bulk, "fetch": fetch, "datagrams": udp}[c["spec"]["work"]["kind"]](c)
            groups[suite, path, stack].append((row, max(c["load"])))
    head = None
    for (suite, path, stack), cells in sorted(groups.items(), key=lambda g: (g[0][0], order[g[0][:2]], g[0][2])):
        cols = list(cells[0][0])
        if head != (suite, path):
            head = (suite, path)
            print(f"\n### {suite} · {path}\n\n| stack | n | {' | '.join(cols)} | load |")
            print("|---" * (len(cols) + 3) + "|")
        out = []
        for c in cols:
            v = [row[c] for row, _ in cells]
            out.append(num(median(v)) + (f" ({num(min(v))}–{num(max(v))})" if min(v) != max(v) else ""))
        print(f"| {stack} | {len(cells)} | {' | '.join(out)} | {max(x for _, x in cells):.0f} |")


main()
