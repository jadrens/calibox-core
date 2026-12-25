#!/usr/bin/env python3
"""Check the emulator against known traffic: validate.py PATHBENCH [LOCK COMMAND...]"""

import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
tool, lock = os.path.abspath(sys.argv[1]), sys.argv[2:]


def cells(*specs):
    base = {"pathbench": tool, "stack": {"kind": "tcp", "cc": ""}}
    r = subprocess.run([*lock, sys.executable, str(HERE / "run.py"), "_batch"], stdout=subprocess.PIPE, text=True,
                       input=json.dumps([{**base, "key": "v", **s} for s in specs]))
    out = [json.loads(x) for x in r.stdout.splitlines()]
    for c in out:
        if "error" in c:
            sys.exit(c["error"])
    return out


def path(**kw):
    return {"rate": 100, "delay": "60ms", "queue": "120ms", "seed": 1, **kw}


def udp(pps, secs=8, size=1000):
    return {"work": {"kind": "datagrams", "pps": pps, "size": size, "secs": secs}}


def seen(c):
    """Share lost, mean run of lost packets, and one-way delay in ms (p1, median, p99)."""
    u = c["out"]
    got = {s: d for s, d in u["arrived"]}
    runs, run = [], 0
    for i in range(u["sent"] + 1):
        if i in got or i == u["sent"]:
            if run:
                runs.append(run)
            run = 0
        else:
            run += 1
    d = sorted(got.values())
    q = [d[int(len(d) * x)] / 1000 for x in (0.01, 0.5, 0.99)]
    return 1 - len(got) / u["sent"], sum(runs) / max(len(runs), 1), q


print("| check | expected | seen |\n|---|---|---|")
specs = [("delay, no loss", path(), 0, 0), ("5% loss", path(loss=5), 5, 1 / 0.95),
         ("30% loss", path(loss=30), 30, 1 / 0.7), ("10% loss in bursts of 8", path(loss=10, burst=8), 10, 8)]
for (name, _, p, b), c in zip(specs, cells(*({"path": s[1], **udp(2000)} for s in specs))):
    lost, burst, q = seen(c)
    print(f"| {name} | {p}% lost, runs of {b:.2f}, 60 ms | {100 * lost:.2f}%, {burst:.2f}, p1/p50/p99 {q[0]:.2f}/{q[1]:.2f}/{q[2]:.2f} ms |")
over, before, after, pol = cells({"path": path(), **udp(15000)},
                                 {"path": path(rate=10, loss=20, **{"loss-before-queue": True}), **udp(3000)},
                                 {"path": path(rate=10, loss=20), **udp(3000)},
                                 {"path": path(rate=100, queue=2, policer="6ms"), **udp(15000)})
wire = 1000 + 28 + 14
for name, c, rate, share in (("120 Mbit/s offered to 100", over, 100, 1), ("20% loss before a full 10 Mbit/s", before, 10, 1),
                             ("20% loss behind it", after, 10, 0.8)):
    u, lost_q = c["out"], seen(c)
    mbps = len(u["arrived"]) * wire * 8 / ((u["end"] - u["start"]) / 1e9 + 0.12) / 1e6
    print(f"| {name} | {rate * share:.0f} Mbit/s delivered, 180 ms | {mbps:.1f} Mbit/s, median {lost_q[2][1]:.1f} ms |")
u, lost_q = pol["out"], seen(pol)
pol_mbps = len(u["arrived"]) * wire * 8 / ((u["end"] - u["start"]) / 1e9 + 0.12) / 1e6
print(f"| policer 100 Mbit/s (6 ms bucket) | <=100 Mbit/s, 60 ms | {pol_mbps:.1f} Mbit/s, p50/p99 {lost_q[2][1]:.1f}/{lost_q[2][2]:.1f} ms |")
for rate in (1000, 3000):
    c, = cells({"stack": {"kind": "tcp", "cc": "bbr"}, "path": path(rate=rate, delay="5ms", queue="20ms"), "work": {"kind": "download", "secs": 6}})
    b = c["out"]["bytes"][40:-1]
    print(f"| emulator limit, TCP at {rate} Mbit/s | about {rate * 1448 / 1514:.0f} | {sum(b) * 8 / len(b) / 50e3:.0f} Mbit/s |")
