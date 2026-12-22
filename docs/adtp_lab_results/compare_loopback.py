#!/usr/bin/env python3
"""Compare rounds of adtp_bench output (DIR/base_N.txt against DIR/new_N.txt).

usage: compare_loopback.py DIR
Prints medians with their ranges. A change is flagged only when the two ranges do not overlap.
"""
import pathlib
import re
import statistics
import sys


def parse(path):
    scenario = "?"
    for line in path.read_text().splitlines():
        if m := re.match(r"=== Scenario (\d+)", line):
            scenario = m[1]
        elif m := re.match(r"\s+\[(.+?)\s*\]\s+([\d.]+) Mbps", line):
            yield (f"S{scenario} {m[1]} Mbps", True), float(m[2])
        elif m := re.match(r"\s+\[S7 (.+?)\].*ramp>=10% in (-?\d+)ms.*fall=0% in (-?\d+)ms", line):
            for name, value in (("FEC ramp ms", m[2]), ("FEC fall ms", m[3])):
                # The benchmark prints -1 when the threshold was never reached.
                yield (f"S7 {m[1]} {name}", False), float(value) if float(value) >= 0 else float("inf")


def main():
    rows = {}
    for side in ("base", "new"):
        files = sorted(pathlib.Path(sys.argv[1]).glob(f"{side}_*.txt"))
        if not files:
            sys.exit(f"no {side}_*.txt in {sys.argv[1]}")
        for path in files:
            for key, value in parse(path):
                rows.setdefault(key, {"base": [], "new": []})[side].append(value)
    print("| test | base | new | change | base range | new range | verdict |")
    print("|---|---|---|---|---|---|---|")
    for (name, higher_better), v in rows.items():
        a, b = v["base"], v["new"]
        if not a or not b:
            print(f"| {name} | | | | | | only in {'base' if a else 'new'} |")
            continue
        ma, mb = statistics.median(a), statistics.median(b)
        verdict = ""
        if min(b) > max(a) or max(b) < min(a):
            verdict = "better" if (min(b) > max(a)) == higher_better else "**WORSE**"
        change = f"{100 * (mb / ma - 1):+.1f}%" if 0 < ma < float("inf") else "n/a"
        print(f"| {name} | {ma:.2f} | {mb:.2f} | {change} | {min(a):.2f}-{max(a):.2f} | {min(b):.2f}-{max(b):.2f} | {verdict} |")


main()
