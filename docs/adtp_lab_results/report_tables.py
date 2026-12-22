#!/usr/bin/env python3
"""Print the tables of docs/adtp_adaptive_recovery_report.md from the result JSON files.

usage: python3 docs/adtp_lab_results/report_tables.py   (from the repository root)
"""
import json, os, subprocess, sys

D = os.path.dirname(os.path.abspath(__file__))

def load(rel):
    out = {}
    for sc in json.load(open(os.path.join(D, rel))):
        s = sc["seeds"]
        n = len(s)
        m = lambda f: sum(f(x) for x in s) / n
        nw = len(s[0]["workloads"])
        rec = [x["recovery_ms"] for x in s if x["recovery_ms"] is not None]
        out[sc["scenario"]] = dict(
            n=n, done=sum(x["complete"] for x in s), bound=sc["bound_goodput_mbps"],
            bound_ovh=sc["bound_overhead"], good=m(lambda x: x["goodput_mbps"]),
            goods=[x["goodput_mbps"] for x in s], ovh=m(lambda x: x["overhead"]),
            p50=[m(lambda x, i=i: x["workloads"][i]["p50_ms"]) for i in range(nw)],
            p99=[m(lambda x, i=i: x["workloads"][i]["p99_ms"]) for i in range(nw)],
            p999=[m(lambda x, i=i: x["workloads"][i]["p999_ms"]) for i in range(nw)],
            rec=sum(rec) / len(rec) if rec else None)
    return out

def fmt(xs):
    return "/".join(f"{x:.0f}" for x in xs)

def ci(b, n):
    d = [y - x for x, y in zip(b["goods"], n["goods"])]
    k = len(d)
    mean = sum(d) / k
    var = sum((x - mean) ** 2 for x in d) / max(k - 1, 1)
    return mean, 1.96 * (var / k) ** 0.5

base = load("baseline/default.json")
new = load("new/default.json")

print("### Table 1: baseline / new / bound per scenario\n")
print("| scenario | bound Mbps | goodput base→new Mbps | paired Δ ± 95% CI | % of bound base→new | p50 ms base→new | p99 ms base→new | p999 ms base→new | overhead base→new (bound) | recovery ms base→new |")
print("|---|---|---|---|---|---|---|---|---|---|")
for name, b in base.items():
    n = new[name]
    d, h = ci(b, n)
    rec = "-" if b["rec"] is None else f"{b['rec']:.0f}→{n['rec']:.0f}"
    print(f"| {name} | {b['bound']:.2f} | {b['good']:.3f}→{n['good']:.3f} | {d:+.3f} ± {h:.3f} | "
          f"{100*b['good']/b['bound']:.1f}→{100*n['good']/n['bound']:.1f} | {fmt(b['p50'])}→{fmt(n['p50'])} | "
          f"{fmt(b['p99'])}→{fmt(n['p99'])} | {fmt(b['p999'])}→{fmt(n['p999'])} | "
          f"{b['ovh']:.3f}→{n['ovh']:.3f} ({b['bound_ovh']:.3f}) | {rec} |")
assert all(new[k]["done"] == new[k]["n"] and base[k]["done"] == base[k]["n"] for k in base), "incomplete runs"

print("\n### Table 2: variants against baseline (flags from compare.py, default tolerances)\n")
print("| variant | scenarios with a regression flag | with an improvement flag | mean % of bound (bulk-dominated scenarios) | mean overhead |")
print("|---|---|---|---|---|")
variants = ["baseline", "default", "legacy+exo", "analytic-noexo", "delay-model", "online", "neural", "fec-off", "retx-bbr3", "retx-auto"]
for v in variants:
    r = base if v == "baseline" else load(f"new/{v}.json")
    if v == "baseline":
        reg = imp = "-"
    else:
        out = subprocess.run([sys.executable, os.path.join(D, "compare.py"), os.path.join(D, "baseline/default.json"),
                              os.path.join(D, f"new/{v}.json")], capture_output=True, text=True).stdout
        last = out.strip().splitlines()[-1]
        reg = last.split("regression flag: ")[1].split(";")[0]
        imp = last.split("improvement flag: ")[1].split(";")[0]
    bulk = [k for k in r if r[k]["bound"] >= 1.0]
    pct = sum(100 * r[k]["good"] / r[k]["bound"] for k in bulk) / len(bulk)
    ovh = sum(x["ovh"] for x in r.values()) / len(r)
    print(f"| {v} | {reg} | {imp} | {pct:.1f} | {ovh:.3f} |")
