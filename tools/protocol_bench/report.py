#!/usr/bin/env python3
"""Markdown tables from the results of loss.py, throughput.py and tests/interop/dirtls_bench.py."""

import json
import random
import statistics
import sys
from pathlib import Path


def cell(values, digits=1):
    if not values:
        return "–"
    if len(values) == 1:
        return f"{values[0]:.{digits}f}"
    return f"{statistics.median(values):.{digits}f} ({min(values):.{digits}f}–{max(values):.{digits}f})"


def table(head, rows):
    return "\n".join("| " + " | ".join(r) + " |" for r in [head, ["---"] * len(head), *rows]) + "\n"


def errors(rows, what):
    bad = [r for r in rows if "error" in r]
    return "".join(f"- failed: {', '.join(str(r[k]) for k in what)}: {r['error'][:200]}\n" for r in bad)


def loss(rows):
    paths = {r["loss"]: r["path_mbps"] for r in rows if "path_mbps" in r}
    rows = [r for r in rows if "stack" in r]
    print("## Lossy path: 100 Mbit/s left after the loss, 60 ms each way\n")
    print("Median (min–max) of the rounds. Wire: bytes that the sender put on the wire per byte delivered.\n")
    names = list(dict.fromkeys(r["stack"] for r in rows))
    for rate in sorted(paths):
        print(f"### Loss {rate:g}% each way\n\nA flood of datagrams arrives at {paths[rate]:.1f} Mbit/s.\n")
        out = []
        for name in sorted(names, key=names.index):
            ok = [r for r in rows if r["loss"] == rate and r["stack"] == name and "error" not in r]
            get = lambda k: [r[k] for r in ok if k in r]
            out.append([name, cell(get("mbps")), cell(get("wire"), 2), cell(get("cpu_s_per_gb")), cell(get("small_ms"), 0),
                        cell(get("udp_lost"), 2), cell(get("udp_p99_ms"), 0), cell(get("udp_wire"), 2)])
        print(table(["Stack", "Download, Mbit/s", "Wire", "CPU s/GB, both ends", "64 KiB response, ms",
                     "UDP lost, %", "UDP p99, ms", "UDP wire"], out))
    traced = [r for r in rows if "trace" in r]
    if traced:
        for r in traced:
            role = r.get("trace_role", "captured")
            mbps = r.get("mbps", 0.0)
            print(f"- trace ({role}): loss {r['loss']:g}%, {r['stack']}, round {r['round']} ({mbps:.1f} Mbit/s)")
        print()
    print(errors(rows, ("loss", "stack", "round")))


def interval(new, old):
    """Ratio of the medians in percent, with a 95% bootstrap interval."""
    rng = random.Random(1)
    pick = lambda v: statistics.median(rng.choices(v, k=len(v)))
    ratios = sorted((pick(new) / pick(old) - 1) * 100 for _ in range(4000))
    return f"{(statistics.median(new) / statistics.median(old) - 1) * 100:+.0f}% [{ratios[100]:+.0f}, {ratios[3899]:+.0f}]"


def throughput(rows):
    metrics = [
        ("down_1_gbps", "Download, 1 flow, Gbit/s", 2), ("down_8_gbps", "Download, 8 flows, Gbit/s", 2),
        ("up_8_gbps", "Upload, 8 flows, Gbit/s", 2), ("down_8_cpu_s_per_gb", "Download CPU, s/GB", 2),
        ("up_8_cpu_s_per_gb", "Upload CPU, s/GB", 2), ("down_8_server_cores", "Server CPUs in use, download (of 2)", 2),
        ("conns_per_s", "New connections/s", 0), ("cpu_ms_per_conn", "CPU per connection, ms", 2),
        ("idle_mib", "Memory, idle, MiB", 1), ("bulk_peak_mib", "Memory, peak of the transfers, MiB", 1),
        ("held_mib", "Memory, 1000 open connections, MiB", 1),
    ]
    print("## Throughput and memory: one CPU for the core\n")
    print("Median (min–max) of the rounds. The core under test is the client in front of the same sing-box server.\n")
    for protocol in dict.fromkeys(r["protocol"] for r in rows):
        by = {}
        for r in rows:
            if r["protocol"] == protocol and "error" not in r:
                by.setdefault(r["core"], []).append(r)
        others = [c for c in by if c != "calibox"]
        print(f"### {protocol}\n")
        out = [[label, *(cell([r[key] for r in by[c]], digits) for c in by)] for key, label, digits in metrics]
        print(table(["", *by], out))
        if "calibox" in by and len(by["calibox"]) > 2:
            get = lambda c, k: [r[k] for r in by[c]]
            print("calibox against each, with a 95% interval:\n")
            print(table(["", *others], [[label, *(interval(get("calibox", k), get(c, k)) for c in others)]
                                        for k, label, _ in metrics if "server" not in k]))
    print(errors(rows, ("protocol", "core", "round")))


def dirtls(result):
    s, meta = result["summary"], result["meta"]
    names = {"direct": "Direct", "dirtls": "DirTLS", "reality-vision": "REALITY + Vision", "xray": "Xray REALITY + Vision"}
    show = lambda v, d: f"{v['median']:.{d}f} ({v['min']:.{d}f}–{v['max']:.{d}f})"
    print(f"## DirTLS and REALITY + Vision\n\n{meta['calibox']}; {meta['xray']}. {meta['cpu']}, Linux {meta['kernel']}. "
          f"Median (min–max) of {meta['rounds']} rounds. The payload is TLS 1.3.\n")
    out = [[f"First byte of a new connection, {meta['rtt_ms']:g} ms RTT, ms", *(show(s[v]["ttfb_ms"], 1) for v in names)]]
    for case, label in (("down_1", "Download, 1 flow"), ("down_4", "Download, 4 flows"), ("up_4", "Upload, 4 flows")):
        out.append([f"{label}, Gbit/s", *(show(s[v][case]["gbps"], 1) for v in names)])
        for role in ("client", "server"):
            key = f"{role}_cpu_s_per_gib"
            out.append([f"{label}, {role} CPU s/GiB", *(show(s[v][case][key], 2) if key in s[v][case] else "–" for v in names)])
    for role in ("client", "server"):
        key = f"{role}_peak_rss_mib"
        out.append([f"{role.capitalize()} peak memory, MiB", *(show(s[v]["up_4"][key], 1) if key in s[v]["up_4"] else "–" for v in names)])
    print(table(["", *names.values()], out))


def main():
    folder = Path(sys.argv[1])
    for kind, show in (("loss", loss), ("throughput", throughput)):
        rows = [r for p in sorted(folder.rglob(f"{kind}-*.json")) for r in json.loads(p.read_text())]
        if rows:
            show(rows)
    for p in sorted(folder.rglob("dirtls.json")):
        dirtls(json.loads(p.read_text()))


if __name__ == "__main__":
    main()
