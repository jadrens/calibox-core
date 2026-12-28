#!/usr/bin/env python3
"""Markdown summary from throughput-*.json, profile-*.json, loss-*.json and dirtls.json."""

import json
import random
import statistics
import sys
from collections import Counter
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
    return "".join(f"- failed: {', '.join(str(r.get(k, '?')) for k in what)}: {r['error'][:240]}\n" for r in bad)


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
            out.append(
                [
                    name,
                    cell(get("mbps")),
                    cell(get("wire"), 2),
                    cell(get("cpu_s_per_gb")),
                    cell(get("small_ms"), 0),
                    cell(get("udp_lost"), 2),
                    cell(get("udp_p99_ms"), 0),
                    cell(get("udp_wire"), 2),
                ]
            )
        print(
            table(
                [
                    "Stack",
                    "Download, Mbit/s",
                    "Wire",
                    "CPU s/GB, both ends",
                    "64 KiB response, ms",
                    "UDP lost, %",
                    "UDP p99, ms",
                    "UDP wire",
                ],
                out,
            )
        )
    print(errors(rows, ("loss", "stack", "round")))


def interval(new, old):
    """Ratio of the medians in percent, with a 95% bootstrap interval."""
    if not new or not old or any(v == 0 for v in old):
        return "–"
    rng = random.Random(1)
    pick = lambda v: statistics.median(rng.choices(v, k=len(v)))
    ratios = sorted((pick(new) / pick(old) - 1) * 100 for _ in range(4000))
    return f"{(statistics.median(new) / statistics.median(old) - 1) * 100:+.1f}% [{ratios[100]:+.1f}, {ratios[3899]:+.1f}]"


def bottleneck_tag(trials, prefix):
    if not prefix:
        return ""
    b_key = f"{prefix}_core_bottleneck"
    r_key = f"{prefix}_bottleneck"
    flags = [r[b_key] for r in trials if b_key in r]
    if not flags:
        return ""
    non_core = [r.get(r_key, "other") for r in trials if not r.get(b_key, True)]
    if len(non_core) * 2 >= len(flags):
        top_reason = Counter(non_core).most_common(1)[0][0]
        return f" *(非内核瓶颈: {top_reason})*"
    if non_core:
        return f" *(部分轮次非内核瓶颈: {len(non_core)}/{len(flags)})*"
    return ""


def throughput(rows):
    metrics = [
        ("down_gbps", "Download, 1 flow, Gbit/s", 2, "down"),
        ("down_cpu_s_per_gb", "Download core CPU, s/GB", 3, "down"),
        ("down_peak_mib", "Download peak memory (VmHWM), MiB", 1, None),
        ("up_gbps", "Upload, 1 flow (origin-counted), Gbit/s", 2, "up"),
        ("up_cpu_s_per_gb", "Upload core CPU, s/GB", 3, "up"),
        ("conns_per_s", "New connections/s (1500 conns, c=16, 1B)", 0, "crr"),
        ("cpu_ms_per_conn", "Core CPU per new connection, ms", 3, "crr"),
        ("crr_p99_ms", "New connection p99, ms", 2, "crr"),
        ("rr_tps", "64B request/response, tx/s", 0, "rr"),
        ("rr_p99_us", "64B request/response p99, us", 1, "rr"),
        ("rr_cpu_us_per_tx", "64B request/response core CPU, us/tx", 2, "rr"),
        ("idle_mib", "Memory, idle (VmRSS), MiB", 1, None),
        ("held_mib", "Memory, 1000 open connections (VmRSS), MiB", 1, None),
    ]
    workloads = [
        ("down", "Download (1 flow)"),
        ("up", "Upload (1 flow)"),
        ("crr", "New connections (1500, c=16)"),
        ("rr", "64B request/response"),
    ]

    print("## Throughput, new connections, 64B RR and memory (1 CPU for core)\n")
    print(
        "Median (min–max) across alternating rounds on the same runner. "
        "标有 *(非内核瓶颈: ...)* 的项瓶颈不在被测内核，不能当成被测内核的成绩。\n"
    )

    for protocol in dict.fromkeys(r["protocol"] for r in rows if "protocol" in r):
        by = {}
        for r in rows:
            if r["protocol"] == protocol and "error" not in r:
                by.setdefault(r["core"], []).append(r)
        if not by:
            continue
        core_order = [c for c in ("calibox", "calibox-base") if c in by] + [
            c for c in by if c not in ("calibox", "calibox-base")
        ]
        by = {c: by[c] for c in core_order}
        others = [c for c in core_order if c != "calibox"]
        print(f"### {protocol}\n")

        out = []
        for key, label, digits, prefix in metrics:
            if not any(key in r for trials in by.values() for r in trials):
                continue
            row_cells = [label]
            for c in by:
                vals = [r[key] for r in by[c] if key in r]
                row_cells.append(cell(vals, digits) + bottleneck_tag(by[c], prefix))
            out.append(row_cells)
        print(table(["Metric", *by], out))

        cpu_rows = []
        for prefix, w_label in workloads:
            ck = f"{prefix}_core_cores"
            if not any(ck in r for trials in by.values() for r in trials):
                continue
            for c, trials in by.items():
                sample = trials[0]
                c_lim = sample.get("core_cpu_limit", 1)
                s_lim = sample.get("server_cpu_limit", 0)
                cl_lim = sample.get("client_cpu_limit", 1)
                or_lim = sample.get("origin_cpu_limit", 1)
                shared = sample.get("shared_load_cpu", False)

                flags = [r.get(f"{prefix}_core_bottleneck", True) for r in trials]
                reasons = [r.get(f"{prefix}_bottleneck", "core") for r in trials]
                core_ok_cnt = sum(1 for f in flags if f)
                top_reason = Counter(reasons).most_common(1)[0][0]
                if core_ok_cnt == len(flags):
                    verdict = "YES (core)"
                elif core_ok_cnt * 2 >= len(flags):
                    verdict = f"PARTIAL ({core_ok_cnt}/{len(flags)} rounds; {top_reason})"
                else:
                    verdict = f"**NO — 不能当成内核成绩** ({top_reason})"

                server_str = (
                    f"{cell([r[f'{prefix}_server_cores'] for r in trials], 2)} / {s_lim}"
                    if s_lim > 0
                    else "– (no server)"
                )
                shared_note = " (shared CPU)" if shared else ""
                cpu_rows.append(
                    [
                        w_label,
                        c,
                        f"{cell([r[f'{prefix}_core_cores'] for r in trials], 2)} / {c_lim}",
                        server_str,
                        f"{cell([r[f'{prefix}_client_cores'] for r in trials], 2)} / {cl_lim}{shared_note}",
                        f"{cell([r[f'{prefix}_origin_cores'] for r in trials], 2)} / {or_lim}{shared_note}",
                        verdict,
                    ]
                )
        if cpu_rows:
            print(f"#### {protocol} — 各进程 CPU 占用（核数）与瓶颈判定\n")
            print(
                table(
                    ["Workload", "Core", "Core CPU", "Server CPU", "Client CPU", "Origin CPU", "Core is bottleneck?"],
                    cpu_rows,
                )
            )

        if "calibox" in by and others and len(by["calibox"]) > 2:
            get = lambda c, k: [r[k] for r in by[c] if k in r]
            cmp_rows = []
            for k, label, _, prefix in metrics:
                if not get("calibox", k):
                    continue
                cells = [label]
                for c in others:
                    tag = ""
                    if bottleneck_tag(by["calibox"], prefix) or bottleneck_tag(by[c], prefix):
                        tag = " *(含非内核瓶颈)*"
                    cells.append(interval(get("calibox", k), get(c, k)) + tag)
                cmp_rows.append(cells)
            print(f"#### {protocol} — calibox 相对差值（中位数比值与 95% 置信区间）\n")
            print(table(["Metric", *others], cmp_rows))

    err_text = errors(rows, ("protocol", "core", "round"))
    if err_text:
        print(err_text)


def profiles(items):
    w_names = {
        "down": "Download (1 flow)",
        "up": "Upload (1 flow)",
        "crr": "New connections (1500 conns, c=16, 1B)",
    }
    print("## Profile: `perf record -g` (平铺前 40 符号 + 调用图前 60 行) 与 `strace -c -f` 系统调用计数\n")
    print(
        "- `calibox` 使用开启符号表的 release 构建（未 strip）；`concord` 为官方 `v0.1.1+3` 发布二进制（上游默认 strip 用户态符号，保留动态符号与内核态采样）。\n"
    )
    for item in items:
        proto = item["protocol"]
        ksym = item.get("kernel_symbols", {})
        print(f"### Profile — {proto}\n")
        print(f"- 内核符号状态：{ksym.get('note', 'unknown')} (`perf`: `{item.get('perf_bin', 'perf')}`)\n")

        cases = item.get("cases", [])
        for wl in ("down", "up", "crr"):
            wl_cases = {c["core"]: c for c in cases if c.get("workload") == wl}
            if not wl_cases:
                continue
            print(f"#### {proto} / {w_names.get(wl, wl)}\n")

            strace_cores = [c for c in ("calibox", "concord") if c in wl_cases and "strace" in wl_cases[c]]
            if strace_cores:
                unit = wl_cases[strace_cores[0]]["strace"]["unit"]
                digits = 2 if unit == "conn" else 0
                all_names = []
                maps = {}
                for c in strace_cores:
                    st = wl_cases[c]["strace"]
                    maps[c] = {r["syscall"]: r for r in st["syscalls"]}
                    for r in st["syscalls"]:
                        if r["syscall"] not in all_names:
                            all_names.append(r["syscall"])
                all_names.sort(
                    key=lambda s: max(maps[c].get(s, {}).get("per_unit", 0.0) for c in strace_cores),
                    reverse=True,
                )
                s_rows = [
                    [
                        "**TOTAL**",
                        *(
                            f"**{wl_cases[c]['strace']['total_per_unit']:.{digits}f}** "
                            f"({wl_cases[c]['strace']['total_calls']} calls / "
                            f"{wl_cases[c]['strace']['amount']:.3f} {unit})"
                            for c in strace_cores
                        ),
                    ]
                ]
                for sc in all_names[:20]:
                    row = [f"`{sc}`"]
                    for c in strace_cores:
                        entry = maps[c].get(sc)
                        if entry:
                            err_note = f", {entry['errors']} err" if entry["errors"] else ""
                            row.append(f"{entry['per_unit']:.{digits}f} ({entry['calls']}{err_note})")
                        else:
                            row.append("0")
                    s_rows.append(row)
                print(f"##### `strace -c -f` — 每个 `{unit}` 的系统调用次数\n")
                print(table(["Syscall", *(f"{c} (calls/{unit})" for c in strace_cores)], s_rows))

            for c in ("calibox", "concord"):
                if c not in wl_cases:
                    continue
                case = wl_cases[c]
                if "strace_error" in case:
                    print(f"- `{c}` strace error: `{case['strace_error']}`\n")
                if "perf_error" in case:
                    print(f"- `{c}` perf error: `{case['perf_error']}`\n")
                if "perf" in case:
                    p = case["perf"]
                    extra = "（检测到未解析的 `[kernel.kallsyms] [unknown]` 内核帧）" if p.get("unresolved_kernel_frames") else ""
                    if p.get("flat40"):
                        print(f"##### `perf report -g none` 平铺前 40 符号 — `{c}` ({proto} / {wl}){extra}\n")
                        print(f"```text\n{p['flat40']}\n```\n")
                    print(f"##### `perf report` 调用图前 60 行 — `{c}` ({proto} / {wl}){extra}\n")
                    print(f"```text\n{p['top60']}\n```\n")


def dirtls(result):
    s, meta = result["summary"], result["meta"]
    names = {
        "direct": "Direct",
        "dirtls": "DirTLS",
        "reality-vision": "REALITY + Vision",
        "xray": "Xray REALITY + Vision",
    }
    show = lambda v, d: f"{v['median']:.{d}f} ({v['min']:.{d}f}–{v['max']:.{d}f})"
    print(
        f"## DirTLS and REALITY + Vision\n\n{meta['calibox']}; {meta['xray']}. {meta['cpu']}, Linux {meta['kernel']}. "
        f"Median (min–max) of {meta['rounds']} rounds. The payload is TLS 1.3.\n"
    )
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
    prof_items = [json.loads(p.read_text()) for p in sorted(folder.rglob("profile-*.json"))]
    if prof_items:
        profiles(prof_items)
    for p in sorted(folder.rglob("dirtls.json")):
        dirtls(json.loads(p.read_text()))


if __name__ == "__main__":
    main()
