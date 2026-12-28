#!/usr/bin/env python3
"""CPU call-graph profiling (perf record -g) and syscall counting (strace -c -f) for calibox vs Concord."""

import argparse
import glob
import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from throughput import (
    PROTOCOLS,
    OriginProc,
    Proc,
    core_command,
    cpu_layout,
    free_port,
    make_certificate,
    resolve_loadgen,
    run_loadgen,
    server_config,
    wait_proxy_ready,
)

WORKLOADS = ("down", "up", "crr")


def resolve_perf_bin():
    direct = shutil.which("perf")
    if direct:
        probe = subprocess.run([direct, "--version"], capture_output=True, text=True)
        if probe.returncode == 0:
            return direct
    for candidate in sorted(glob.glob("/usr/lib/linux-tools/*/perf"), reverse=True):
        if os.access(candidate, os.X_OK):
            probe = subprocess.run([candidate, "--version"], capture_output=True, text=True)
            if probe.returncode == 0:
                return candidate
    raise RuntimeError("working perf binary not found (install linux-tools-common / linux-tools-generic)")


def read_sysctl(path):
    try:
        return Path(path).read_text().strip()
    except OSError as err:
        return f"unavailable ({err})"


def check_kernel_symbols():
    kptr = read_sysctl("/proc/sys/kernel/kptr_restrict")
    paranoid = read_sysctl("/proc/sys/kernel/perf_event_paranoid")
    nonzero_kallsyms = False
    kallsyms_readable = False
    try:
        with open("/proc/kallsyms", "r", encoding="utf-8", errors="replace") as f:
            for _ in range(64):
                line = f.readline()
                if not line:
                    break
                kallsyms_readable = True
                parts = line.split()
                if parts and parts[0].strip("0"):
                    nonzero_kallsyms = True
                    break
    except OSError:
        kallsyms_readable = False

    vmlinux = any(
        Path(p).is_file()
        for p in (
            f"/usr/lib/debug/boot/vmlinux-{os.uname().release}",
            f"/boot/vmlinux-{os.uname().release}",
        )
    )
    if nonzero_kallsyms:
        note = (
            f"/proc/kallsyms 地址可读 (kptr_restrict={kptr}, perf_event_paranoid={paranoid})；"
            + ("已检测到 vmlinux 调试镜像" if vmlinux else "无 vmlinux DWARF 镜像，内核态仅函数级符号无内联行号")
        )
    elif kallsyms_readable:
        note = (
            f"内核符号受限：/proc/kallsyms 地址全被屏蔽为 0 (kptr_restrict={kptr}, "
            f"perf_event_paranoid={paranoid})，内核态采样可能无法解析符号"
        )
    else:
        note = f"内核符号不可读：无法打开 /proc/kallsyms (kptr_restrict={kptr}, perf_event_paranoid={paranoid})"

    return {
        "available": nonzero_kallsyms,
        "vmlinux_debug": vmlinux,
        "kptr_restrict": kptr,
        "perf_event_paranoid": paranoid,
        "kernel_release": os.uname().release,
        "note": note,
    }


def helper_cpus(all_cpus, layout):
    used = set(layout["core"]) | set(layout["server"]) | set(layout["client"]) | set(layout["origin"])
    idle = [c for c in all_cpus if c not in used]
    if idle:
        return set(idle)
    rest = [c for c in all_cpus if c not in set(layout["core"])]
    return set(rest) if rest else set(all_cpus)


def wait_strace_attached(core_pid, timeout_s=5.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        tasks = list(Path(f"/proc/{core_pid}/task").glob("*/status"))
        if tasks:
            all_traced = True
            for status_file in tasks:
                try:
                    text = status_file.read_text()
                except OSError:
                    continue
                traced = False
                for line in text.splitlines():
                    if line.startswith("TracerPid:"):
                        traced = int(line.split()[1]) != 0
                        break
                if not traced:
                    all_traced = False
                    break
            if all_traced:
                return
        time.sleep(0.01)
    raise RuntimeError(f"timed out waiting for strace to attach to pid {core_pid}")


def parse_strace_summary(raw_text, amount):
    rows = []
    for line in raw_text.splitlines():
        s = line.strip()
        if not s or s.startswith("% time") or s.startswith("------"):
            continue
        parts = s.split()
        if len(parts) < 4 or parts[-1] == "total":
            continue
        try:
            pct = float(parts[0])
            seconds = float(parts[1])
            usecs = int(parts[2])
            calls = int(parts[3])
            errors = int(parts[4]) if len(parts) >= 6 else 0
            name = parts[-1]
        except ValueError:
            continue
        rows.append(
            {
                "syscall": name,
                "pct_time": pct,
                "seconds": seconds,
                "usecs_per_call": usecs,
                "calls": calls,
                "errors": errors,
                "per_unit": calls / amount if amount > 0 else 0.0,
            }
        )
    rows.sort(key=lambda r: r["calls"], reverse=True)
    total_calls = sum(r["calls"] for r in rows)
    total_errors = sum(r["errors"] for r in rows)
    return {
        "total_calls": total_calls,
        "total_errors": total_errors,
        "total_per_unit": total_calls / amount if amount > 0 else 0.0,
        "syscalls": rows,
    }


def start_pair(name, protocol, args, origin, layout, folder):
    port, listen, server = free_port(), free_port(), None
    home = Path(tempfile.mkdtemp(dir=folder))
    if protocol != "direct":
        (home / "server.json").write_text(json.dumps(server_config(protocol, port, folder)))
        server = Proc([args.bins / "sing-box", "run", "-c", home / "server.json"], layout["server"], port, home, "server")
    cmd = core_command(name, protocol, listen, port, folder, home, args.calibox, None, args.bins)
    core = Proc(cmd, layout["core"], listen, home, name)
    wait_proxy_ready(args.loadgen, layout["client"], listen, origin.ports["crr"])
    return home, listen, core, server


def warmup_workload(workload, args, listen, origin, layout, core, server):
    server_pid = server.pid if server else None
    if workload == "crr":
        run_loadgen(
            args.loadgen,
            "crr",
            layout["client"],
            listen,
            origin.ports["crr"],
            core.pid,
            origin.pid,
            server_pid,
            ("--conns", 150, "--concurrency", 16, "--warmup", 0),
        )
    else:
        run_loadgen(
            args.loadgen,
            workload,
            layout["client"],
            listen,
            origin.ports[workload],
            core.pid,
            origin.pid,
            server_pid,
            ("--flows", 1, "--warmup-ms", 0, "--duration-ms", 250),
        )


def run_perf_case(perf_bin, name, protocol, workload, args, origin, layout, tool_cpus, folder):
    home, listen, core, server = start_pair(name, protocol, args, origin, layout, folder)
    perf_data = home / "perf.data"
    perf_err = open(home / "perf.err", "w+")
    perf_proc = None
    try:
        warmup_workload(workload, args, listen, origin, layout, core, server)
        env = {**os.environ, "LC_ALL": "C", "COLUMNS": "160"}
        perf_proc = subprocess.Popen(
            [perf_bin, "record", "-F", "999", "-g", "-p", str(core.pid), "-o", str(perf_data)],
            stdout=perf_err,
            stderr=perf_err,
            env=env,
            preexec_fn=lambda: os.sched_setaffinity(0, set(tool_cpus)),
        )
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if perf_proc.poll() is not None:
                perf_err.seek(0)
                raise RuntimeError(f"perf record exited early: {perf_err.read()[-800:]}")
            if perf_data.exists() and perf_data.stat().st_size > 0:
                break
            time.sleep(0.05)
        time.sleep(0.1)

        server_pid = server.pid if server else None
        if workload == "crr":
            load = run_loadgen(
                args.loadgen,
                "crr",
                layout["client"],
                listen,
                origin.ports["crr"],
                core.pid,
                origin.pid,
                server_pid,
                ("--conns", args.perf_conns, "--concurrency", 16, "--warmup", 0),
            )
        else:
            load = run_loadgen(
                args.loadgen,
                workload,
                layout["client"],
                listen,
                origin.ports[workload],
                core.pid,
                origin.pid,
                server_pid,
                ("--flows", 1, "--warmup-ms", 100, "--duration-ms", int(round(args.perf_secs * 1000))),
            )

        perf_proc.send_signal(signal.SIGINT)
        perf_proc.wait(20)
        perf_proc = None

        rep = subprocess.run(
            [
                perf_bin,
                "report",
                "--stdio",
                "--no-children",
                "--show-nr-samples",
                "--percent-limit",
                "0.2",
                "-i",
                str(perf_data),
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        text = rep.stdout if rep.stdout.strip() else (rep.stdout + "\n" + rep.stderr)
        lines = text.splitlines()[:60]
        unresolved_kernel = any("[kernel.kallsyms]" in ln and "[unknown]" in ln for ln in lines)

        flat_rep = subprocess.run(
            [
                perf_bin,
                "report",
                "--stdio",
                "--no-children",
                "--show-nr-samples",
                "-g",
                "none",
                "--percent-limit",
                "0.1",
                "-i",
                str(perf_data),
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        flat_text = (
            flat_rep.stdout
            if flat_rep.stdout.strip()
            else (flat_rep.stdout + "\n" + flat_rep.stderr)
        )
        flat_headers = []
        flat_syms = []
        for ln in flat_text.splitlines():
            s = ln.strip()
            if not s:
                continue
            if s.startswith("#"):
                if any(k in s for k in ("Samples:", "Event count", "Overhead")):
                    flat_headers.append(ln)
                continue
            flat_syms.append(ln)
            if len(flat_syms) >= 40:
                break

        return {
            "flat40": "\n".join([*flat_headers, *flat_syms]),
            "top60": "\n".join(lines),
            "unresolved_kernel_frames": unresolved_kernel,
            "load": load,
        }
    finally:
        if perf_proc and perf_proc.poll() is None:
            perf_proc.kill()
            perf_proc.wait()
        perf_err.close()
        for p in (core, server):
            if p:
                p.stop()


def run_strace_case(name, protocol, workload, args, origin, layout, tool_cpus, folder):
    home, listen, core, server = start_pair(name, protocol, args, origin, layout, folder)
    out_file = home / "strace.txt"
    strace_err = open(home / "strace.err", "w+")
    strace_proc = None
    try:
        warmup_workload(workload, args, listen, origin, layout, core, server)
        env = {**os.environ, "LC_ALL": "C"}
        strace_proc = subprocess.Popen(
            ["strace", "-c", "-f", "-p", str(core.pid), "-o", str(out_file)],
            stdout=strace_err,
            stderr=strace_err,
            env=env,
            preexec_fn=lambda: os.sched_setaffinity(0, set(tool_cpus)),
        )
        wait_strace_attached(core.pid)

        server_pid = server.pid if server else None
        if workload == "crr":
            load = run_loadgen(
                args.loadgen,
                "crr",
                layout["client"],
                listen,
                origin.ports["crr"],
                core.pid,
                origin.pid,
                server_pid,
                ("--conns", args.strace_conns, "--concurrency", 16, "--warmup", 0),
            )
            unit = "conn"
            amount = float(load["conns"])
        else:
            load = run_loadgen(
                args.loadgen,
                workload,
                layout["client"],
                listen,
                origin.ports[workload],
                core.pid,
                origin.pid,
                server_pid,
                ("--flows", 1, "--warmup-ms", 0, "--duration-ms", int(round(args.strace_secs * 1000))),
            )
            unit = "GB"
            amount = float(load["total_bytes"]) / 1e9

        strace_proc.send_signal(signal.SIGINT)
        strace_proc.wait(20)
        strace_proc = None

        raw = out_file.read_text() if out_file.exists() else ""
        parsed = parse_strace_summary(raw, amount)
        return {
            "unit": unit,
            "amount": amount,
            "raw": raw,
            "load": load,
            **parsed,
        }
    finally:
        if strace_proc and strace_proc.poll() is None:
            strace_proc.kill()
            strace_proc.wait()
        strace_err.close()
        for p in (core, server):
            if p:
                p.stop()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--calibox", type=Path, required=True, help="calibox-core binary built with symbols")
    ap.add_argument("--bins", type=Path, required=True, help="directory with concord and sing-box")
    ap.add_argument("--loadgen", type=Path, default=None)
    ap.add_argument("--protocol", choices=PROTOCOLS, required=True)
    ap.add_argument("--cores", nargs="+", choices=("calibox", "concord"), default=["calibox", "concord"])
    ap.add_argument("--perf-secs", type=float, default=3.0)
    ap.add_argument("--perf-conns", type=int, default=6000)
    ap.add_argument("--strace-secs", type=float, default=2.0)
    ap.add_argument("--strace-conns", type=int, default=1500)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    args.calibox = args.calibox.resolve(strict=True)
    args.bins = args.bins.resolve(strict=True)
    args.loadgen = resolve_loadgen(args.loadgen, args.bins)

    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))
    all_cpus = sorted(os.sched_getaffinity(0))
    layout = cpu_layout(all_cpus, args.protocol)
    tool_cpus = helper_cpus(all_cpus, layout)

    perf_bin = resolve_perf_bin()
    ksym = check_kernel_symbols()

    result = {
        "protocol": args.protocol,
        "perf_bin": perf_bin,
        "kernel_symbols": ksym,
        "cases": [],
    }

    with tempfile.TemporaryDirectory() as folder:
        make_certificate(folder)
        origin = OriginProc(args.loadgen, layout["origin"], folder)
        try:
            for workload in WORKLOADS:
                for name in args.cores:
                    entry = {"protocol": args.protocol, "workload": workload, "core": name}
                    try:
                        entry["perf"] = run_perf_case(
                            perf_bin, name, args.protocol, workload, args, origin, layout, tool_cpus, folder
                        )
                    except Exception as err:
                        entry["perf_error"] = repr(err)
                    try:
                        entry["strace"] = run_strace_case(
                            name, args.protocol, workload, args, origin, layout, tool_cpus, folder
                        )
                    except Exception as err:
                        entry["strace_error"] = repr(err)
                    print(
                        json.dumps(
                            {
                                "protocol": args.protocol,
                                "workload": workload,
                                "core": name,
                                "perf_ok": "perf" in entry,
                                "strace_ok": "strace" in entry,
                            }
                        ),
                        file=sys.stderr,
                        flush=True,
                    )
                    result["cases"].append(entry)
                    args.out.write_text(json.dumps(result, indent=1))
        finally:
            origin.stop()


if __name__ == "__main__":
    main()
