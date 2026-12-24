#!/usr/bin/env python3
"""Run suites of cells (one transport over one path) and append the results to a file.

    run.py --suite download --core new=target/release/calibox-core --out .ai-data/x.jsonl.gz

Stacks are interleaved within each seed and their order turns with the seed. A cell that is
already in the output file is skipped, so an interrupted run goes on where it stopped.
"""

import argparse
import gzip
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
UNSHARE = ["unshare", "--user", "--map-root-user", "--net", "--pid", "--fork", "--kill-child", "--mount-proc"]


def path(loss=0, burst=0, rate=100, delay=60, queue=120, **extra):
    return {"loss": loss, "burst": burst, "rate": rate, "delay": f"{delay}ms", "queue": f"{queue}ms", **extra}


PATHS = {
    **{f"loss{p}": path(p) for p in (0, 1, 5, 10, 20, 30)},
    "burst5": path(5, 5),
    "burst10": path(10, 8),
    "short1": path(1, delay=10, queue=40),
}


def stacks(args):
    """name -> stack; every --core gives its own set of ADTP stacks, suffixed @name."""
    out = {"tcp-bbr": {"kind": "tcp", "cc": "bbr"}, "tcp-cubic": {"kind": "tcp", "cc": "cubic"}}
    if args.tsubasa:
        out["tsubasa"] = {"kind": "tsubasa", "server": os.path.abspath(f"{args.tsubasa}/tsubasa-tun"),
                          "client": os.path.abspath(f"{args.tsubasa}/yamabiko")}
    extra = json.loads(args.adtp_config)
    for item in args.core:
        name, _, core = item.rpartition("=")
        tag = f"@{name}" if name else ""

        def adtp(config, **kw):
            return {"kind": "calibox", "core": os.path.abspath(core), "transport": args.transport,
                    "config": {**config, **extra}, **kw}

        out[f"adtp-fec{tag}"] = adtp({"mode": "fec"})
        out[f"adtp-retransmit{tag}"] = adtp({"mode": "retransmit"})
        out[f"adtp-fec-aes{tag}"] = adtp({"mode": "fec", "cipher": "aes-128-gcm"})
    for item in args.probe:
        name, _, probe = item.rpartition("=")
        tag = f"@{name}" if name else ""
        for label, cfg in {
            "analytic": {}, "legacy": {"recovery": "legacy"}, "delay-model": {"recovery": "delay-model"},
            "online": {"recovery": "online"}, "neural": {"recovery": "neural"},
            "off": {"policy": "off"},
            "fixed20": {"policy": "fixed", "fixed-redundancy-bps": 2000},
            "fixed50": {"policy": "fixed", "fixed-redundancy-bps": 5000},
            "rs10+3": {"policy": "fixed", "codec": "rs-block", "fixed-k": 10, "fixed-m": 3},
            "xor20": {"policy": "fixed", "codec": "xor-tail", "fixed-redundancy-bps": 2000},
        }.items():
            out[f"dgram-{label}{tag}"] = {
                "kind": "probe", "probe": os.path.abspath(probe),
                "config": {"mode": "fec", "fec": cfg, **extra}}
    return out


def suite(args, st):
    work = {
        "download": {"kind": "download", "secs": args.secs},
        "fetch": {"kind": "fetch", "count": 40, "size": 65536, "gap": "100ms"},
        "udp200": {"kind": "datagrams", "pps": 200, "size": 1000, "secs": args.secs},
        "udp1000": {"kind": "datagrams", "pps": 1000, "size": 1000, "secs": args.secs},
    }[args.suite]
    streams = args.suite in ("download", "fetch")
    paths = PATHS
    names = [n for n in st if not n.startswith("dgram" if streams else ("tcp", "adtp-fec-aes"))]
    if args.stacks:
        names = [n for n in names if any(n == s or n.startswith(s + "@") for s in args.stacks.split(","))]
    if args.paths:
        paths = {k: v for k, v in paths.items() if k in args.paths.split(",")}
    for seed in range(args.first_seed, args.first_seed + args.seeds):
        for p, spec in paths.items():
            turn = seed % len(names)
            for n in names[turn:] + names[:turn]:
                if n.startswith("adtp-fec-aes") and p not in ("loss0", "loss5", "loss20"):
                    continue
                yield {"key": f"{args.suite}/{p}/{n}/{seed}", "path_name": p, "stack_name": n,
                       "pathbench": os.path.abspath(args.pathbench), "stack": st[n],
                       "path": {**spec, "seed": seed}, "work": work}


def cell(spec):
    p = subprocess.run([*UNSHARE, sys.executable, "-I", str(HERE / "lab.py")],
                       input=json.dumps(spec), capture_output=True, text=True)
    return p.stdout if p.returncode == 0 else json.dumps({"spec": spec, "error": p.stderr.strip()[-600:]})


def batch(jobs=None):
    """Child mode, `run.py _batch [JOBS]`: specs on stdin, one line of result for each.

    Every group of JOBS cells starts and ends together, so all see the same company.
    """
    specs = json.load(sys.stdin)
    jobs = int(jobs or len(specs))
    for i in range(0, len(specs), jobs):
        with ThreadPoolExecutor(jobs) as pool:
            for line in pool.map(cell, specs[i:i + jobs]):
                print(line, flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--suite", choices=["download", "fetch", "udp200", "udp1000"], required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--pathbench", required=True, help="the built Go tool")
    ap.add_argument("--core", action="append", default=[], metavar="[NAME=]PATH", help="calibox-core binary, repeatable")
    ap.add_argument("--probe", action="append", default=[], metavar="[NAME=]PATH", help="adtp_path_probe example, repeatable")
    ap.add_argument("--tsubasa", help="directory with tsubasa-tun and yamabiko")
    ap.add_argument("--transport", default="adtp-udp")
    ap.add_argument("--adtp-config", default="{}", help="JSON merged into transport.config at both ends")
    ap.add_argument("--stacks", help="comma-separated subset")
    ap.add_argument("--paths", help="comma-separated subset")
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--first-seed", type=int, default=1)
    ap.add_argument("--secs", type=int, default=20)
    ap.add_argument("--jobs", type=int, default=4, help="cells side by side")
    ap.add_argument("--lock", default="", help="command that wraps each turn")
    ap.add_argument("--turn", type=int, default=2, help="groups of --jobs cells in one turn of the lock")
    args = ap.parse_args()
    done = set()
    if os.path.exists(args.out):
        for line in gzip.open(args.out, "rt"):
            r = json.loads(line)
            if "error" not in r:
                done.add(r["spec"]["key"])
    todo = [s for s in suite(args, stacks(args)) if s["key"] not in done]
    print(f"{len(todo)} cells to run, {len(done)} in the file", flush=True)
    n = args.jobs * args.turn
    for i in range(0, len(todo), n):
        r = subprocess.run([*args.lock.split(), sys.executable, str(Path(__file__).resolve()), "_batch", str(args.jobs)],
                           input=json.dumps(todo[i:i + n]), stdout=subprocess.PIPE, text=True)
        with gzip.open(args.out, "at") as f:
            f.write(r.stdout)
        for line in r.stdout.splitlines():
            c = json.loads(line)
            print(c["spec"]["key"], c.get("error", "ok"), flush=True)


if __name__ == "__main__":
    batch(*sys.argv[2:]) if sys.argv[1:2] == ["_batch"] else main()
