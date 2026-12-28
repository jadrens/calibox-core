#!/usr/bin/env python3
"""Throughput, latency, new-connection rate, CPU attribution and peak memory of proxy cores.

Four processes on loopback: a Rust epoll load client, the core under test, an optional proxy server
(sing-box) and a Rust epoll origin. Every trial starts fresh core/server processes, and the order
of the cores rotates between rounds. Every item records the CPU usage of all participating
processes and flags whether the tested core is the bottleneck.
"""

import argparse
import json
import os
import re
import resource
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HOST = "127.0.0.1"
ALL_CORES = ("calibox", "calibox-base", "concord", "mihomo", "sing-box", "xray")
DEFAULT_CORES = ("calibox", "concord", "mihomo")
KEY = "AAECAwQFBgcICQoLDA0ODw=="  # Loopback benchmark key only.
PROTOCOLS = {
    "direct": None,
    "socks5": None,
    "http": None,
    "https": None,
    "ss-aes-128-gcm": ("aes-128-gcm", "bench"),
    "ss-2022-aes-128": ("2022-blake3-aes-128-gcm", KEY),
}
DEFAULT_PROTOCOLS = ("direct", "ss-aes-128-gcm")


def free_port():
    with socket.create_server((HOST, 0)) as s:
        return s.getsockname()[1]


def cpu_layout(cpus, protocol):
    cpus = sorted(cpus)
    core_cpus = {cpus[0]}
    if protocol == "direct":
        client_cpus = {cpus[1 % len(cpus)]}
        origin_cpus = {cpus[2 % len(cpus)]}
        server_cpus = set()
    elif len(cpus) >= 5:
        client_cpus = {cpus[1]}
        origin_cpus = {cpus[2]}
        server_cpus = set(cpus[3:])
    else:
        client_cpus = {cpus[1 % len(cpus)]}
        origin_cpus = {cpus[1 % len(cpus)]}
        server_cpus = set(cpus[2:]) if len(cpus) >= 3 else {cpus[-1]}
    return {
        "core": core_cpus,
        "server": server_cpus,
        "client": client_cpus,
        "origin": origin_cpus,
    }


def make_certificate(folder):
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=bench.test",
            "-addext",
            "subjectAltName=DNS:bench.test",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ],
        cwd=folder,
        check=True,
        capture_output=True,
    )


def resolve_baseline_core(explicit, bins):
    if explicit:
        return explicit.resolve(strict=True)
    cand = bins / "calibox-core-base"
    if cand.is_file():
        return cand.resolve(strict=True)
    return None


def resolve_loadgen(explicit, bins):
    if explicit:
        return explicit.resolve(strict=True)
    in_bins = bins / "protocol-bench-loadgen"
    if in_bins.is_file():
        return in_bins.resolve(strict=True)
    repo_target = Path(__file__).resolve().parents[2] / "target" / "release" / "protocol-bench-loadgen"
    return repo_target.resolve(strict=True)


def server_config(protocol, port, folder):
    inbound = {"listen": HOST, "listen_port": port}
    if protocol == "socks5":
        inbound |= {"type": "socks"}
    elif protocol == "http":
        inbound |= {"type": "http"}
    elif protocol == "https":
        inbound |= {
            "type": "http",
            "tls": {"enabled": True, "certificate_path": f"{folder}/cert.pem", "key_path": f"{folder}/key.pem"},
        }
    else:
        method, password = PROTOCOLS[protocol]
        inbound |= {"type": "shadowsocks", "method": method, "password": password}
    return {"log": {"disabled": True}, "inbounds": [inbound], "outbounds": [{"type": "direct"}]}


def concord_profile(protocol, listen, port):
    ss = PROTOCOLS[protocol]
    direct = protocol == "direct"
    lines = [
        f"socks-port: {listen}",
        f"bind-address: {HOST}",
        "allow-lan: false",
        "mode: rule",
        "log-level: error",
        "ipv6: false",
        "find-process-mode: off",
        "geo-auto-update: false",
        "unified-delay: false",
        "dns:",
        "  enable: false",
    ]
    if not direct:
        out = {"name": "out", "server": HOST, "port": port, "udp": False}
        if ss:
            out |= {"type": "ss", "cipher": ss[0], "password": ss[1]}
        elif protocol == "https":
            out |= {"type": "http", "tls": True, "sni": "bench.test", "skip-cert-verify": True}
        elif protocol == "http":
            out |= {"type": "http"}
        else:
            out |= {"type": "socks5"}
        lines.extend(["proxies:", f"  - {json.dumps(out)}"])
    lines.extend(["rules:", f"  - MATCH,{'DIRECT' if direct else 'out'}", ""])
    return "\n".join(lines)


def core_config(core, protocol, listen, port, folder):
    ss, ca = PROTOCOLS[protocol], f"{folder}/cert.pem"
    direct = protocol == "direct"
    if core in ("calibox", "calibox-base"):
        out = {"name": "out", "server": HOST, "port": port}
        if ss:
            out |= {"type": "ss2022" if ss[0].startswith("2022") else "ss", "cipher": ss[0], "password": ss[1]}
        elif protocol == "https":
            out |= {"type": "https", "tls": {"server-name": "bench.test", "ca-file": ca}}
        elif protocol == "http":
            out |= {"type": "http"}
        else:
            out |= {"type": "socks5"}
        return {
            "config": {"log-level": "error"},
            "dns": {"enable": False},
            "api": {"enable": False},
            "inbounds": [{"name": "in", "type": "socks5", "listen": f"{HOST}:{listen}"}],
            "outbounds": [] if direct else [out],
            "route": ["MATCH,DIRECT" if direct else "MATCH,out"],
        }
    if core == "mihomo":
        out = {"name": "out", "server": HOST, "port": port, "udp": False}
        if ss:
            out |= {"type": "ss", "cipher": ss[0], "password": ss[1]}
        elif protocol == "https":
            out |= {"type": "http", "tls": True, "sni": "bench.test", "skip-cert-verify": True}
        elif protocol == "http":
            out |= {"type": "http"}
        else:
            out |= {"type": "socks5"}
        return {
            "socks-port": listen,
            "bind-address": HOST,
            "allow-lan": False,
            "mode": "rule",
            "log-level": "silent",
            "ipv6": False,
            "dns": {"enable": False},
            "profile": {"store-selected": False},
            "proxies": [] if direct else [out],
            "rules": ["MATCH,DIRECT" if direct else "MATCH,out"],
        }
    if core == "sing-box":
        out = {"server": HOST, "server_port": port}
        if direct:
            out = {"type": "direct"}
        elif ss:
            out |= {"type": "shadowsocks", "method": ss[0], "password": ss[1]}
        elif protocol == "https":
            out |= {"type": "http", "tls": {"enabled": True, "server_name": "bench.test", "certificate_path": ca}}
        elif protocol == "http":
            out |= {"type": "http"}
        else:
            out |= {"type": "socks"}
        return {
            "log": {"disabled": True},
            "inbounds": [{"type": "socks", "listen": HOST, "listen_port": listen}],
            "outbounds": [out],
        }
    out = {"protocol": "freedom"}
    if ss:
        out = {"protocol": "shadowsocks", "settings": {"address": HOST, "port": port, "method": ss[0], "password": ss[1]}}
    elif not direct:
        out = {"protocol": "socks" if protocol == "socks5" else "http", "settings": {"address": HOST, "port": port}}
        if protocol == "https":
            tls = {
                "serverName": "bench.test",
                "disableSystemRoot": True,
                "certificates": [{"usage": "verify", "certificateFile": ca}],
            }
            out["streamSettings"] = {"network": "raw", "security": "tls", "tlsSettings": tls}
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": HOST, "port": listen, "protocol": "socks", "settings": {"auth": "noauth"}}],
        "outbounds": [out],
    }


def core_command(name, protocol, listen, port, folder, home, calibox_bin, calibox_base_bin, bins):
    if name == "concord":
        profile = home / "profile.yaml"
        profile.write_text(concord_profile(protocol, listen, port))
        return [bins / "concord", "run", "-d", home, "-f", profile]
    cfg = json.dumps(core_config(name, protocol, listen, port, folder))
    (home / "config.yaml").write_text(cfg)
    (home / "config.json").write_text(cfg)
    return {
        "calibox": [calibox_bin, "-c", home / "config.yaml"],
        "calibox-base": [calibox_base_bin, "-c", home / "config.yaml"],
        "mihomo": [bins / "mihomo", "-d", home, "-f", home / "config.yaml"],
        "sing-box": [bins / "sing-box", "run", "-c", home / "config.json"],
        "xray": [bins / "xray", "run", "-c", home / "config.json"],
    }[name]


class Proc:
    def __init__(self, cmd, cpus, port, folder, name):
        self.log = open(Path(folder, f"{name}.log"), "w+")
        threads = str(max(1, len(cpus)))
        env = {
            **os.environ,
            "GOMAXPROCS": threads,
            "TOKIO_WORKER_THREADS": threads,
            "HOME": str(folder),
        }
        affinity = set(cpus)
        self.p = subprocess.Popen(
            [str(x) for x in cmd],
            stdout=self.log,
            stderr=self.log,
            cwd=folder,
            env=env,
            preexec_fn=lambda: os.sched_setaffinity(0, affinity),
        )
        end = time.monotonic() + 20
        while True:
            try:
                socket.create_connection((HOST, port), timeout=1).close()
                return
            except OSError:
                if self.p.poll() is not None or time.monotonic() > end:
                    self.log.seek(0)
                    raise RuntimeError(f"{name} did not start: {self.log.read()[-1000:]}")
                time.sleep(0.05)

    @property
    def pid(self):
        return self.p.pid

    def mib(self, what="VmRSS"):
        text = Path(f"/proc/{self.p.pid}/status").read_text()
        return int(re.search(rf"{what}:\s+(\d+)", text)[1]) / 1024

    def stop(self):
        try:
            self.p.terminate()
            try:
                self.p.wait(5)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        finally:
            self.log.close()


class OriginProc:
    def __init__(self, loadgen, cpus, folder):
        self.err = open(Path(folder, "origin.log"), "w+")
        affinity = set(cpus)
        self.p = subprocess.Popen(
            [str(loadgen), "origin", "--watch-stdin"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.err,
            text=True,
            preexec_fn=lambda: os.sched_setaffinity(0, affinity),
        )
        line = self.p.stdout.readline().strip()
        if not line:
            self.err.seek(0)
            raise RuntimeError(f"origin failed to start: {self.err.read()[-800:]}")
        info = json.loads(line)
        self.ports = {k: int(info[k]) for k in ("down", "up", "rr", "crr")}
        self.pid = int(info["pid"])

    def stop(self):
        try:
            if self.p.stdin:
                self.p.stdin.close()
            self.p.terminate()
            try:
                self.p.wait(3)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        finally:
            if self.p.stdout:
                self.p.stdout.close()
            self.err.close()


def run_loadgen(loadgen, subcmd, cpus, proxy_port, target_port, core_pid, origin_pid, server_pid=None, extra=()):
    cmd = [
        str(loadgen),
        subcmd,
        "--proxy",
        f"{HOST}:{proxy_port}",
        "--target",
        f"{HOST}:{target_port}",
        "--core-pid",
        str(core_pid),
        "--origin-pid",
        str(origin_pid),
        "--server-pid",
        str(server_pid or 0),
        *(str(x) for x in extra),
    ]
    affinity = set(cpus)
    res = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=90,
        preexec_fn=lambda: os.sched_setaffinity(0, affinity),
    )
    if res.returncode != 0:
        raise RuntimeError(f"loadgen {subcmd} failed ({res.returncode}): {res.stderr.strip() or res.stdout.strip()}")
    return json.loads(res.stdout.strip())


def wait_proxy_ready(loadgen, cpus, listen, crr_port):
    for attempt in range(30):
        res = subprocess.run(
            [
                str(loadgen),
                "probe",
                "--proxy",
                f"{HOST}:{listen}",
                "--target",
                f"{HOST}:{crr_port}",
                "--timeout-ms",
                "1000",
            ],
            capture_output=True,
            text=True,
            preexec_fn=lambda: os.sched_setaffinity(0, set(cpus)),
        )
        if res.returncode == 0:
            return
        if attempt == 29:
            raise RuntimeError(f"proxy readiness probe failed: {res.stderr.strip()}")
        time.sleep(0.1)


def hold(port, target):
    s = socket.create_connection((HOST, port), timeout=10)
    try:
        s.sendall(b"\x05\x01\x00")
        reply = s.recv(2, socket.MSG_WAITALL)
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + target.to_bytes(2, "big"))
        reply += s.recv(10, socket.MSG_WAITALL)
        if len(reply) != 12 or reply[3] != 0:
            raise OSError(f"SOCKS5 failed: {reply!r}")
        s.sendall(bytes(64))
        if len(s.recv(64, socket.MSG_WAITALL)) != 64:
            raise OSError("no echo")
        return s
    except BaseException:
        s.close()
        raise


def classify_bottleneck(kind, res, layout):
    core_c = res["core_cores"]
    server_c = res["server_cores"]
    client_c = res["client_cores"]
    origin_c = res["origin_cores"]

    core_u = core_c / len(layout["core"])
    has_server = bool(layout["server"])
    server_u = (server_c / len(layout["server"])) if has_server else 0.0
    shared_load = layout["client"] == layout["origin"]
    client_u = client_c / len(layout["client"])
    origin_u = origin_c / len(layout["origin"])
    load_u = (client_c + origin_c) / len(layout["client"]) if shared_load else max(client_u, origin_u)

    if kind == "rr":
        # Single-connection 64B ping-pong serializes one packet around the loop, so no process saturates 1.0 core.
        roles = [("core", core_c), ("client", client_c), ("origin", origin_c)]
        if has_server:
            roles.append(("server", server_c))
        top_name, top_val = max(roles, key=lambda kv: kv[1])
        if shared_load and (client_c + origin_c) >= max(0.85, core_c + 0.15):
            return False, f"client+origin ({client_c + origin_c:.2f}c vs core {core_c:.2f}c)"
        if top_name != "core":
            return False, f"{top_name} ({top_val:.2f}c > core {core_c:.2f}c)"
        return True, "core"

    if has_server and server_u >= max(0.85, core_u - 0.05):
        return False, f"server ({server_c:.2f}/{len(layout['server'])}c)"
    if has_server and kind in ("down", "up") and server_c >= 0.92 and core_u < 0.85:
        return False, f"server 1-flow 1-core ceiling ({server_c:.2f}c, core {core_c:.2f}c)"
    if shared_load and load_u >= max(0.85, core_u - 0.05):
        return False, f"client+origin ({client_c + origin_c:.2f}/{len(layout['client'])}c)"
    if client_u >= max(0.85, core_u - 0.05):
        return False, f"client ({client_c:.2f}/{len(layout['client'])}c)"
    if origin_u >= max(0.85, core_u - 0.05):
        return False, f"origin ({origin_c:.2f}/{len(layout['origin'])}c)"
    if core_u < 0.70:
        others = [("client", client_u), ("origin", origin_u)]
        if shared_load:
            others.append(("client+origin", load_u))
        if has_server:
            others.append(("server", server_u))
        top_other, top_u = max(others, key=lambda kv: kv[1])
        if top_u >= core_u:
            return False, f"{top_other} (core {core_c:.2f}c unsaturated)"
        return False, f"unsaturated (core {core_c:.2f}c)"
    return True, "core"


def attach_process_cpu(row, prefix, res, layout):
    for role in ("core", "server", "client", "origin"):
        row[f"{prefix}_{role}_cores"] = res[f"{role}_cores"]
    is_core, reason = classify_bottleneck(prefix, res, layout)
    row[f"{prefix}_core_bottleneck"] = is_core
    row[f"{prefix}_bottleneck"] = reason


def trial(name, protocol, args, origin, layout, folder):
    port, listen, server, core = free_port(), free_port(), None, None
    home = Path(tempfile.mkdtemp(dir=folder))
    duration_ms = int(round(args.secs * 1000))
    try:
        if protocol != "direct":
            (home / "server.json").write_text(json.dumps(server_config(protocol, port, folder)))
            server = Proc([args.bins / "sing-box", "run", "-c", home / "server.json"], layout["server"], port, home, "server")
        cmd = core_command(name, protocol, listen, port, folder, home, args.calibox, args.calibox_base, args.bins)
        core = Proc(cmd, layout["core"], listen, home, name)
        wait_proxy_ready(args.loadgen, layout["client"], listen, origin.ports["crr"])
        time.sleep(0.5)

        server_pid = server.pid if server else None
        row = {
            "idle_mib": core.mib("VmRSS"),
            "core_cpu_limit": len(layout["core"]),
            "server_cpu_limit": len(layout["server"]),
            "client_cpu_limit": len(layout["client"]),
            "origin_cpu_limit": len(layout["origin"]),
            "shared_load_cpu": layout["client"] == layout["origin"],
        }

        down = run_loadgen(
            args.loadgen,
            "down",
            layout["client"],
            listen,
            origin.ports["down"],
            core.pid,
            origin.pid,
            server_pid,
            ("--flows", 1, "--warmup-ms", 700, "--duration-ms", duration_ms),
        )
        row["down_gbps"] = down["gbps"]
        row["down_cpu_s_per_gb"] = down["cpu_s_per_gb"]
        row["down_peak_mib"] = max(down["peak_mib"], core.mib("VmHWM"))
        attach_process_cpu(row, "down", down, layout)

        up = run_loadgen(
            args.loadgen,
            "up",
            layout["client"],
            listen,
            origin.ports["up"],
            core.pid,
            origin.pid,
            server_pid,
            ("--flows", 1, "--warmup-ms", 700, "--duration-ms", duration_ms),
        )
        row["up_gbps"] = up["gbps"]
        row["up_cpu_s_per_gb"] = up["cpu_s_per_gb"]
        attach_process_cpu(row, "up", up, layout)

        rr = run_loadgen(
            args.loadgen,
            "rr",
            layout["client"],
            listen,
            origin.ports["rr"],
            core.pid,
            origin.pid,
            server_pid,
            ("--size", 64, "--warmup-ms", 500, "--duration-ms", duration_ms),
        )
        row["rr_tps"] = rr["tps"]
        row["rr_p50_us"] = rr["p50_us"]
        row["rr_p99_us"] = rr["p99_us"]
        row["rr_cpu_us_per_tx"] = rr["cpu_us_per_tx"]
        attach_process_cpu(row, "rr", rr, layout)

        crr = run_loadgen(
            args.loadgen,
            "crr",
            layout["client"],
            listen,
            origin.ports["crr"],
            core.pid,
            origin.pid,
            server_pid,
            ("--conns", args.conns, "--concurrency", args.concurrency, "--warmup", max(args.concurrency, args.conns // 10)),
        )
        row["conns_per_s"] = crr["conns_per_s"]
        row["cpu_ms_per_conn"] = crr["cpu_ms_per_conn"]
        row["crr_p99_ms"] = crr["p99_ms"]
        row["crr_errors"] = crr["errors"]
        attach_process_cpu(row, "crr", crr, layout)

        held = []
        try:
            for _ in range(args.held):
                held.append(hold(listen, origin.ports["rr"]))
            time.sleep(1.5)
            row["held_mib"] = core.mib("VmRSS")
        finally:
            for s in held:
                s.close()

        row["trial_peak_mib"] = core.mib("VmHWM")
        return row
    finally:
        for p in (core, server):
            if p:
                p.stop()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--calibox", type=Path, required=True)
    ap.add_argument("--bins", type=Path, required=True, help="directory with concord, mihomo, sing-box (and optional xray)")
    ap.add_argument("--loadgen", type=Path, default=None, help="path to protocol-bench-loadgen binary")
    ap.add_argument("--cores", nargs="+", choices=ALL_CORES, default=list(DEFAULT_CORES))
    ap.add_argument("--calibox-base", type=Path, default=None)
    ap.add_argument("--protocols", nargs="+", choices=PROTOCOLS, default=list(DEFAULT_PROTOCOLS))
    ap.add_argument("--rounds", type=int, default=6)
    ap.add_argument("--secs", type=float, default=3.0)
    ap.add_argument("--conns", type=int, default=1500)
    ap.add_argument("--held", type=int, default=1000)
    ap.add_argument("--concurrency", type=int, default=16)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    args.calibox = args.calibox.resolve(strict=True)
    args.bins = args.bins.resolve(strict=True)
    args.calibox_base = resolve_baseline_core(args.calibox_base, args.bins)
    args.loadgen = resolve_loadgen(args.loadgen, args.bins)

    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))
    cpus = sorted(os.sched_getaffinity(0))
    core_list = list(dict.fromkeys(args.cores))
    if args.calibox_base is not None and "calibox-base" not in core_list:
        idx = core_list.index("calibox") + 1 if "calibox" in core_list else 0
        core_list.insert(idx, "calibox-base")
    if "calibox-base" in core_list and args.calibox_base is None:
        raise FileNotFoundError(f"calibox-base requested, but {args.bins / 'calibox-core-base'} was not found")
    cores = tuple(core_list)
    rows = []

    with tempfile.TemporaryDirectory() as folder:
        if "https" in args.protocols:
            make_certificate(folder)

        for protocol in args.protocols:
            layout = cpu_layout(cpus, protocol)
            origin = OriginProc(args.loadgen, layout["origin"], folder)
            try:
                for i in range(args.rounds):
                    turn = i % len(cores)
                    for name in cores[turn:] + cores[:turn]:
                        row = {"protocol": protocol, "core": name, "round": i}
                        try:
                            row |= trial(name, protocol, args, origin, layout, folder)
                        except Exception as error:
                            row["error"] = repr(error)
                        print(json.dumps(row), file=sys.stderr, flush=True)
                        rows.append(row)
                        args.out.write_text(json.dumps(rows, indent=1))
            finally:
                origin.stop()


if __name__ == "__main__":
    main()
