#!/usr/bin/env python3
"""Maximum throughput and memory of proxy cores for SOCKS5, HTTPS and Shadowsocks.

Four processes on loopback: a load client, the core under test, a proxy server and an origin. The
core takes the load on a SOCKS5 port and passes it on with the protocol under test. The server is
the same sing-box for every core. The core has one CPU to itself, the server two, and the origin
and the load, which copy next to nothing, share the last one.

Every trial starts fresh processes, and the order of the cores rotates between rounds.
"""

import argparse
import json
import os
import re
import resource
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HOST, TICK, CORES = "127.0.0.1", os.sysconf("SC_CLK_TCK"), ("calibox", "mihomo", "sing-box", "xray")
KEY = "AAECAwQFBgcICQoLDA0ODw=="  # Only for loopback.
PROTOCOLS = {
    "direct": None, "socks5": None, "https": None,
    "ss-aes-128-gcm": ("aes-128-gcm", "bench"),
    "ss-2022-aes-128": ("2022-blake3-aes-128-gcm", KEY),
}
BLOCK = memoryview(bytes(1 << 20))


def free_port():
    with socket.create_server((HOST, 0)) as s:
        return s.getsockname()[1]


def server_config(protocol, port, folder):
    inbound = {"listen": HOST, "listen_port": port}
    if protocol == "socks5":
        inbound |= {"type": "socks"}
    elif protocol == "https":
        inbound |= {"type": "http", "tls": {"enabled": True, "certificate_path": f"{folder}/cert.pem", "key_path": f"{folder}/key.pem"}}
    else:
        method, password = PROTOCOLS[protocol]
        inbound |= {"type": "shadowsocks", "method": method, "password": password}
    return {"log": {"disabled": True}, "inbounds": [inbound], "outbounds": [{"type": "direct"}]}


def core_config(core, protocol, listen, port, folder):
    ss, ca = PROTOCOLS[protocol], f"{folder}/cert.pem"
    direct = protocol == "direct"
    if core == "calibox":
        out = {"name": "out", "server": HOST, "port": port}
        if ss:
            out |= {"type": "ss2022" if ss[0].startswith("2022") else "ss", "cipher": ss[0], "password": ss[1]}
        elif protocol == "https":
            out |= {"type": "https", "tls": {"server-name": "bench.test", "ca-file": ca}}
        else:
            out |= {"type": "socks5"}
        return {
            "config": {"log-level": "error"}, "dns": {"enable": False}, "api": {"enable": False},
            "inbounds": [{"name": "in", "type": "socks5", "listen": f"{HOST}:{listen}"}],
            "outbounds": [] if direct else [out], "route": ["MATCH,DIRECT" if direct else "MATCH,out"],
        }
    if core == "mihomo":
        out = {"name": "out", "server": HOST, "port": port, "udp": False}
        if ss:
            out |= {"type": "ss", "cipher": ss[0], "password": ss[1]}
        elif protocol == "https":
            out |= {"type": "http", "tls": True, "sni": "bench.test", "skip-cert-verify": True}
        else:
            out |= {"type": "socks5"}
        return {
            "socks-port": listen, "bind-address": HOST, "allow-lan": False, "mode": "rule", "log-level": "silent",
            "ipv6": False, "dns": {"enable": False}, "profile": {"store-selected": False},
            "proxies": [] if direct else [out], "rules": ["MATCH,DIRECT" if direct else "MATCH,out"],
        }
    if core == "sing-box":
        out = {"server": HOST, "server_port": port}
        if direct:
            out = {"type": "direct"}
        elif ss:
            out |= {"type": "shadowsocks", "method": ss[0], "password": ss[1]}
        elif protocol == "https":
            out |= {"type": "http", "tls": {"enabled": True, "server_name": "bench.test", "certificate_path": ca}}
        else:
            out |= {"type": "socks"}
        return {"log": {"disabled": True}, "inbounds": [{"type": "socks", "listen": HOST, "listen_port": listen}], "outbounds": [out]}
    out = {"protocol": "freedom"}
    if ss:
        out = {"protocol": "shadowsocks", "settings": {"address": HOST, "port": port, "method": ss[0], "password": ss[1]}}
    elif not direct:
        out = {"protocol": "socks" if protocol == "socks5" else "http", "settings": {"address": HOST, "port": port}}
        if protocol == "https":
            tls = {"serverName": "bench.test", "disableSystemRoot": True, "certificates": [{"usage": "verify", "certificateFile": ca}]}
            out["streamSettings"] = {"network": "raw", "security": "tls", "tlsSettings": tls}
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": HOST, "port": listen, "protocol": "socks", "settings": {"auth": "noauth"}}],
        "outbounds": [out],
    }


def read_exact(s, size):
    data = b""
    while len(data) < size:
        part = s.recv(size - len(data))
        if not part:
            raise EOFError("connection closed")
        data += part
    return data


def drain(s, on_bytes=lambda n: None):
    """Reads without copying: Linux throws the bytes away in the kernel."""
    scratch = bytearray(1 << 20)
    while n := s.recv_into(scratch, len(scratch), socket.MSG_TRUNC):
        on_bytes(n)


def origin(listener):
    """D: sends until the peer goes away. U: reads until then. C: sends one byte and waits."""

    def serve(s):
        with s:
            try:
                op = read_exact(s, 1)
                if op == b"D":
                    while True:
                        s.send(BLOCK)
                if op == b"C":
                    s.sendall(b"!")
                drain(s)
            except (OSError, EOFError):
                pass

    threading.stack_size(1 << 18)
    while True:
        s, _ = listener.accept()
        threading.Thread(target=serve, args=(s,), daemon=True).start()


def dial(port, target, op):
    s = socket.create_connection((HOST, port), timeout=20)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(b"\x05\x01\x00")
    if read_exact(s, 2) != b"\x05\x00":
        raise RuntimeError("SOCKS5 greeting failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", target))
    if (reply := read_exact(s, 10))[1]:
        raise RuntimeError(f"SOCKS5 failed: {reply.hex()}")
    s.sendall(op)
    return s


class Proc:
    def __init__(self, cmd, cpus, port, folder, name):
        self.log = open(Path(folder, f"{name}.log"), "w+")
        env = {**os.environ, "GOMAXPROCS": str(len(cpus)), "HOME": str(folder)}
        self.p = subprocess.Popen(cmd, stdout=self.log, stderr=self.log, cwd=folder, env=env,
                                  preexec_fn=lambda: os.sched_setaffinity(0, cpus))
        end = time.monotonic() + 20
        while True:
            try:
                socket.create_connection((HOST, port), timeout=1).close()
                return
            except OSError:
                if self.p.poll() is not None or time.monotonic() > end:
                    self.log.seek(0)
                    raise RuntimeError(f"{name} did not start: {self.log.read()[-800:]}")
                time.sleep(0.05)

    def cpu(self):
        fields = Path(f"/proc/{self.p.pid}/stat").read_text().rpartition(")")[2].split()
        return (int(fields[11]) + int(fields[12])) / TICK

    def mib(self, what="VmRSS"):
        return int(re.search(rf"{what}:\s+(\d+)", Path(f"/proc/{self.p.pid}/status").read_text())[1]) / 1024

    def stop(self):
        self.p.terminate()
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()


def flows(core, server, port, target, op, count, secs):
    """Gbit/s of `count` flows together over `secs`, after a warm-up."""
    done, stop = [0] * count, threading.Event()
    streams = [dial(port, target, op) for _ in range(count)]

    def run(i):
        def add(n):
            done[i] += n

        try:
            if op == b"D":
                drain(streams[i], add)
            while not stop.is_set():
                add(streams[i].send(BLOCK))
        except OSError:
            pass

    threads = [threading.Thread(target=run, args=(i,), daemon=True) for i in range(count)]
    for t in threads:
        t.start()
    time.sleep(0.7)
    start, before = time.monotonic(), (sum(done), core.cpu(), server.cpu() if server else 0)
    time.sleep(secs)
    size, cpu, server_cpu = sum(done) - before[0], core.cpu() - before[1], (server.cpu() if server else 0) - before[2]
    took = time.monotonic() - start
    stop.set()
    for s in streams:
        s.shutdown(socket.SHUT_RDWR)
    for t in threads:
        t.join(10)
    for s in streams:
        s.close()
    if not size:
        raise RuntimeError("no data")
    return {"gbps": size * 8 / took / 1e9, "cpu_s_per_gb": cpu / size * 1e9, "cores": cpu / took, "server_cores": server_cpu / took}


def trial(name, protocol, args, target, folder):
    port, listen, server, core = free_port(), free_port(), None, None
    home = Path(tempfile.mkdtemp(dir=folder))
    try:
        if protocol != "direct":
            (home / "server.json").write_text(json.dumps(server_config(protocol, port, folder)))
            server = Proc([args.bins / "sing-box", "run", "-c", home / "server.json"], args.server_cpus, port, home, "server")
        (home / "config.yaml").write_text(json.dumps(core_config(name, protocol, listen, port, folder)))
        (home / "config.json").write_text((home / "config.yaml").read_text())
        cmd = {
            "calibox": [args.calibox, "-c", home / "config.yaml"],
            "mihomo": [args.bins / "mihomo", "-d", home, "-f", home / "config.yaml"],
            "sing-box": [args.bins / "sing-box", "run", "-c", home / "config.json"],
            "xray": [args.bins / "xray", "run", "-c", home / "config.json"],
        }[name]
        core = Proc(cmd, args.core_cpus, listen, home, name)
        # mihomo listens a moment before it accepts requests.
        for attempt in range(20):
            try:
                with dial(listen, target, b"C") as s:
                    read_exact(s, 1)
                break
            except (OSError, EOFError):
                if attempt == 19:
                    raise
                time.sleep(0.1)
        time.sleep(1.5)
        row = {"idle_mib": core.mib()}
        for key, op, count in (("down_1", b"D", 1), ("down_8", b"D", 8), ("up_8", b"U", 8)):
            row |= {f"{key}_{k}": v for k, v in flows(core, server, listen, target, op, count, args.secs).items()}
        row["bulk_peak_mib"] = core.mib("VmHWM")

        def once(_):
            with dial(listen, target, b"C") as s:
                read_exact(s, 1)

        with ThreadPoolExecutor(16) as pool:
            start, cpu = time.monotonic(), core.cpu()
            list(pool.map(once, range(args.conns)))
            row |= {"conns_per_s": args.conns / (time.monotonic() - start), "cpu_ms_per_conn": (core.cpu() - cpu) / args.conns * 1000}
            before = core.mib()

            def hold(_):
                s = dial(listen, target, b"C")
                read_exact(s, 1)
                return s

            held = list(pool.map(hold, range(args.held)))
        time.sleep(1.5)
        row |= {"held_mib": core.mib(), "kib_per_conn": (core.mib() - before) / args.held * 1024}
        for s in held:
            s.close()
        return row
    finally:
        for p in (core, server):
            if p:
                p.stop()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--calibox", type=Path, required=True)
    ap.add_argument("--bins", type=Path, required=True, help="directory with mihomo, sing-box and xray")
    ap.add_argument("--protocols", nargs="+", choices=PROTOCOLS, default=list(PROTOCOLS))
    ap.add_argument("--rounds", type=int, default=6)
    ap.add_argument("--secs", type=float, default=3)
    ap.add_argument("--conns", type=int, default=1500)
    ap.add_argument("--held", type=int, default=1000)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    args.calibox, args.bins = args.calibox.resolve(strict=True), args.bins.resolve(strict=True)
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))
    cpus = sorted(os.sched_getaffinity(0))[:4]
    args.core_cpus, load, args.server_cpus = {cpus[0]}, {cpus[1]}, set(cpus[2:])
    rows = []
    with tempfile.TemporaryDirectory() as folder, socket.create_server((HOST, 0), backlog=1024) as listener:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-days", "2", "-subj", "/CN=bench.test", "-addext", "subjectAltName=DNS:bench.test",
                        "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", "key.pem", "-out", "cert.pem"],
                       cwd=folder, check=True, capture_output=True)
        os.sched_setaffinity(0, load)
        child = os.fork()
        if not child:
            origin(listener)
        target = listener.getsockname()[1]
        try:
            for protocol in args.protocols:
                for i in range(args.rounds):
                    turn = i % len(CORES)
                    for name in CORES[turn:] + CORES[:turn]:
                        row = {"protocol": protocol, "core": name, "round": i}
                        try:
                            row |= trial(name, protocol, args, target, folder)
                        except Exception as error:
                            row["error"] = repr(error)
                        print(json.dumps(row), file=sys.stderr, flush=True)
                        rows.append(row)
                        args.out.write_text(json.dumps(rows, indent=1))
        finally:
            os.kill(child, signal.SIGKILL)
            os.waitpid(child, 0)


if __name__ == "__main__":
    main()
