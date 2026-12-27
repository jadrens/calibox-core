#!/usr/bin/env python3
"""DirTLS benchmark: inner TLS 1.3 traffic through DirTLS, REALITY+Vision and Xray REALITY+Vision.

Origin and load clients run in their own processes, so the Python GIL does not cap the
proxies. Every round restarts the daemons and rotates the variant order. Measures:
- download / upload throughput and proxy CPU seconds per GiB (client + server process)
- time to first byte of a new HTTPS-like connection over an emulated link RTT

All variants use the system TCP congestion control. Keys and certificates are ephemeral.
"""

import argparse
import asyncio
from contextlib import ExitStack
import json
import multiprocessing as mp
import os
from pathlib import Path
import re
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric import x25519
import base64

import core_compare_bench as ccb

HOST = ccb.HOST
VARIANTS = ("dirtls", "reality-vision", "xray")
BLOCK = memoryview(bytes(range(256)) * 1024)  # 256 KiB
REQ = struct.Struct("!cQ")
CTX = mp.get_context("fork")


def server_ctx(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    return ctx


def client_ctx(cert):
    ctx = ssl.create_default_context(cafile=cert)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def send_n(conn, n):
    while n > 0:
        n -= conn.send(BLOCK[: min(n, len(BLOCK))])


def recv_n(conn, n):
    buf = bytearray(len(BLOCK))
    while n > 0:
        r = conn.recv_into(buf, min(n, len(buf)))
        ccb.require(r > 0, f"EOF with {n} bytes remaining")
        n -= r


def origin_conn(sock, ctx):
    sock.settimeout(60)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    with ctx.wrap_socket(sock, server_side=True) as conn:
        while req := conn.recv(REQ.size):
            op, n = REQ.unpack(req)
            if op == b"D":
                send_n(conn, n)
            else:
                recv_n(conn, n)
                conn.sendall(b"k")


def origin(listener, cert, key):
    """One forked process per connection."""
    ctx = server_ctx(cert, key)
    while True:
        sock, _ = listener.accept()
        CTX.Process(target=origin_conn, args=(sock, ctx), daemon=False).start()
        sock.close()
        mp.active_children()  # reap


def open_tls(port, origin_port, ctx, direct=False):
    if direct:
        s = socket.create_connection((HOST, port), timeout=60)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    else:
        s = ccb.socks5_connect(port, HOST, origin_port, timeout=60)
    return ctx.wrap_socket(s, server_hostname="localhost")


def load_client(port, origin_port, cert, direct, op, n, barrier):
    with open_tls(port, origin_port, client_ctx(cert), direct) as conn:
        # Small warmup lets Vision / splice switch over before timing starts.
        conn.sendall(REQ.pack(b"D", 1 << 20))
        recv_n(conn, 1 << 20)
        barrier.wait(60)
        conn.sendall(REQ.pack(op, n))
        if op == b"D":
            recv_n(conn, n)
        else:
            send_n(conn, n)
            recv_n(conn, 1)
        barrier.wait(60)


def bulk(port, origin_port, cert, direct, procs, op, streams, total):
    per = total // streams
    barrier = CTX.Barrier(streams + 1)
    workers = [
        CTX.Process(target=load_client, args=(port, origin_port, cert, direct, op, per, barrier))
        for _ in range(streams)
    ]
    for w in workers:
        w.start()
    barrier.wait(60)
    before, t0 = ccb.proc_stats(procs), time.perf_counter()
    barrier.wait(120)
    dt = time.perf_counter() - t0
    after = ccb.proc_stats(procs)
    for w in workers:
        w.join(10)
        ccb.require(w.exitcode == 0, f"load client failed: {w.exitcode}")
    gib = per * streams / (1 << 30)
    out = {"gbps": per * streams * 8 / dt / 1e9}
    for role in procs:
        out[f"{role}_cpu_s_per_gib"] = (after[role]["cpu_s"] - before[role]["cpu_s"]) / gib
        out[f"{role}_peak_rss_mib"] = after[role]["peak_rss_kib"] / 1024
    return out


async def relay_conn(creader, cwriter, upstream, rtt):
    """Constant one-way delay each direction, plus one RTT standing in for the TCP handshake."""
    loop = asyncio.get_running_loop()
    ureader, uwriter = await asyncio.open_connection(HOST, upstream)
    # asyncio skips TCP_NODELAY on accepted sockets whose proto is 0.
    for w in (cwriter, uwriter):
        w.get_extra_info("socket").setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    born = loop.time()

    async def pump(reader, writer, not_before):
        queue = asyncio.Queue()

        async def deliver():
            while True:
                due, data = await queue.get()
                await asyncio.sleep(max(0, due - loop.time()))
                if not data:
                    if writer.can_write_eof():
                        writer.write_eof()
                    return
                writer.write(data)
                await writer.drain()

        task = asyncio.create_task(deliver())
        while True:
            data = await reader.read(65536)
            queue.put_nowait((max(loop.time(), not_before) + rtt / 2, data))
            if not data:
                break
        await task

    try:
        await asyncio.gather(pump(creader, uwriter, born + rtt), pump(ureader, cwriter, born))
    except OSError:
        pass
    finally:
        cwriter.close()
        uwriter.close()


def relay(listener, upstream, rtt):
    async def run():
        srv = await asyncio.start_server(lambda r, w: relay_conn(r, w, upstream, rtt), sock=listener)
        await srv.serve_forever()

    asyncio.run(run())


def ttfb(port, origin_port, cert, direct, samples):
    ctx = client_ctx(cert)
    out = []
    for _ in range(samples):
        t0 = time.perf_counter()
        with open_tls(port, origin_port, ctx, direct) as conn:
            conn.sendall(REQ.pack(b"D", 1))
            recv_n(conn, 1)
            out.append((time.perf_counter() - t0) * 1e3)
    return out


def listen():
    s = socket.create_server((HOST, 0), backlog=128)
    return s, s.getsockname()[1]


def spawn(stack, target, *args):
    p = CTX.Process(target=target, args=args, daemon=False)
    p.start()

    def stop():
        p.terminate()
        p.join(5)

    stack.callback(stop)


def start_proxy(stack, work, variant, data, rtt, log_dir):
    engine = "xray" if variant == "xray" else "calibox"
    srv, cli, socks = ccb.make_configs(work, engine, "vless_reality_vision", data)
    paths = [Path(spec[0][-1]) for spec in (srv, cli)]
    server_cfg, client_cfg = (json.loads(p.read_text()) for p in paths)
    if engine == "calibox":
        for leg in (server_cfg["inbounds"][0], client_cfg["outbounds"][0]):
            tr = leg["transport"]
            tr["config"]["tcp-congestion"] = {"algorithm": "system"}
            if variant == "reality-vision":
                del tr["config"]["ext"]
    else:
        for leg in (server_cfg["inbounds"][0], client_cfg["outbounds"][0]):
            reality = leg["streamSettings"]["realitySettings"]
            del reality["enable-ech-splice"], reality["spliceSecret"]
        # Xray 26.12 only takes the flat form.
        out = client_cfg["outbounds"][0]
        [server] = out["settings"].pop("vnext")
        [user] = server.pop("users")
        out["settings"] |= server | user
    if rtt:
        listener, port = listen()
        spawn(stack, relay, listener, srv[2], rtt)
        listener.close()
        if engine == "calibox":
            client_cfg["outbounds"][0]["port"] = port
        else:
            client_cfg["outbounds"][0]["settings"]["port"] = port
    for p, cfg in zip(paths, (server_cfg, client_cfg)):
        p.write_text(json.dumps(cfg))

    procs = {}
    for role, (cmd, cwd, port, _) in (("server", srv), ("client", cli)):
        log = stack.enter_context(open(log_dir / f"{variant}-{role}{'-rtt' if rtt else ''}.log", "ab"))
        p = subprocess.Popen(cmd, cwd=cwd, stdin=subprocess.DEVNULL, stdout=log, stderr=log)

        def stop(p=p):
            p.terminate()
            try:
                p.wait(3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()

        stack.callback(stop)
        deadline = time.monotonic() + 10
        while True:
            ccb.require(p.poll() is None, f"{variant} {role} exited early, see {log.name}")
            try:
                socket.create_connection((HOST, port), timeout=0.5).close()
                break
            except OSError:
                ccb.require(time.monotonic() < deadline, f"{variant} {role} not ready")
                time.sleep(0.05)
        procs[role] = p
    time.sleep(0.3)
    return socks, procs


def run_variant(variant, data, args, rtt):
    direct = variant == "direct"
    cert, port = str(data["cert"]), data["origin_port"]
    with tempfile.TemporaryDirectory(prefix="dirtls-bench-") as td, ExitStack() as stack:
        if not direct:
            entry, procs = start_proxy(stack, Path(td), variant, data, rtt, args.log_dir)
        else:
            entry, procs = port, {}
            if rtt:
                listener, entry = listen()
                spawn(stack, relay, listener, port, rtt)
                listener.close()
        ttfb(entry, port, cert, direct, 2)  # warmup
        if rtt:
            return {"ttfb_ms": ttfb(entry, port, cert, direct, args.samples)}
        total = args.mib << 20
        return {
            "down_1": bulk(entry, port, cert, direct, procs, b"D", 1, total),
            "down_4": bulk(entry, port, cert, direct, procs, b"D", 4, total),
            "up_4": bulk(entry, port, cert, direct, procs, b"U", 4, total),
        }


def version(cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout.strip().split("\n")[0]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--calibox", type=Path, required=True)
    ap.add_argument("--xray", type=Path, required=True)
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--mib", type=int, default=2048, help="MiB per bulk measurement")
    ap.add_argument("--rtt-ms", type=float, default=50)
    ap.add_argument("--samples", type=int, default=10, help="TTFB samples per variant and round")
    ap.add_argument("--log-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    args.log_dir.mkdir(parents=True, exist_ok=True)

    order = ["direct", *VARIANTS]
    raw = {v: [] for v in order}
    with tempfile.TemporaryDirectory(prefix="dirtls-certs-") as td, ExitStack() as stack:
        cert, key = Path(td, "cert.pem"), Path(td, "key.pem")
        cert_pem, key_pem = ccb.generate_self_signed_cert()
        cert.write_bytes(cert_pem)
        key.write_bytes(key_pem)
        sk = x25519.X25519PrivateKey.generate()
        b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
        listener, origin_port = listen()
        spawn(stack, origin, listener, str(cert), str(key))
        listener.close()
        cover = ccb.ThreadedTlsCover(cert, key)
        stack.callback(cover.close)
        data = {
            "calibox": args.calibox.resolve(strict=True), "xray": args.xray.resolve(strict=True),
            "cert": cert, "key": key, "cover_port": cover.port, "origin_port": origin_port,
            "x25519_priv": b64(sk.private_bytes_raw()), "x25519_pub": b64(sk.public_key().public_bytes_raw()),
        }
        for i in range(args.rounds):
            for v in order[i % len(order):] + order[: i % len(order)]:
                print(f"[round {i + 1}/{args.rounds}] {v}", file=sys.stderr, flush=True)
                raw[v].append(run_variant(v, data, args, 0) | run_variant(v, data, args, args.rtt_ms / 1e3))

    summary = {}
    for v, rows in raw.items():
        s = summary[v] = {}
        for case in ("down_1", "down_4", "up_4"):
            s[case] = {}
            for k in rows[0][case]:
                xs = [r[case][k] for r in rows]
                s[case][k] = {"median": round(statistics.median(xs), 3), "min": round(min(xs), 3), "max": round(max(xs), 3)}
        xs = [x for r in rows for x in r["ttfb_ms"]]
        s["ttfb_ms"] = {"median": round(statistics.median(xs), 1), "min": round(min(xs), 1), "max": round(max(xs), 1)}
    result = {
        "meta": {"rounds": args.rounds, "mib": args.mib, "rtt_ms": args.rtt_ms, "samples": args.samples,
                 "calibox": version([args.calibox, "--version"]), "xray": version([args.xray, "version"]),
                 "kernel": os.uname().release,
                 "cpu": re.search(r"model name\s*: (.*)", Path("/proc/cpuinfo").read_text())[1]},
        "summary": summary, "raw": raw,
    }
    if args.out:
        args.out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: result[k] for k in ("meta", "summary")}, indent=2))


if __name__ == "__main__":
    main()
