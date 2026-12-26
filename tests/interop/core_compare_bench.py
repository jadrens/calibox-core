#!/usr/bin/env python3
"""Fair loopback performance comparison across calibox-core, forked/xray, and forked/mihomo.

Uses ephemeral local keys/certs only (no real credentials). Measures:
- TCP bulk throughput (4 concurrent streams x 32 MiB)
- TCP inner-TLS bulk throughput for VLESS+REALITY+Vision (4 x 16 MiB, exercises Vision/DirTLS splice)
- TCP single-stream RTT p50/p95/p99 (200 x 64B)
- TCP connect+handshake latency p50/p95/p99 (30 connections)
- UDP bulk throughput & loss (4 streams x 2048 x 1200B pkts) and UDP RTT (200 x 1200B)
- Process CPU% and End/Peak RSS (KiB) via Linux /proc/<pid>
"""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import datetime
import ipaddress
import json
import math
import os
from pathlib import Path
import secrets
import selectors
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.x509.oid import NameOID

HOST = "127.0.0.1"
CHUNK = bytes(range(256)) * 1024  # 256 KiB
SOCK_BUF = 262144
UDP_SIZE = 1200
TIMEOUT = 15


def require(cond, msg):
    if not cond:
        raise RuntimeError(msg)


def percentiles(samples):
    require(samples, "no latency samples")
    s = sorted(samples)
    return {
        f"p{p}": round(s[max(0, math.ceil(len(s) * p / 100) - 1)] * 1e6, 1)
        for p in (50, 95, 99)
    }


def generate_self_signed_cert(host="localhost"):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(host), x509.IPAddress(ipaddress.ip_address(HOST))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def reserve_ports(count):
    socks = []
    ports = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind((HOST, 0))
            ports.append(s.getsockname()[1])
            socks.append(s)
    finally:
        for s in socks:
            s.close()
    return ports


def reserve_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


class ThreadedTcpEcho:
    def __init__(self, tls_ctx=None):
        self.tls_ctx = tls_ctx
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((HOST, 0))
        self.sock.listen(128)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _serve_conn(self, conn):
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(TIMEOUT)
            if self.tls_ctx is not None:
                try:
                    conn = self.tls_ctx.wrap_socket(conn, server_side=True)
                except OSError:
                    return
            buf = bytearray(SOCK_BUF)
            view = memoryview(buf)
            while not self._stop.is_set():
                try:
                    n = conn.recv_into(view)
                except (OSError, TimeoutError):
                    break
                if n <= 0:
                    break
                try:
                    conn.sendall(view[:n])
                except OSError:
                    break
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve_conn, args=(conn,), daemon=True).start()

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


class ThreadedTlsCover:
    """Minimal TLS 1.3 cover target for REALITY ServerHello borrowing."""

    def __init__(self, cert_path, key_path):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.set_alpn_protocols(["h2"])
        self.ctx.load_cert_chain(str(cert_path), str(key_path))
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((HOST, 0))
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _handle(self, conn):
        try:
            conn.settimeout(3)
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                tls.recv(1024)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _loop(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


class ThreadedUdpEcho:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        self.sock.bind((HOST, 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                data, peer = self.sock.recvfrom(65535)
                self.sock.sendto(data, peer)
            except TimeoutError:
                continue
            except OSError:
                break

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


def socks5_connect(proxy_port, target_host, target_port, timeout=TIMEOUT):
    s = socket.create_connection((HOST, proxy_port), timeout=timeout)
    s.settimeout(timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(b"\x05\x01\x00")
    resp = s.recv(2, socket.MSG_WAITALL)
    require(resp == b"\x05\x00", f"SOCKS5 auth failed: {resp!r}")
    host_b = target_host.encode()
    try:
        ip_b = socket.inet_aton(target_host)
        addr = b"\x01" + ip_b
    except OSError:
        addr = b"\x03" + bytes([len(host_b)]) + host_b
    s.sendall(b"\x05\x01\x00" + addr + struct.pack("!H", target_port))
    hdr = s.recv(4, socket.MSG_WAITALL)
    require(len(hdr) == 4 and hdr[1] == 0, f"SOCKS5 connect rejected: {hdr!r}")
    atyp = hdr[3]
    if atyp == 1:
        s.recv(6, socket.MSG_WAITALL)
    elif atyp == 4:
        s.recv(18, socket.MSG_WAITALL)
    elif atyp == 3:
        ln = s.recv(1, socket.MSG_WAITALL)[0]
        s.recv(ln + 2, socket.MSG_WAITALL)
    else:
        raise RuntimeError(f"bad atyp {atyp}")
    return s


def socks5_udp_assoc(proxy_port, timeout=TIMEOUT):
    ctrl = socket.create_connection((HOST, proxy_port), timeout=timeout)
    ctrl.settimeout(timeout)
    ctrl.sendall(b"\x05\x01\x00")
    require(ctrl.recv(2, socket.MSG_WAITALL) == b"\x05\x00", "SOCKS5 UDP greeting failed")
    ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    hdr = ctrl.recv(4, socket.MSG_WAITALL)
    require(len(hdr) == 4 and hdr[1] == 0, f"SOCKS5 UDP ASSOCIATE rejected: {hdr!r}")
    atyp = hdr[3]
    if atyp == 1:
        ip = socket.inet_ntoa(ctrl.recv(4, socket.MSG_WAITALL))
    elif atyp == 4:
        ip = socket.inet_ntop(socket.AF_INET6, ctrl.recv(16, socket.MSG_WAITALL))
    else:
        raise RuntimeError(f"unexpected UDP assoc atyp {atyp}")
    port = struct.unpack("!H", ctrl.recv(2, socket.MSG_WAITALL))[0]
    if ip in ("0.0.0.0", "::"):
        ip = HOST
    udp = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    udp.connect((ip, port))
    return ctrl, udp


def proc_stats(procs):
    clk = os.sysconf("SC_CLK_TCK")
    out = {}
    for role, proc in procs.items():
        root = Path(f"/proc/{proc.pid}")
        fields = (root / "stat").read_bytes().rsplit(b")", 1)[1].split()
        cpu = (int(fields[11]) + int(fields[12])) / clk
        rss = peak = 0
        for line in (root / "status").read_text(errors="replace").splitlines():
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1])
            elif line.startswith("VmHWM:"):
                peak = int(line.split()[1])
        out[role] = {"cpu_s": cpu, "rss_kib": rss, "peak_rss_kib": peak}
    return out


@contextmanager
def measure_procs(procs):
    before = proc_stats(procs)
    t0 = time.perf_counter()
    res = {}
    yield res
    elapsed = max(time.perf_counter() - t0, 1e-9)
    after = proc_stats(procs)
    for role, st in after.items():
        d_cpu = st["cpu_s"] - before[role]["cpu_s"]
        st["cpu_s"] = round(d_cpu, 4)
        st["cpu_pct"] = round(100.0 * d_cpu / elapsed, 1)
    res["seconds"] = round(elapsed, 4)
    res["processes"] = after


@contextmanager
def run_daemon(cmd, cwd, ready_port, ready_proto="tcp", label="proc"):
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + TIMEOUT
            while True:
                if proc.poll() is not None:
                    size = os.fstat(log.fileno()).st_size
                    tail = os.pread(log.fileno(), 2000, max(0, size - 2000)).decode(errors="replace")
                    raise RuntimeError(f"{label} exited early ({proc.returncode}):\n{tail}")
                if ready_proto == "tcp":
                    try:
                        with socket.create_connection((HOST, ready_port), timeout=0.5):
                            # Mihomo opens listener before tunnel.OnRunning(); give startup a brief settle window.
                            time.sleep(0.3)
                            break
                    except OSError:
                        pass
                else:
                    # Wait slightly then accept UDP/TCP probe or sleep for UDP servers
                    time.sleep(0.4)
                    if proc.poll() is None:
                        break
                if time.monotonic() >= deadline:
                    size = os.fstat(log.fileno()).st_size
                    tail = os.pread(log.fileno(), 2000, max(0, size - 2000)).decode(errors="replace")
                    raise RuntimeError(f"{label} timed out waiting for port {ready_port}:\n{tail}")
                time.sleep(0.03)
            yield proc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def recv_exact(sock, n):
    buf = bytearray(n)
    view = memoryview(buf)
    got = 0
    while got < n:
        r = sock.recv_into(view[got:])
        if r <= 0:
            raise RuntimeError(f"unexpected EOF at {got}/{n}")
        got += r
    return buf


def _tcp_worker_tls(conn, total_bytes, tls_client_ctx):
    in_bio = ssl.MemoryBIO()
    out_bio = ssl.MemoryBIO()
    ssl_obj = tls_client_ctx.wrap_bio(in_bio, out_bio, server_hostname="localhost")
    while True:
        try:
            ssl_obj.do_handshake()
            break
        except ssl.SSLWantReadError:
            out_data = out_bio.read()
            if out_data:
                conn.sendall(out_data)
            raw = conn.recv(65536)
            if not raw:
                raise RuntimeError("TLS handshake EOF")
            in_bio.write(raw)
        except ssl.SSLWantWriteError:
            out_data = out_bio.read()
            if out_data:
                conn.sendall(out_data)
    out_data = out_bio.read()
    if out_data:
        conn.sendall(out_data)

    conn.setblocking(False)
    sel = selectors.DefaultSelector()
    sel.register(conn, selectors.EVENT_READ)
    try:
        chunk_view = memoryview(CHUNK)
        chunk_len = len(CHUNK)
        to_send = total_bytes
        send_off = 0
        remaining = total_bytes
        pending_out = bytearray()

        while remaining > 0 or pending_out:
            while to_send > 0 and len(pending_out) < 262144:
                avail = min(chunk_len - send_off, to_send)
                try:
                    n = ssl_obj.write(chunk_view[send_off : send_off + avail])
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    break
                to_send -= n
                send_off = (send_off + n) % chunk_len
                out_data = out_bio.read()
                if out_data:
                    pending_out.extend(out_data)

            while remaining > 0:
                try:
                    data = ssl_obj.read(min(65536, remaining))
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    break
                if not data:
                    raise RuntimeError(f"EOF with {remaining} remaining")
                remaining -= len(data)
            out_data = out_bio.read()
            if out_data:
                pending_out.extend(out_data)

            while pending_out:
                try:
                    sent = conn.send(pending_out)
                    if sent == 0:
                        raise RuntimeError("socket send returned 0")
                    del pending_out[:sent]
                except BlockingIOError:
                    break

            if remaining == 0 and not pending_out:
                break

            mask = (selectors.EVENT_READ if remaining > 0 else 0) | (
                selectors.EVENT_WRITE if pending_out else 0
            )
            sel.modify(conn, mask)
            events = sel.select(timeout=TIMEOUT)
            if not events:
                raise TimeoutError("timed out")
            for _, ev in events:
                if ev & selectors.EVENT_READ:
                    while True:
                        try:
                            raw = conn.recv(65536)
                        except BlockingIOError:
                            break
                        if not raw:
                            in_bio.write_eof()
                            while remaining > 0:
                                try:
                                    data = ssl_obj.read(min(65536, remaining))
                                except (ssl.SSLWantReadError, ssl.SSLWantWriteError, ssl.SSLEOFError):
                                    break
                                if not data:
                                    break
                                remaining -= len(data)
                            if remaining == 0:
                                break
                            raise RuntimeError(f"EOF with {remaining} remaining")
                        in_bio.write(raw)
                if ev & selectors.EVENT_WRITE and pending_out:
                    while pending_out:
                        try:
                            sent = conn.send(pending_out)
                            if sent == 0:
                                raise RuntimeError("socket send returned 0")
                            del pending_out[:sent]
                        except BlockingIOError:
                            break
    finally:
        sel.close()


def tcp_worker(proxy_port, echo_port, total_bytes, tls_client_ctx=None):
    conn = socks5_connect(proxy_port, HOST, echo_port)
    try:
        if tls_client_ctx is not None:
            _tcp_worker_tls(conn, total_bytes, tls_client_ctx)
            return
        chunks = total_bytes // len(CHUNK)
        err = []

        def writer():
            try:
                for _ in range(chunks):
                    conn.sendall(CHUNK)
            except BaseException as e:
                err.append(e)

        t = threading.Thread(target=writer, daemon=True)
        t.start()
        try:
            recv_buf = bytearray(SOCK_BUF)
            view = memoryview(recv_buf)
            remaining = chunks * len(CHUNK)
            while remaining > 0:
                r = conn.recv_into(view[: min(len(recv_buf), remaining)])
                if r <= 0:
                    raise RuntimeError(f"EOF with {remaining} remaining")
                remaining -= r
        finally:
            t.join(timeout=5)
        if err:
            raise err[0]
    finally:
        try:
            conn.close()
        except OSError:
            pass


def bench_tcp(socks_port, echo_port, procs, streams=4, mib_per_stream=32, rtt_samples=200, conns=30, tls_ctx=None):
    # Connect + optional TLS handshake latency
    conn_lat = []
    for _ in range(conns):
        t0 = time.perf_counter()
        s = socks5_connect(socks_port, HOST, echo_port)
        if tls_ctx is not None:
            s = tls_ctx.wrap_socket(s, server_hostname="localhost")
        s.sendall(b"ping")
        require(recv_exact(s, 4) == b"ping", "echo mismatch in connect probe")
        conn_lat.append(time.perf_counter() - t0)
        s.close()

    # Single-stream RTT
    rtts = []
    s = socks5_connect(socks_port, HOST, echo_port)
    try:
        if tls_ctx is not None:
            s = tls_ctx.wrap_socket(s, server_hostname="localhost")
        with measure_procs(procs) as lat_res:
            for seq in range(rtt_samples):
                pkt = struct.pack("!I", seq) + bytes(60)
                t0 = time.perf_counter()
                s.sendall(pkt)
                require(recv_exact(s, 64) == pkt, "RTT mismatch")
                rtts.append(time.perf_counter() - t0)
    finally:
        s.close()

    # Multi-stream TCP bulk throughput
    per_stream = mib_per_stream * 1024 * 1024
    with measure_procs(procs) as bulk_res:
        with ThreadPoolExecutor(max_workers=streams) as pool:
            futs = [pool.submit(tcp_worker, socks_port, echo_port, per_stream, tls_ctx) for _ in range(streams)]
            for f in futs:
                f.result()
    total_bytes = streams * per_stream
    mbps = round(total_bytes * 8.0 / bulk_res["seconds"] / 1e6, 2)
    return {
        "connect_us": percentiles(conn_lat),
        "rtt_us": percentiles(rtts),
        "rtt_procs": lat_res["processes"],
        "bulk_mbps": mbps,
        "bulk_seconds": bulk_res["seconds"],
        "bulk_procs": bulk_res["processes"],
    }


def udp_worker(socks_port, echo_port, packets, window=16):
    ctrl, udp = socks5_udp_assoc(socks_port)
    hdr = b"\x00\x00\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", echo_port)
    suffix = os.urandom(UDP_SIZE - 4)
    lost = 0
    rtts = []
    try:
        for start in range(0, packets, window):
            end = min(start + window, packets)
            pending = set(range(start, end))
            t0 = time.perf_counter()
            for seq in range(start, end):
                udp.send(hdr + struct.pack("!I", seq) + suffix)
            deadline = time.perf_counter() + 0.08
            while pending:
                rem = deadline - time.perf_counter()
                if rem <= 0:
                    break
                udp.settimeout(rem)
                try:
                    data = udp.recv(65535)
                except TimeoutError:
                    break
                if not data.startswith(hdr):
                    continue
                payload = data[len(hdr) :]
                if len(payload) == UDP_SIZE:
                    seq = struct.unpack_from("!I", payload)[0]
                    if seq in pending:
                        pending.remove(seq)
                        if window == 1:
                            rtts.append(time.perf_counter() - t0)
            lost += len(pending)
    finally:
        udp.close()
        ctrl.close()
    return packets - lost, lost, rtts


def bench_udp(socks_port, echo_port, procs, streams=4, packets_per_stream=2048, rtt_samples=200):
    with measure_procs(procs) as lat_res:
        rx, lost, rtts = udp_worker(socks_port, echo_port, rtt_samples, window=1)
    require(rx > 0, "all UDP RTT packets lost")

    with measure_procs(procs) as bulk_res:
        with ThreadPoolExecutor(max_workers=streams) as pool:
            rows = list(
                pool.map(
                    lambda _: udp_worker(socks_port, echo_port, packets_per_stream, window=16),
                    range(streams),
                )
            )
    total_rx = sum(r[0] for r in rows)
    total_lost = sum(r[1] for r in rows)
    total_sent = streams * packets_per_stream
    require(total_rx > 0, "all UDP bulk packets lost")
    mbps = round(total_rx * UDP_SIZE * 8.0 / bulk_res["seconds"] / 1e6, 2)
    return {
        "rtt_us": percentiles(rtts),
        "rtt_loss_pct": round(lost * 100.0 / rtt_samples, 2),
        "bulk_mbps": mbps,
        "bulk_loss_pct": round(total_lost * 100.0 / total_sent, 2),
        "bulk_seconds": bulk_res["seconds"],
        "bulk_procs": bulk_res["processes"],
    }


FREEDOM_ALLOW_LOCAL = {
    "protocol": "freedom",
    "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32", "::1/128"]}]},
}


def make_configs(work, engine, scenario, ctx_data):
    """Return (server_cmd_cfg, client_cmd_cfg) as tuples (cmd, cwd, ready_port, proto) or (None, ...)."""
    ports = reserve_ports(4)
    if engine == "calibox":
        binp = ctx_data["calibox"]
        if scenario == "socks_direct":
            p = ports[0]
            cpath = work / "c.yaml"
            (work / "state").mkdir(exist_ok=True)
            cpath.write_text(json.dumps({
                "config": {"data-dir": str(work / "state")},
                "dns": {"enable": False},
                "api": {"enable": False},
                "inbounds": [{"name": "s", "type": "socks5", "listen": f"{HOST}:{p}"}],
                "route": ["MATCH,DIRECT"],
            }))
            return None, ([str(binp), "-c", str(cpath)], work, p, "tcp"), p
        if scenario == "ss2022":
            sp, cp = ports[0], ports[1]
            key = base64.b64encode(os.urandom(16)).decode()
            scfg, ccfg = work / "s.yaml", work / "c.yaml"
            (work / "sstate").mkdir(exist_ok=True)
            (work / "cstate").mkdir(exist_ok=True)
            scfg.write_text(json.dumps({
                "config": {"data-dir": str(work / "sstate")},
                "dns": {"enable": False},
                "inbounds": [{"name": "ss-in", "type": "ss2022", "listen": f"{HOST}:{sp}", "cipher": "2022-blake3-aes-128-gcm", "password": key, "enable-udp": True}],
                "route": ["MATCH,DIRECT"],
            }))
            ccfg.write_text(json.dumps({
                "config": {"data-dir": str(work / "cstate")},
                "dns": {"enable": False},
                "inbounds": [{"name": "s", "type": "socks5", "listen": f"{HOST}:{cp}"}],
                "outbounds": [{"name": "out", "type": "ss2022", "server": HOST, "port": sp, "cipher": "2022-blake3-aes-128-gcm", "password": key, "enable-udp": True}],
                "route": ["MATCH,out"],
            }))
            return ([str(binp), "-c", str(scfg)], work, sp, "tcp"), ([str(binp), "-c", str(ccfg)], work, cp, "tcp"), cp
        if scenario == "hy2":
            sp, cp = ports[0], ports[1]
            auth = secrets.token_hex(12)
            scfg, ccfg = work / "s.yaml", work / "c.yaml"
            (work / "sstate").mkdir(exist_ok=True)
            (work / "cstate").mkdir(exist_ok=True)
            scfg.write_text(json.dumps({
                "config": {"data-dir": str(work / "sstate")},
                "dns": {"enable": False},
                "inbounds": [{
                    "name": "hy2-in", "type": "hy2", "listen": f"{HOST}:{sp}", "enable-udp": True,
                    "users": [{"auth": auth}],
                    "tls": {"certs": [{"cert-file": str(ctx_data["cert"]), "key-file": str(ctx_data["key"])}]},
                    "quic": {"congestion": "bbr"},
                }],
                "route": ["MATCH,DIRECT"],
            }))
            ccfg.write_text(json.dumps({
                "config": {"data-dir": str(work / "cstate")},
                "dns": {"enable": False},
                "inbounds": [{"name": "s", "type": "socks5", "listen": f"{HOST}:{cp}"}],
                "outbounds": [{
                    "name": "out", "type": "hy2", "server": HOST, "port": sp, "password": auth,
                    "tls": {"server-name": "localhost", "ca-file": str(ctx_data["cert"])}, "enable-udp": True,
                    "quic": {"congestion": "bbr"},
                }],
                "route": ["MATCH,out"],
            }))
            return ([str(binp), "-c", str(scfg)], work, sp, "udp"), ([str(binp), "-c", str(ccfg)], work, cp, "tcp"), cp
        if scenario == "vless_reality_vision":
            sp, cp = ports[0], ports[1]
            uid = str(uuid.uuid4())
            sid = secrets.token_hex(4)
            splice_sec = secrets.token_hex(16)
            scfg, ccfg = work / "s.yaml", work / "c.yaml"
            (work / "sstate").mkdir(exist_ok=True)
            (work / "cstate").mkdir(exist_ok=True)
            scfg.write_text(json.dumps({
                "config": {"data-dir": str(work / "sstate")},
                "dns": {"enable": False},
                "inbounds": [{
                    "name": "vl-in", "type": "vless", "listen": f"{HOST}:{sp}",
                    "enable-udp": True,
                    "transport": {
                        "type": "reality",
                        "config": {
                            "flow": "xtls-rprx-vision",
                            "target": f"{HOST}:{ctx_data['cover_port']}",
                            "server-name": "localhost",
                            "private-key": ctx_data["x25519_priv"],
                            "short-ids": [sid],
                            "ext": {"enable-dirtls": True, "splice-secret": splice_sec},
                        },
                    },
                    "users": [{"uuid": uid}],
                }],
                "route": ["MATCH,DIRECT"],
            }))
            ccfg.write_text(json.dumps({
                "config": {"data-dir": str(work / "cstate")},
                "dns": {"enable": False},
                "inbounds": [{"name": "s", "type": "socks5", "listen": f"{HOST}:{cp}"}],
                "outbounds": [{
                    "name": "out", "type": "vless", "server": HOST, "port": sp,
                    "uuid": uid,
                    "enable-udp": True,
                    "transport": {
                        "type": "reality",
                        "config": {
                            "flow": "xtls-rprx-vision-udp443",
                            "public-key": ctx_data["x25519_pub"],
                            "short-id": sid,
                            "server-name": "localhost",
                            "ext": {"enable-dirtls": True, "splice-secret": splice_sec},
                        },
                    },
                }],
                "route": ["MATCH,out"],
            }))
            return ([str(binp), "-c", str(scfg)], work, sp, "tcp"), ([str(binp), "-c", str(ccfg)], work, cp, "tcp"), cp

    if engine == "xray":
        binp = ctx_data["xray"]
        if scenario == "socks_direct":
            p = ports[0]
            cpath = work / "c.json"
            cpath.write_text(json.dumps({
                "log": {"loglevel": "error"},
                "inbounds": [{"listen": HOST, "port": p, "protocol": "socks", "settings": {"auth": "noauth", "udp": True, "ip": HOST}}],
                "outbounds": [{"protocol": "freedom"}],
            }))
            return None, ([str(binp), "run", "-c", str(cpath)], work, p, "tcp"), p
        if scenario == "ss2022":
            sp, cp = ports[0], ports[1]
            key = base64.b64encode(os.urandom(16)).decode()
            scfg, ccfg = work / "s.json", work / "c.json"
            scfg.write_text(json.dumps({
                "log": {"loglevel": "error"},
                "inbounds": [{"listen": HOST, "port": sp, "protocol": "shadowsocks", "settings": {"method": "2022-blake3-aes-128-gcm", "password": key, "network": "tcp,udp"}}],
                "outbounds": [FREEDOM_ALLOW_LOCAL],
            }))
            ccfg.write_text(json.dumps({
                "log": {"loglevel": "error"},
                "inbounds": [{"listen": HOST, "port": cp, "protocol": "socks", "settings": {"auth": "noauth", "udp": True, "ip": HOST}}],
                "outbounds": [{"protocol": "shadowsocks", "settings": {"servers": [{"address": HOST, "port": sp, "method": "2022-blake3-aes-128-gcm", "password": key}]}}],
            }))
            return ([str(binp), "run", "-c", str(scfg)], work, sp, "tcp"), ([str(binp), "run", "-c", str(ccfg)], work, cp, "tcp"), cp
        if scenario == "hy2":
            sp, cp = ports[0], ports[1]
            auth = secrets.token_hex(12)
            scfg, ccfg = work / "s.json", work / "c.json"
            scfg.write_text(json.dumps({
                "log": {"loglevel": "error"},
                "inbounds": [{
                    "listen": HOST, "port": sp, "protocol": "hysteria",
                    "settings": {"version": 2, "users": [{"auth": auth}]},
                    "streamSettings": {
                        "network": "hysteria", "security": "tls",
                        "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": str(ctx_data["cert"]), "keyFile": str(ctx_data["key"])}]},
                        "hysteriaSettings": {"version": 2},
                        "finalmask": {"quicParams": {"congestion": "bbr"}},
                    },
                }],
                "outbounds": [FREEDOM_ALLOW_LOCAL],
            }))
            ccfg.write_text(json.dumps({
                "log": {"loglevel": "error"},
                "inbounds": [{"listen": HOST, "port": cp, "protocol": "socks", "settings": {"auth": "noauth", "udp": True, "ip": HOST}}],
                "outbounds": [{
                    "protocol": "hysteria",
                    "settings": {"version": 2, "address": HOST, "port": sp},
                    "streamSettings": {
                        "network": "hysteria", "security": "tls",
                        "tlsSettings": {
                            "serverName": "localhost",
                            "alpn": ["h3"],
                            "pinnedPeerCertSha256": ctx_data["cert_sha256"],
                            "verifyPeerCertByName": "localhost",
                        },
                        "hysteriaSettings": {"version": 2, "auth": auth},
                        "finalmask": {"quicParams": {"congestion": "bbr"}},
                    },
                }],
            }))
            return ([str(binp), "run", "-c", str(scfg)], work, sp, "udp"), ([str(binp), "run", "-c", str(ccfg)], work, cp, "tcp"), cp
        if scenario == "vless_reality_vision":
            sp, cp = ports[0], ports[1]
            uid = str(uuid.uuid4())
            sid = secrets.token_hex(4)
            splice_sec = secrets.token_hex(16)
            scfg, ccfg = work / "s.json", work / "c.json"
            scfg.write_text(json.dumps({
                "log": {"loglevel": "error"},
                "inbounds": [{
                    "listen": HOST, "port": sp, "protocol": "vless",
                    "settings": {"clients": [{"id": uid, "flow": "xtls-rprx-vision"}], "decryption": "none"},
                    "streamSettings": {
                        "network": "raw", "security": "reality",
                        "realitySettings": {
                            "target": f"{HOST}:{ctx_data['cover_port']}",
                            "serverNames": ["localhost"],
                            "privateKey": ctx_data["x25519_priv"],
                            "shortIds": [sid],
                            "enable-ech-splice": True,
                            "spliceSecret": splice_sec,
                        },
                    },
                }],
                "outbounds": [FREEDOM_ALLOW_LOCAL],
            }))
            ccfg.write_text(json.dumps({
                "log": {"loglevel": "error"},
                "inbounds": [{"listen": HOST, "port": cp, "protocol": "socks", "settings": {"auth": "noauth", "udp": True, "ip": HOST}}],
                "outbounds": [{
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": HOST, "port": sp, "users": [{"id": uid, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
                    "streamSettings": {
                        "network": "raw", "security": "reality",
                        "realitySettings": {
                            "serverName": "localhost", "fingerprint": "chrome",
                            "publicKey": ctx_data["x25519_pub"], "shortId": sid,
                            "enable-ech-splice": True, "spliceSecret": splice_sec,
                        },
                    },
                }],
            }))
            return ([str(binp), "run", "-c", str(scfg)], work, sp, "tcp"), ([str(binp), "run", "-c", str(ccfg)], work, cp, "tcp"), cp

    if engine == "mihomo":
        binp = ctx_data["mihomo"]
        if scenario == "socks_direct":
            p = ports[0]
            sdir = work / "c"
            sdir.mkdir(exist_ok=True)
            cpath = sdir / "config.yaml"
            cpath.write_text(json.dumps({
                "mode": "rule", "socks-port": p, "bind-address": HOST, "log-level": "error", "ipv6": False,
                "rules": ["MATCH,DIRECT"],
            }))
            return None, ([str(binp), "-d", str(sdir), "-f", str(cpath)], work, p, "tcp"), p
        if scenario == "ss2022":
            sp, cp = ports[0], ports[1]
            key = base64.b64encode(os.urandom(16)).decode()
            sdir, cdir = work / "s", work / "c"
            sdir.mkdir(exist_ok=True)
            cdir.mkdir(exist_ok=True)
            scfg, ccfg = sdir / "config.yaml", cdir / "config.yaml"
            scfg.write_text(json.dumps({
                "mode": "rule", "log-level": "error", "ipv6": False,
                "listeners": [{"name": "ss-in", "type": "shadowsocks", "listen": HOST, "port": sp, "cipher": "2022-blake3-aes-128-gcm", "password": key, "udp": True}],
                "rules": ["MATCH,DIRECT"],
            }))
            ccfg.write_text(json.dumps({
                "mode": "rule", "socks-port": cp, "bind-address": HOST, "log-level": "error", "ipv6": False,
                "proxies": [{"name": "out", "type": "ss", "server": HOST, "port": sp, "cipher": "2022-blake3-aes-128-gcm", "password": key, "udp": True}],
                "rules": ["MATCH,out"],
            }))
            return ([str(binp), "-d", str(sdir), "-f", str(scfg)], work, sp, "tcp"), ([str(binp), "-d", str(cdir), "-f", str(ccfg)], work, cp, "tcp"), cp
        if scenario == "hy2":
            sp, cp = ports[0], ports[1]
            auth = secrets.token_hex(12)
            sdir, cdir = work / "s", work / "c"
            sdir.mkdir(exist_ok=True)
            cdir.mkdir(exist_ok=True)
            scert = sdir / "cert.pem"
            skey = sdir / "key.pem"
            shutil.copyfile(ctx_data["cert"], scert)
            shutil.copyfile(ctx_data["key"], skey)
            scfg, ccfg = sdir / "config.yaml", cdir / "config.yaml"
            scfg.write_text(json.dumps({
                "mode": "rule", "log-level": "error", "ipv6": False,
                "listeners": [{
                    "name": "hy2-in", "type": "hysteria2", "listen": HOST, "port": sp,
                    "users": {"u": auth},
                    "certificate": str(scert),
                    "private-key": str(skey),
                    "ignore-client-bandwidth": True,
                }],
                "rules": ["MATCH,DIRECT"],
            }))
            ccfg.write_text(json.dumps({
                "mode": "rule", "socks-port": cp, "bind-address": HOST, "log-level": "error", "ipv6": False,
                "proxies": [{
                    "name": "out", "type": "hysteria2", "server": HOST, "port": sp,
                    "password": auth, "sni": "localhost", "skip-cert-verify": True,
                }],
                "rules": ["MATCH,out"],
            }))
            return ([str(binp), "-d", str(sdir), "-f", str(scfg)], work, sp, "udp"), ([str(binp), "-d", str(cdir), "-f", str(ccfg)], work, cp, "tcp"), cp
        if scenario == "vless_reality_vision":
            # Mihomo client against forked/xray server (Mihomo has no native REALITY server listener)
            sp, cp = ports[0], ports[1]
            uid = str(uuid.uuid4())
            sid = secrets.token_hex(4)
            sdir, cdir = work / "s", work / "c"
            sdir.mkdir(exist_ok=True)
            cdir.mkdir(exist_ok=True)
            scfg, ccfg = sdir / "server.json", cdir / "config.yaml"
            scfg.write_text(json.dumps({
                "log": {"loglevel": "error"},
                "inbounds": [{
                    "listen": HOST, "port": sp, "protocol": "vless",
                    "settings": {"clients": [{"id": uid, "flow": "xtls-rprx-vision"}], "decryption": "none"},
                    "streamSettings": {
                        "network": "raw", "security": "reality",
                        "realitySettings": {
                            "target": f"{HOST}:{ctx_data['cover_port']}",
                            "serverNames": ["localhost"],
                            "privateKey": ctx_data["x25519_priv"],
                            "shortIds": [sid],
                        },
                    },
                }],
                "outbounds": [FREEDOM_ALLOW_LOCAL],
            }))
            ccfg.write_text(json.dumps({
                "mode": "rule", "socks-port": cp, "bind-address": HOST, "log-level": "error", "ipv6": False,
                "proxies": [{
                    "name": "out", "type": "vless", "server": HOST, "port": sp,
                    "uuid": uid, "flow": "xtls-rprx-vision", "udp": True, "tls": True,
                    "servername": "localhost", "client-fingerprint": "chrome",
                    "reality-opts": {"public-key": ctx_data["x25519_pub"], "short-id": sid, "support-x25519mlkem768": True},
                }],
                "rules": ["MATCH,out"],
            }))
            return ([str(ctx_data["xray"]), "run", "-c", str(scfg)], work, sp, "tcp"), ([str(binp), "-d", str(cdir), "-f", str(ccfg)], work, cp, "tcp"), cp

    raise ValueError(f"unsupported {engine} / {scenario}")


def run_case(engine, scenario, ctx_data, rounds=3, quick=False):
    mib = 8 if quick else 32
    tls_mib = 4 if quick else 16
    rtt_n = 50 if quick else 200
    conns = 10 if quick else 30
    udp_pkts = 512 if quick else 2048

    with tempfile.TemporaryDirectory(prefix=f"bench-{engine}-{scenario}-") as td:
        work = Path(td)
        srv_spec, cli_spec, socks_port = make_configs(work, engine, scenario, ctx_data)
        with ExitStack() as stack:
            procs = {}
            if srv_spec is not None:
                procs["server"] = stack.enter_context(run_daemon(*srv_spec, label=f"{engine}-{scenario}-srv"))
            procs["client"] = stack.enter_context(run_daemon(*cli_spec, label=f"{engine}-{scenario}-cli"))

            out = {"ok": True, "tcp": [], "udp": [], "tcp_tls": []}
            # Warmup TCP
            bench_tcp(socks_port, ctx_data["tcp_port"], procs, streams=2, mib_per_stream=2, rtt_samples=20, conns=5)
            for _ in range(rounds):
                out["tcp"].append(
                    bench_tcp(socks_port, ctx_data["tcp_port"], procs, streams=4, mib_per_stream=mib, rtt_samples=rtt_n, conns=conns)
                )

            if scenario == "vless_reality_vision":
                # Also benchmark inner TLS 1.3 stream (exercises Vision XTLS / DirTLS splice vs userspace TLS relay)
                try:
                    bench_tcp(socks_port, ctx_data["tls_echo_port"], procs, streams=2, mib_per_stream=2, rtt_samples=10, conns=3, tls_ctx=ctx_data["tls_client_ctx"])
                    for _ in range(rounds):
                        out["tcp_tls"].append(
                            bench_tcp(socks_port, ctx_data["tls_echo_port"], procs, streams=4, mib_per_stream=tls_mib, rtt_samples=rtt_n, conns=conns, tls_ctx=ctx_data["tls_client_ctx"])
                        )
                except Exception as exc:
                    if engine != "mihomo":
                        raise
                    out["tcp_tls"] = []
                    out["tcp_tls_error"] = f"mihomo Vision uplink direct-copy rejected by server TLS 1.3 record-boundary check: {exc}"

            if scenario in ("socks_direct", "ss2022", "hy2"):
                # Warmup UDP
                bench_udp(socks_port, ctx_data["udp_port"], procs, streams=2, packets_per_stream=128, rtt_samples=20)
                for _ in range(rounds):
                    out["udp"].append(
                        bench_udp(socks_port, ctx_data["udp_port"], procs, streams=4, packets_per_stream=udp_pkts, rtt_samples=rtt_n)
                    )
            return out


def summarize(rows, key):
    vals = sorted(r[key] for r in rows)
    return vals[len(vals) // 2]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--calibox", type=Path, required=True)
    ap.add_argument("--xray", type=Path, required=True)
    ap.add_argument("--mihomo", type=Path, required=True)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="bench-certs-") as cert_dir:
        cdir = Path(cert_dir)
        cert_pem, key_pem = generate_self_signed_cert("localhost")
        cert_sha256 = x509.load_pem_x509_certificate(cert_pem).fingerprint(hashes.SHA256()).hex()
        cert_path = cdir / "cert.pem"
        key_path = cdir / "key.pem"
        cert_path.write_bytes(cert_pem)
        key_path.write_bytes(key_pem)

        sk = x25519.X25519PrivateKey.generate()
        priv_b64 = base64.urlsafe_b64encode(sk.private_bytes_raw()).decode().rstrip("=")
        pub_b64 = base64.urlsafe_b64encode(sk.public_key().public_bytes_raw()).decode().rstrip("=")

        tls_srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        tls_srv_ctx.load_cert_chain(str(cert_path), str(key_path))
        tls_cli_ctx = ssl.create_default_context(cadata=cert_pem.decode())
        tls_cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_3

        tcp_echo = ThreadedTcpEcho()
        tls_echo = ThreadedTcpEcho(tls_ctx=tls_srv_ctx)
        cover = ThreadedTlsCover(cert_path, key_path)
        udp_echo = ThreadedUdpEcho()

        ctx_data = {
            "calibox": args.calibox.resolve(strict=True),
            "xray": args.xray.resolve(strict=True),
            "mihomo": args.mihomo.resolve(strict=True),
            "cert": cert_path,
            "key": key_path,
            "cert_sha256": cert_sha256,
            "x25519_priv": priv_b64,
            "x25519_pub": pub_b64,
            "tcp_port": tcp_echo.port,
            "tls_echo_port": tls_echo.port,
            "tls_client_ctx": tls_cli_ctx,
            "cover_port": cover.port,
            "udp_port": udp_echo.port,
        }

        results = {
            "meta": {
                "quick": args.quick,
                "rounds": args.rounds,
                "calibox_size": args.calibox.stat().st_size,
                "xray_size": args.xray.stat().st_size,
                "mihomo_size": args.mihomo.stat().st_size,
            },
            "scenarios": {},
        }
        try:
            for scenario in ("socks_direct", "ss2022", "hy2", "vless_reality_vision"):
                results["scenarios"][scenario] = {}
                for engine in ("calibox", "xray", "mihomo"):
                    try:
                        print(f"[RUN] {scenario} / {engine}", file=sys.stderr, flush=True)
                        res = run_case(engine, scenario, ctx_data, rounds=1 if args.quick else args.rounds, quick=args.quick)
                        summary = {
                            "tcp_bulk_mbps_med": summarize(res["tcp"], "bulk_mbps"),
                            "tcp_rtt_p50_us_med": sorted(r["rtt_us"]["p50"] for r in res["tcp"])[len(res["tcp"]) // 2],
                            "tcp_rtt_p99_us_med": sorted(r["rtt_us"]["p99"] for r in res["tcp"])[len(res["tcp"]) // 2],
                            "tcp_connect_p50_us_med": sorted(r["connect_us"]["p50"] for r in res["tcp"])[len(res["tcp"]) // 2],
                            "tcp_peak_rss_kib": {k: max(r["bulk_procs"][k]["peak_rss_kib"] for r in res["tcp"]) for k in res["tcp"][0]["bulk_procs"]},
                            "tcp_cpu_pct_med": {k: sorted(r["bulk_procs"][k]["cpu_pct"] for r in res["tcp"])[len(res["tcp"]) // 2] for k in res["tcp"][0]["bulk_procs"]},
                        }
                        if res["tcp_tls"]:
                            summary["tls_bulk_mbps_med"] = summarize(res["tcp_tls"], "bulk_mbps")
                            summary["tls_rtt_p50_us_med"] = sorted(r["rtt_us"]["p50"] for r in res["tcp_tls"])[len(res["tcp_tls"]) // 2]
                            summary["tls_connect_p50_us_med"] = sorted(r["connect_us"]["p50"] for r in res["tcp_tls"])[len(res["tcp_tls"]) // 2]
                        if res["udp"]:
                            summary["udp_bulk_mbps_med"] = summarize(res["udp"], "bulk_mbps")
                            summary["udp_bulk_loss_pct_med"] = sorted(r["bulk_loss_pct"] for r in res["udp"])[len(res["udp"]) // 2]
                            summary["udp_rtt_p50_us_med"] = sorted(r["rtt_us"]["p50"] for r in res["udp"])[len(res["udp"]) // 2]
                        res["summary"] = summary
                        results["scenarios"][scenario][engine] = res
                    except Exception as exc:
                        print(f"[ERR] {scenario} / {engine}: {exc}", file=sys.stderr, flush=True)
                        results["scenarios"][scenario][engine] = {"ok": False, "error": str(exc)}
        finally:
            tcp_echo.close()
            tls_echo.close()
            cover.close()
            udp_echo.close()

    payload = json.dumps(results, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload + "\n")
    print(payload)


if __name__ == "__main__":
    main()
