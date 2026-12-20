#!/usr/bin/env python3
"""Linux 回环中转基准，详细用法见 relay_bench.md。"""

import argparse
import asyncio
from contextlib import AsyncExitStack, ExitStack, asynccontextmanager, contextmanager
import http.client
import json
import math
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


HOST = "127.0.0.1"
CHUNK = bytes(range(256)) * 256
EOF_MARK = b"received FIN"
MULTI = b"multi-reply"
REPLIES = {MULTI + bytes([i]) for i in range(3)}
UDP_SIZE = 1200
TIMEOUT = 5


def require(condition, message):
    if not condition:
        raise ValueError(message)


async def tcp_echo(reader, writer):
    try:
        while True:
            data = await reader.read(len(CHUNK))
            if not data:
                # 只在收到 FIN 后回写，防止仅验证回显就误判半关闭成功。
                writer.write(EOF_MARK)
                await writer.drain()
                return
            writer.write(data)
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


class UdpEcho(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        if data == MULTI:
            for reply in sorted(REPLIES):
                self.transport.sendto(reply, peer)
        else:
            self.transport.sendto(data, peer)


def address(port):
    return b"\x01" + socket.inet_aton(HOST) + struct.pack("!H", port)


@asynccontextmanager
async def connect(proxy, port):
    """port 为 None 时建立 UDP ASSOCIATE，控制流保持到数据测试结束。"""
    reader, writer = await asyncio.open_connection(HOST, proxy or port)
    try:
        relay = None
        if proxy:
            writer.write(b"\x05\x01\x00")
            require(await reader.readexactly(2) == b"\x05\x00", "SOCKS5 协商失败")
            request = b"\x03\x00\x01" + bytes(6) if port is None else b"\x01\x00" + address(port)
            writer.write(b"\x05" + request)
            header = await reader.readexactly(4)
            require(header[:3] == b"\x05\x00\x00", f"SOCKS5 请求失败 {header.hex()}")
            atyp = header[3]
            if atyp == 3:
                length = (await reader.readexactly(1))[0]
            else:
                require(atyp in (1, 4), f"未知地址类型 {atyp}")
                length = 4 if atyp == 1 else 16
            bound = await reader.readexactly(length)
            relay = struct.unpack("!H", await reader.readexactly(2))[0]
            if port is None:
                require(atyp == 1 and bound in (bytes(4), socket.inet_aton(HOST))
                        and relay != 0, "UDP 中继未返回有效的本机 IPv4 地址")
        yield reader, writer, relay
    finally:
        writer.close()


@asynccontextmanager
async def udp_socket(proxy, target):
    async with AsyncExitStack() as stack:
        relay = target
        if proxy:
            _, _, relay = await stack.enter_async_context(connect(proxy, None))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.connect((HOST, relay))
            yield sock, b"\x00\x00\x00" + address(target) if proxy else b""


def connections(control):
    client = http.client.HTTPConnection(HOST, control, timeout=1)
    try:
        client.request("GET", "/connections")
        response = client.getresponse()
        require(response.status == 200, f"/connections 返回 HTTP {response.status}")
        return json.load(response)
    finally:
        client.close()


def verify_path(nodes):
    evidence = {}
    for name, (proc, control, expected) in nodes.items():
        deadline = time.monotonic() + 2
        while True:
            require(proc.poll() is None, f"{name} 进程提前退出")
            state = connections(control)
            chains = [c["chains"] for c in state["connections"]
                      if c["metadata"]["network"] == "tcp"]
            if [expected] in chains:
                break
            require(time.monotonic() < deadline,
                    f"{name} 活跃 TCP 期望 [{expected}]，实际 {chains}")
            time.sleep(0.02)
        evidence[name] = {"tcp_chains": chains, "uploadTotal": state["uploadTotal"],
                          "downloadTotal": state["downloadTotal"]}
    return evidence


def reserve_port(stack):
    sock = stack.enter_context(socket.socket())
    sock.bind((HOST, 0))
    return sock.getsockname()[1]


@contextmanager
def node(binary, root, name, upstream, lua):
    work = root / name
    work.mkdir()
    with ExitStack() as ports:
        inbound, control = reserve_port(ports), reserve_port(ports)
        outbound = "hop" if upstream else "DIRECT"
        config = {
            "inbounds": [{"type": "socks5", "name": "local", "listen": f"{HOST}:{inbound}"}],
            "outbounds": [{"name": "hop", "type": "socks5", "server": HOST,
                           "port": upstream}] if upstream else [],
            "route": [f"MATCH,{outbound}"],
            "dns": {"enable": False},
            "api": {"enable": True, "listen": f"{HOST}:{control}"},
        }
        if lua:
            (work / "select.lua").write_text('return function(f) return f.inbound == "local" end')
            config["route"] = [f"LUA,select.lua,{outbound}", "MATCH,REJECT"]
        path = work / "config.yaml"
        path.write_text(json.dumps(config), encoding="utf-8")
        check = subprocess.run([binary, "--check", "-c", path], cwd=work,
                               capture_output=True, timeout=10)
        require(check.returncode == 0,
                f"{name} 配置检查失败 {(check.stdout + check.stderr)[-1500:].decode(errors='replace')}")

    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen([binary, "-c", path], cwd=work, stdout=log,
                                stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + TIMEOUT
            while True:
                require(proc.poll() is None, f"{name} 启动失败，退出码 {proc.returncode}")
                try:
                    connections(control)
                    with socket.create_connection((HOST, inbound), timeout=1):
                        break
                except (OSError, http.client.HTTPException):
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.03)
            yield inbound, (proc, control, outbound)
            require(proc.poll() is None, f"{name} 进程提前退出")
        except Exception:
            size = os.fstat(log.fileno()).st_size
            tail = os.pread(log.fileno(), 1500, max(0, size - 1500))
            if tail:
                print(name, tail.decode(errors="replace"), file=sys.stderr)
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


@contextmanager
def topology(binary, hops, lua):
    proxy, nodes = None, {}
    with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        for index in reversed(range(hops)):
            name = "entry" if index == 0 else "exit"
            proxy, nodes[name] = stack.enter_context(node(binary, Path(temp), name, proxy, lua))
        yield proxy, nodes


async def check_tcp(proxy, port, nodes, result):
    result["tcp_half_close"] = False
    async with connect(proxy, port) as (reader, writer, _):
        writer.write(CHUNK)
        require(await reader.readexactly(len(CHUNK)) == CHUNK, "TCP 回显数据错误")
        result["path"] = verify_path(nodes)
        tail = CHUNK[:12345]
        writer.write(tail)
        writer.write_eof()
        expected = tail + EOF_MARK
        require(await reader.readexactly(len(expected)) == expected, "TCP 半关闭后回传错误")
        require(await reader.read(1) == b"", "TCP 半关闭后未正常结束")
        result["tcp_half_close"] = True


async def receive(sock, header):
    data = await asyncio.get_running_loop().sock_recv(sock, 65535)
    require(data.startswith(header), "UDP 帧头或来源地址错误")
    return data[len(header):]


async def check_udp(proxy, port, result):
    attempts = result["udp_multi_reply"] = []
    for _ in range(3):
        async with udp_socket(proxy, port) as (sock, header):
            pending = REPLIES.copy()
            sock.send(header + MULTI)
            try:
                while pending:
                    reply = await asyncio.wait_for(receive(sock, header), 0.5)
                    require(reply in pending, "UDP 多响应内容错误或重复")
                    pending.remove(reply)
            except asyncio.TimeoutError:
                pass
            attempts.append({"received": 3 - len(pending), "lost": len(pending)})
            if not pending:
                return
    raise ValueError("UDP 同一请求未收到三个不同的响应")


def percentiles(samples):
    require(samples, "没有有效的延迟样本")
    samples.sort()
    return {f"p{p}": round(samples[math.ceil(len(samples) * p / 100) - 1] * 1e6, 2)
            for p in (50, 95, 99)}


async def tcp_stream(reader, writer, chunks):
    async def send():
        for _ in range(chunks):
            writer.write(CHUNK)
            await writer.drain()

    async def read():
        for _ in range(chunks):
            require(await reader.readexactly(len(CHUNK)) == CHUNK, "TCP 数据错误")

    await together([send(), read()])


async def together(coroutines):
    tasks = [asyncio.create_task(coro) for coro in coroutines]
    try:
        return await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def udp_stream(sock, header, packets, window):
    # 每批只接收本批的唯一序号，过期包和重复包不计入 goodput。
    suffix = os.urandom(UDP_SIZE - 4)
    rtts = []
    ignored = 0
    lost = 0
    for first in range(0, packets, window):
        end = min(first + window, packets)
        pending = set(range(first, end))
        start = time.perf_counter()
        for seq in range(first, end):
            sock.send(header + struct.pack("!I", seq) + suffix)

        async def drain():
            nonlocal ignored
            while pending:
                data = await receive(sock, header)
                stamp = time.perf_counter()
                require(len(data) == UDP_SIZE and data[4:] == suffix, "UDP 数据错误")
                seq = struct.unpack_from("!I", data)[0]
                require(seq < end, f"UDP 非法序号 {seq}")
                if seq in pending:
                    pending.remove(seq)
                    if window == 1:
                        rtts.append(stamp - start)
                else:
                    ignored += 1

        try:
            await asyncio.wait_for(drain(), 0.05)
        except asyncio.TimeoutError:
            pass
        lost += len(pending)
    return lost, ignored, rtts


def udp_counts(sent, streams):
    lost = sum(row[0] for row in streams)
    require(lost < sent, "UDP 全部丢失")
    return {"sent": sent, "received": sent - lost, "lost": lost,
            "loss_pct": round(lost * 100 / sent, 4),
            "late_or_duplicate": sum(row[1] for row in streams)}


def resources(nodes):
    data = {}
    for name, (proc, _, _) in nodes.items():
        root = Path("/proc") / str(proc.pid)
        # stat 的 comm 可能含空格。去掉 pid 和 comm，utime/stime 为原始第 14/15 列。
        fields = (root / "stat").read_bytes().rsplit(b")", 1)[1].split()
        cpu = (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
        status = {}
        for line in (root / "status").read_text(errors="replace").splitlines():
            if line.startswith(("VmRSS:", "VmHWM:")):
                status[line.split(":")[0]] = int(line.split()[1])
        data[name] = {"cpu_s": cpu, "rss_kib": status["VmRSS"], "peak_rss_kib": status["VmHWM"]}
    return data


@contextmanager
def timed(result, nodes):
    before = resources(nodes)
    start = time.perf_counter()
    yield
    elapsed = time.perf_counter() - start
    after = resources(nodes)
    for name, stats in after.items():
        cpu = stats["cpu_s"] - before[name]["cpu_s"]
        stats.update(cpu_s=round(cpu, 6), cpu_pct=round(100 * cpu / elapsed, 2))
    result.update(seconds=elapsed, processes=after)


async def connection_latency(proxy, port, count):
    samples = []
    for _ in range(count):
        start = time.perf_counter()
        async with connect(proxy, port) as (reader, writer, _):
            samples.append(time.perf_counter() - start)
            writer.write_eof()
            require(await reader.readexactly(len(EOF_MARK)) == EOF_MARK, "TCP 建连探测未到达源站")
    return percentiles(samples)


async def measure(proxy, nodes, ports, load, udp):
    count = load["concurrency"]
    samples = load["samples"]
    latency, bulk = {}, {}
    if udp:
        async with udp_socket(proxy, ports[1]) as stream:
            with timed(latency, nodes):
                row = await udp_stream(*stream, samples, 1)
            latency.update(udp_counts(samples, [row]), rtt_us=percentiles(row[2]))
    else:
        latency["connect_us"] = await connection_latency(proxy, ports[0], load["connections"])
        rtts = []
        async with connect(proxy, ports[0]) as (reader, writer, _):
            with timed(latency, nodes):
                for seq in range(samples):
                    data = struct.pack("!I", seq) + bytes(60)
                    start = time.perf_counter()
                    writer.write(data)
                    require(await reader.readexactly(len(data)) == data, "TCP 延迟回显错误")
                    rtts.append(time.perf_counter() - start)
        latency.update(received=samples, rtt_us=percentiles(rtts))

    async with AsyncExitStack() as stack:
        if udp:
            streams = [await stack.enter_async_context(udp_socket(proxy, ports[1]))
                       for _ in range(count)]
            packets = load["udp_packets"]
            with timed(bulk, nodes):
                rows = await together([udp_stream(*s, packets, load["window"]) for s in streams])
            bulk.update(udp_counts(count * packets, rows))
            size = bulk["received"] * UDP_SIZE
        else:
            streams = [await stack.enter_async_context(connect(proxy, ports[0]))
                       for _ in range(count)]
            chunks = load["tcp_chunks"]
            with timed(bulk, nodes):
                await together([tcp_stream(r, w, chunks) for r, w, _ in streams])
            size = count * chunks * len(CHUNK)
        bulk.update(bytes=size, mbps=round(size * 8 / bulk["seconds"] / 1e6, 3))
    return {"latency": latency, "throughput": bulk}


def error_text(exc):
    return f"{type(exc).__name__} {exc}".strip()


async def scenario(binary, hops, ports, load, result):
    with topology(binary, hops, load["lua"]) as (proxy, nodes):
        errors = result["errors"] = {}
        try:
            await asyncio.wait_for(check_tcp(proxy, ports[0], nodes, result), TIMEOUT)
        except Exception as exc:
            errors["tcp_check"] = error_text(exc)
        try:
            await asyncio.wait_for(check_udp(proxy, ports[1], result), TIMEOUT)
        except Exception as exc:
            errors["udp_check"] = error_text(exc)
        if "path" not in result:
            return
        for protocol in ("tcp", "udp"):
            rows = result[protocol] = []
            try:
                for i in range(-load["warmup"], load["rounds"]):
                    run = measure(proxy, nodes, ports, load, protocol == "udp")
                    row = await asyncio.wait_for(run, 30)
                    if i >= 0:
                        rows.append(row)
            except Exception as exc:
                errors[protocol] = error_text(exc)


async def run(binary, quick, report):
    require(sys.platform.startswith("linux"), "需要 Linux /proc")
    binary = binary.resolve(strict=True)
    load = report["load"] = {
        "connections": 10 if quick else 100, "lua": report["lua"], "rounds": 2 if quick else 5, "warmup": 1, "concurrency": 2 if quick else 4,
        "samples": 100 if quick else 500, "tcp_chunks": 64 if quick else 512,
        "tcp_chunk_bytes": len(CHUNK), "udp_packets": 512 if quick else 4096,
        "udp_bytes": UDP_SIZE, "window": 16,
    }
    loop = asyncio.get_running_loop()
    async with await asyncio.start_server(tcp_echo, HOST, 0) as tcp:
        udp, _ = await loop.create_datagram_endpoint(UdpEcho, local_addr=(HOST, 0))
        try:
            ports = tcp.sockets[0].getsockname()[1], udp.get_extra_info("sockname")[1]
            for hops, name in enumerate(("direct", "single", "double")):
                result = report[name] = {}
                try:
                    await scenario(binary, hops, ports, load, result)
                    result["ok"] = not result["errors"]
                except Exception as exc:
                    result.update(ok=False, error=error_text(exc))
        finally:
            udp.close()
    report["ok"] = all(report[name]["ok"] for name in ("direct", "single", "double"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="calibox-core release 可执行文件路径")
    parser.add_argument("--quick", action="store_true", help="缩小负载，快速检查中转")
    parser.add_argument("--lua", action="store_true", help="每跳使用 LuaJIT 选择同一出站")
    args = parser.parse_args()
    report = {"ok": False, "quick": args.quick, "lua": args.lua}
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        asyncio.run(run(args.binary, args.quick, report))
    except (Exception, KeyboardInterrupt) as exc:
        report["error"] = error_text(exc)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
