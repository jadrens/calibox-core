"""Compare the CPU time that calibox-core revisions need for the same work on loopback.

Every core runs both ends of a protocol: SOCKS5 inbound -> outbound -> inbound -> DIRECT.
"""

import argparse
import os
import signal
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

NODES = ("direct", "socks", "http", "ss", "vless", "hy2")
UUID = "00000000-0000-4000-8000-000000000001"


def free_ports(count):
    """Ports that are free for TCP and UDP."""
    ports, held = [], []
    while len(ports) < count:
        tcp, udp = socket.socket(), socket.socket(type=socket.SOCK_DGRAM)
        held += [tcp, udp]
        tcp.bind(("127.0.0.1", 0))
        try:
            udp.bind(tcp.getsockname())
            ports.append(tcp.getsockname()[1])
        except OSError:
            pass
    for held_socket in held:
        held_socket.close()
    return ports


def config(folder):
    ports = free_ports(2 * len(NODES) - 1)
    clients = dict(zip(NODES, ports))
    servers = dict(zip(NODES[1:], ports[len(NODES) :]))
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
        + ["-nodes", "-days", "2", "-subj", "/CN=bench.test", "-keyout", "key.pem", "-out", "cert.pem"]
        + ["-addext", "subjectAltName=DNS:bench.test"],
        cwd=folder, check=True, capture_output=True,
    )
    inbound = {
        "socks": "type: socks5",
        "http": "type: http",
        "ss": "type: ss, cipher: aes-128-gcm, password: bench",
        "vless": f"type: vless, users: [{{uuid: {UUID}}}]",
        "hy2": "type: hy2, users: [{auth: bench}], "
        f"tls: {{certs: [{{cert-file: {folder}/cert.pem, key-file: {folder}/key.pem}}]}}",
    }
    outbound = {
        "socks": "type: socks5",
        "http": "type: http",
        "ss": "type: ss, cipher: aes-128-gcm, password: bench",
        "vless": f"type: vless, uuid: {UUID}",
        "hy2": "type: hy2, password: bench, tls: {server-name: bench.test, disable-cert-verify: true}",
    }
    lines = ["dns: {enable: false}", "api: {enable: false}", "inbounds:"]
    for name, port in clients.items():
        lines.append(f"  - {{name: to-{name}, type: socks5, listen: '127.0.0.1:{port}'}}")
    for name, port in servers.items():
        lines.append(f"  - {{name: in-{name}, listen: '127.0.0.1:{port}', {inbound[name]}}}")
    lines.append("outbounds:")
    for name, port in servers.items():
        lines.append(f"  - {{name: out-{name}, server: 127.0.0.1, port: {port}, {outbound[name]}}}")
    lines.append("route:")
    lines += [f"  - IN-NAME,to-{name},out-{name}" for name in servers]
    lines.append("  - MATCH,DIRECT")
    path = Path(folder, "config.yaml")
    path.write_text("\n".join(lines) + "\n")
    return path, clients


def read_exact(stream, size):
    data = b""
    while len(data) < size:
        part = stream.recv(size - len(data))
        if not part:
            raise EOFError("connection closed")
        data += part
    return data


def origin(tcp, udp):
    """Sends as many bytes as the client asks for, and returns every datagram."""
    block = bytes(1 << 20)

    def answer(client):
        with client:
            left = struct.unpack("!Q", read_exact(client, 8))[0]
            while left:
                left -= client.send(block[: min(left, len(block))])

    def echo():
        while True:
            data, peer = udp.recvfrom(65536)
            udp.sendto(data, peer)

    threading.Thread(target=echo, daemon=True).start()
    while True:
        threading.Thread(target=answer, args=(tcp.accept()[0],), daemon=True).start()


def socks(port, command, target):
    stream = socket.create_connection(("127.0.0.1", port), timeout=30)
    address = b"\x01" + socket.inet_aton(target[0]) + struct.pack("!H", target[1])
    stream.sendall(b"\x05\x01\x00" + bytes([5, command, 0]) + address)
    reply = read_exact(stream, 12)
    if reply[:4] != b"\x05\x00\x05\x00":
        raise RuntimeError(f"SOCKS5 failed: {reply.hex()}")
    return stream, struct.unpack("!H", reply[10:])[0]


def download(port, target, size):
    stream, _ = socks(port, 1, target)
    with stream:
        stream.sendall(struct.pack("!Q", size))
        buffer = bytearray(1 << 20)
        while size:
            count = stream.recv_into(buffer, min(size, len(buffer)))
            if not count:
                raise EOFError("short download")
            size -= count


def connect_all(port, target, count):
    """Returns how many of the connections worked."""

    def attempt(_):
        try:
            download(port, target, 100)
            return True
        except (OSError, EOFError, RuntimeError) as error:
            print(f"connection failed: {error!r}", file=sys.stderr)
            return False

    with ThreadPoolExecutor(16) as pool:
        worked = sum(pool.map(attempt, range(count)))
    if worked < count * 0.99:
        raise RuntimeError(f"only {worked} of {count} connections worked")
    return worked


def datagrams(port, target, count, window=32):
    """Returns how many datagrams came back."""
    control, relay = socks(port, 3, ("0.0.0.0", 0))
    header = b"\0\0\0\x01" + socket.inet_aton(target[0]) + struct.pack("!H", target[1])
    with control, socket.socket(type=socket.SOCK_DGRAM) as client:
        client.settimeout(1)
        client.connect(("127.0.0.1", relay))
        packet = header + bytes(1000)
        client.send(packet)
        client.recv(2048)
        received = 0
        for _ in range(count // window):
            for _ in range(window):
                client.send(packet)
            try:
                for _ in range(window):
                    client.recv(2048)
                    received += 1
            except TimeoutError:
                pass
        if received < count * 0.98:
            raise RuntimeError(f"only {received} of {count} datagrams came back")
        return received


def cpu_seconds(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def measure(core, path, clients, tcp, udp, scale):
    """CPU microseconds per connection, MiB and datagram for each node."""
    results = {}
    with tempfile.TemporaryDirectory() as data, open(Path(data, "log"), "w+") as log:
        process = subprocess.Popen(
            [core, "-c", path, "-d", data], stdout=log, stderr=log, cwd=data,
            env={**os.environ, "RUST_LOG": "info,calibox_proxy=debug", "NO_COLOR": "1"},
        )
        try:
            for port in clients.values():
                for _ in range(200):
                    try:
                        socket.create_connection(("127.0.0.1", port)).close()
                        break
                    except OSError:
                        if process.poll() is not None:
                            raise RuntimeError("the core stopped")
                        time.sleep(0.05)
            connections, mib, packets = 4000 // scale, 2048 // scale, 48000 // scale // 32 * 32
            for name, port in clients.items():
                download(port, tcp, 1)
                work = {
                    "connection": (connections, lambda: connect_all(port, tcp, connections)),
                    "MiB": (mib, lambda: download(port, tcp, mib << 20) or mib),
                }
                if name != "http":
                    work["datagram"] = (packets, lambda: datagrams(port, udp, packets))
                for unit, (count, run) in work.items():
                    before = cpu_seconds(process.pid)
                    done = run()
                    used = cpu_seconds(process.pid) - before
                    results[name, unit] = used * 1e6 / done, count - done
            log.seek(0)
            reasons = [line for line in log if "proxy connection ended" in line]
            if any(lost for _, lost in results.values()):
                sys.stderr.write("".join(reasons[:20]))
        except Exception:
            log.seek(0)
            sys.stderr.write(log.read()[-4000:])
            raise
        finally:
            process.send_signal(signal.SIGTERM)
            process.wait(30)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cores", nargs="+", metavar="NAME=PATH", help="the first one is the base")
    parser.add_argument("--rounds", type=int, default=7)
    parser.add_argument("--scale", type=int, default=1, help="divide the work by this")
    args = parser.parse_args()
    cores = [(name, os.path.abspath(path)) for name, path in (c.split("=", 1) for c in args.cores)]
    samples, lost = defaultdict(list), defaultdict(int)
    with tempfile.TemporaryDirectory() as folder, socket.socket() as tcp, socket.socket(
        type=socket.SOCK_DGRAM
    ) as udp:
        tcp.bind(("127.0.0.1", 0))
        tcp.listen(1024)
        udp.bind(("127.0.0.1", 0))
        child = os.fork()
        if not child:
            origin(tcp, udp)
        try:
            for index in range(args.rounds):
                for name, core in cores if index % 2 == 0 else reversed(cores):
                    path, clients = config(folder)
                    found = measure(core, path, clients, tcp.getsockname(), udp.getsockname(), args.scale)
                    for key, (value, count) in found.items():
                        samples[(*key, name)].append(value)
                        if count:
                            lost[(*key, name)] += count
        finally:
            os.kill(child, signal.SIGKILL)
            os.waitpid(child, 0)
    base = cores[0][0]
    print("| Path | CPU µs per | " + " | ".join(name for name, _ in cores) + " | Change |")
    print("|---" * (len(cores) + 3) + "|")
    for node, unit in dict.fromkeys(key[:2] for key in samples):
        medians = [statistics.median(samples[node, unit, name]) for name, _ in cores]
        spread = max(
            (max(v) - min(v)) / max(statistics.median(v), 1e-9)
            for v in (samples[node, unit, name] for name, _ in cores)
        )
        change = (medians[-1] / medians[0] - 1) * 100 if medians[0] else 0
        cells = " | ".join(f"{m:.1f}" for m in medians)
        print(f"| {node} | {unit} | {cells} | {change:+.1f}% (spread {spread * 100:.0f}%) |")
    print()
    for (node, unit, name), count in lost.items():
        print(f"- `{name}` lost {count} of kind {unit} over {node}")
    if not lost:
        print("Nothing was lost.")
    print(f"\nMedian of {args.rounds} alternating rounds. The change is relative to `{base}`.")


if __name__ == "__main__":
    main()
