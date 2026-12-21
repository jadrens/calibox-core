"""Run adtp_vs_tcp_stress across two private Linux TUN links. Requires unshare -Urn."""

import argparse
import collections
import fcntl
import os
import random
import select
import struct
import subprocess
import time


def endpoint(host):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    # TUNSETIFF, IFF_TUN | IFF_NO_PI, no segmentation offload.
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH", b"tun0", 0x1001))
    subprocess.run(["ip", "addr", "add", f"10.88.0.{host}/24", "dev", "tun0"], check=True)
    subprocess.run(["ip", "link", "set", "tun0", "up"], check=True)
    return fd


def trial(binary, tcp, rtt, loss, mib, rate, queue_kib, seed, ml=False, repeat=1, cold=False,
          next_rate=None, mode="retx", startup="normal", streams=1):
    os.unshare(os.CLONE_NEWNET)
    server = endpoint(1)
    addr = "10.88.0.1:8081"
    proto = "tcp" if tcp else "adtp"
    common = [binary, "--cc", "bbr", "--adtp-mode", mode, "--mode"]
    if not tcp:
        common[1:1] = ["--startup", startup]
    if ml and not tcp:
        common.insert(1, "--ml-startup")
    if tcp:
        repeat = 1
    srv = subprocess.Popen([*common, proto + "-server", "--listen", addr],
                           stdout=subprocess.PIPE, text=True)
    cli = client = None
    try:
        if not select.select([srv.stdout], [], [], 5)[0] or "READY" not in srv.stdout.readline():
            raise RuntimeError("server failed to start")
        os.unshare(os.CLONE_NEWNET)
        client = endpoint(2)
        rng = random.Random(seed)
        pending = {client: collections.deque(), server: collections.deque()}
        finish = {client: 0, server: 0}
        drops = random_drops = total = 0
        peak_queue = 0.0
        clock = time.monotonic
        if cold and not tcp:
            common.insert(1, "--no-warm-start")
        cli = subprocess.Popen([*common, proto + "-client", "--connect", addr,
                                "--streams", str(streams), "--repeat", str(repeat), "--bytes", str(mib << 20)], stdout=subprocess.PIPE, text=True)
        multi = repeat > 1
        start = None
        deadline = clock() + 45
        while clock() < deadline:
            now = clock()
            wait = 0.05
            for dst, q in pending.items():
                while q and q[0][0] <= now:
                    os.write(dst, q.popleft()[1])
                if q:
                    wait = min(wait, q[0][0] - now)
            ready = select.select([server, client, cli.stdout], [], [], wait)[0]
            if cli.stdout in ready:
                end = clock()
                result = cli.stdout.readline().strip()
                if not result.startswith("RESULT") or not start:
                    raise RuntimeError(result or "client failed")
                speed = streams * (mib << 23) / (end - start) / 1e6
                # A previous connection's close can precede the next handshake.
                if multi:
                    speed = float(result.split(" mbps=")[1].split()[0])
                print(binary, proto, rtt, loss, mib, seed, f"{speed:.2f}", total,
                      drops, random_drops, result, f"streams={streams}", f"startup={startup if not tcp else 'na'}",
                      f"peak_queue_ms={peak_queue * 1000:.3f}", f"queue_drops={drops}", flush=True)
                repeat -= 1
                if repeat <= 0:
                    return
                rate = next_rate or rate
                drops = random_drops = total = 0
                peak_queue = 0.0
                start = None
                deadline = clock() + 45
                continue
            for src in ready:
                data = os.read(src, 65535)
                if data[0] >> 4 != 4:
                    continue
                now = clock()
                if src == client:
                    if start is None:
                        start = now
                    total += len(data)
                if (finish[src] - now) * rate * 125000 > queue_kib * 1024:
                    drops += 1
                    continue
                # Maximum wait before serialization, excluding propagation and dropped packets.
                peak_queue = max(peak_queue, finish[src] - now)
                finish[src] = max(now, finish[src]) + len(data) / (rate * 125000)
                if src == client and len(data) >= 1000 and rng.random() < loss:
                    random_drops += 1
                    continue
                dst = server if src == client else client
                pending[dst].append((finish[src] + rtt / 2000, data))
        raise TimeoutError(binary)
    finally:
        for proc in (cli, srv):
            if proc:
                proc.terminate()
                proc.wait()
                proc.stdout.close()
        os.close(server)
        if client is not None:
            os.close(client)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--rate", type=int, default=100)
    parser.add_argument("--queue-kib", type=int, default=256)
    parser.add_argument("--cases", default="40,0,8 150,0,8 150,0.03,8")
    parser.add_argument("--adtp-mode", choices=("retx", "fec"), default="retx")
    parser.add_argument("--startup", choices=("conservative", "normal", "aggressive", "insane"), default="normal")
    parser.add_argument("--streams", type=int, default=1, help="parallel streams, case MiB applies per stream")
    parser.add_argument("--ml-startup", action="store_true")
    parser.add_argument("--repeat", type=int, default=1, help="ADTP connections per pool, compare RESULT mbps")
    parser.add_argument("--no-warm-start", action="store_true")
    parser.add_argument("--next-rate", type=int, help="Mbps after first connection")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--no-tcp", action="store_true")
    args = parser.parse_args()
    if args.streams < 1:
        parser.error("--streams must be positive")
    if args.ml_startup and args.startup != "normal":
        parser.error("--ml-startup requires --startup normal")
    if args.adtp_mode == "fec" and (args.ml_startup or args.no_warm_start):
        parser.error("--ml-startup and --no-warm-start require retx")
    for seed in range(args.seed, args.seed + args.rounds):
        for case in args.cases.split():
            rtt, loss, mib = case.split(",")
            runs = [(b, False) for b in args.binaries]
            if not args.no_tcp:
                runs.insert(0, (args.binaries[0], True))
            for binary, tcp in reversed(runs) if seed % 2 else runs:
                trial(binary, tcp, int(rtt), float(loss), int(mib), args.rate, args.queue_kib, seed,
                      args.ml_startup, args.repeat, args.no_warm_start, args.next_rate, args.adtp_mode,
                      args.startup, args.streams)
