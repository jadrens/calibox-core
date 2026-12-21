"""Compare release adtp_vs_tcp_stress binaries on Linux loopback, one stream per process."""

import argparse
import re
import resource
import select
import socket
import statistics
import subprocess
from collections import defaultdict


def child_cpu_ms():
    used = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (used.ru_utime + used.ru_stime) * 1000


def transfer(binary, mode, mib):
    tcp = mode == "tcp"
    proto = "tcp" if tcp else "adtp"
    with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        addr = f"127.0.0.1:{probe.getsockname()[1]}"
    common = [binary, "--adtp-mode", mode, "--mode"]
    before = child_cpu_ms()
    server = subprocess.Popen(
        [*common, f"{proto}-server", "--listen", addr], stdout=subprocess.PIPE, text=True
    )
    try:
        if not select.select([server.stdout], [], [], 5)[0] or "READY" not in server.stdout.readline():
            raise RuntimeError(f"{binary} did not start on {addr}")
        output = subprocess.check_output(
            [*common, f"{proto}-client", "--connect", addr, "--bytes", str(mib << 20)],
            timeout=60,
            text=True,
        )
    finally:
        server.terminate()
        server.wait()
        server.stdout.close()
    elapsed = child_cpu_ms() - before
    match = re.search(r"\bmbps=([0-9.]+)", output)
    if not match:
        raise RuntimeError("missing throughput result")
    return float(match[1]), elapsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--mib", type=int, default=128)
    args = parser.parse_args()
    if min(args.rounds, args.mib) < 1:
        parser.error("rounds and mib must be positive")
    results = defaultdict(list)
    for index in range(args.rounds):
        order = args.binaries if index % 2 == 0 else reversed(args.binaries)
        for binary in order:
            for mode in ("tcp", "retx", "fec"):
                results[binary, mode].append(transfer(binary, mode, args.mib))
    for (binary, mode), samples in results.items():
        mbps, cpu = map(statistics.median, zip(*samples))
        print(f"{binary} {mode} median_mbps={mbps:.2f} median_cpu_ms={cpu:.2f}")


if __name__ == "__main__":
    main()
