#!/usr/bin/env python3
"""ADTP, tsubasa and WireGuard on a long lossy path, made of network namespaces and netem.

The path is the one that tsubasa publishes its figures for: 100 Mbit/s, 60 ms each way, random
loss each way, the ends in namespaces of their own and a router between them. netem drops packets
before it limits the rate, so 100 Mbit/s are left after the loss, whatever the loss is. `check`
floods the path with datagrams to prove that. Needs root, iproute2 with netem, curl, and wg for WireGuard.

For each stack: the rate of a download that is cut off, the bytes that the sender put on the wire
and the CPU time of both ends for it, the median time of a 64 KiB response over a new connection,
and a stream of 200 datagrams a second with 500 bytes: how many got lost, and how late they came.
"""

import argparse
import json
import os
import re
import secrets
import signal
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

SERVER, CLIENT, WEB, PROXY = "10.250.1.1", "10.250.2.2", 8080, 7070
PPS, SIZE = 200, 500
TICK = os.sysconf("SC_CLK_TCK")


def sh(*cmd, ns=None, **kw):
    prefix = ["ip", "netns", "exec", ns] if ns else []
    return subprocess.run([*prefix, *map(str, cmd)], check=True, text=True, stdout=subprocess.PIPE, **kw).stdout


class Lab:
    """The path, and the processes at its ends."""

    def __init__(self, folder, loss, args):
        self.dir, self.args, self.daemons, self.logs = Path(folder), args, [], []
        self.down()
        for ns in ("srv", "mid", "cli"):
            sh("ip", "netns", "add", ns)
            sh("ip", "-n", ns, "link", "set", "lo", "up")
        for ns, net, host in (("srv", 1, SERVER), ("cli", 2, CLIENT)):
            sh("ip", "link", "add", "up0", "netns", ns, "type", "veth", "peer", "name", f"to-{ns}", "netns", "mid")
            sh("ip", "-n", ns, "addr", "add", f"{host}/24", "dev", "up0")
            sh("ip", "-n", "mid", "addr", "add", f"10.250.{net}.254/24", "dev", f"to-{ns}")
            sh("ip", "-n", ns, "link", "set", "up0", "up")
            sh("ip", "-n", "mid", "link", "set", f"to-{ns}", "up")
            sh("ip", "-n", ns, "route", "add", "default", "via", f"10.250.{net}.254")
            # ARP must not get lost.
            for a, dev, b, peer, ip in ((ns, "up0", "mid", f"to-{ns}", f"10.250.{net}.254"), ("mid", f"to-{ns}", ns, "up0", host)):
                mac = json.loads(sh("ip", "-j", "-n", b, "link", "show", "dev", peer))[0]["address"]
                sh("ip", "-n", a, "neigh", "replace", ip, "lladdr", mac, "dev", dev, "nud", "permanent")
            sh("tc", "-n", "mid", "qdisc", "add", "dev", f"to-{ns}", "root", "netem", "delay", f"{args.delay}ms",
               "loss", f"{loss}%", "rate", f"{args.rate}mbit", "limit", 20000)
        sh("sysctl", "-qw", "net.ipv4.ip_forward=1", ns="mid")
        www = self.dir / "www"
        www.mkdir(exist_ok=True)
        with open(www / "big", "wb") as f:
            f.truncate(1 << 30)
        (www / "small").write_bytes(os.urandom(65536))
        self.web = self.spawn("srv", sys.executable, "-m", "http.server", WEB, "--bind", "0.0.0.0", "--directory", www)

    def down(self):
        for ns in ("srv", "mid", "cli"):
            subprocess.run(["ip", "netns", "del", ns], stderr=subprocess.DEVNULL)

    def spawn(self, ns, *cmd, **env):
        log = open(self.dir / f"{len(self.logs)}-{Path(cmd[0]).name}.log", "w+")
        self.logs.append(log)
        return subprocess.Popen(["ip", "netns", "exec", ns, *map(str, cmd)], stdout=log, stderr=log,
                                env={**os.environ, **env}, cwd=self.dir, start_new_session=True)

    def daemon(self, ns, *cmd, **env):
        self.daemons.append(self.spawn(ns, *cmd, **env))
        time.sleep(0.5)

    def stop(self):
        for p in self.daemons:
            p.terminate()
        for p in self.daemons:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait()
        self.daemons = []
        for ns in ("srv", "cli"):
            for link in json.loads(sh("ip", "-j", "-n", ns, "link", "show")):
                if link["ifname"] not in ("lo", "up0"):
                    subprocess.run(["ip", "-n", ns, "link", "del", link["ifname"]], stderr=subprocess.DEVNULL)

    def cpu(self):
        """CPU seconds of the daemons. `ip netns exec` replaces itself with the command."""
        total = 0
        for p in self.daemons:
            fields = Path(f"/proc/{p.pid}/stat").read_text().rpartition(")")[2].split()
            total += (int(fields[11]) + int(fields[12])) / TICK
        return total

    def rss(self):
        return [int(re.search(r"VmHWM:\s+(\d+)", Path(f"/proc/{p.pid}/status").read_text())[1]) / 1024 for p in self.daemons]

    def sent(self, ns):
        return int(sh("cat", "/sys/class/net/up0/statistics/tx_bytes", ns=ns))

    def congestion(self, name):
        for ns in ("srv", "cli"):
            sh("sysctl", "-qw", f"net.ipv4.tcp_congestion_control={name}", ns=ns)


# Each stack starts its daemons and returns (address of the web server, SOCKS5 port or None).


def plain(cc):
    def start(lab):
        lab.congestion(cc)
        return SERVER, None
    return start


def wireguard(lab):
    lab.congestion("bbr")
    keys = {}
    for ns in ("srv", "cli"):
        private = sh("wg", "genkey").strip()
        path = lab.dir / f"{ns}.key"
        path.touch(0o600)
        path.write_text(private)
        keys[ns] = path, sh("wg", "pubkey", input=private).strip()
    for ns, peer, ip, more in (("srv", "cli", 1, []), ("cli", "srv", 2, ["endpoint", f"{SERVER}:39910", "persistent-keepalive", 5])):
        sh("ip", "-n", ns, "link", "add", "wg0", "type", "wireguard")
        sh("wg", "set", "wg0", "private-key", keys[ns][0], "listen-port", 39910,
           "peer", keys[peer][1], "allowed-ips", f"10.251.0.{3 - ip}/32", *more, ns=ns)
        sh("ip", "-n", ns, "addr", "add", f"10.251.0.{ip}/24", "dev", "wg0")
        sh("ip", "-n", ns, "link", "set", "wg0", "up")
    return "10.251.0.1", None


def tsubasa(streams, look="", transport="udp"):
    def start(lab):
        lab.congestion("cubic" if streams else "bbr")
        env, tun = {"TSUBASA_PASSWORD": secrets.token_urlsafe(24)}, f"{lab.args.tsubasa}/tsubasa-tun"
        lab.daemon("srv", tun, "-mode", "server", "-listen", ":39900", "-tun", "ts0", "-tun-addr", "10.252.0.1/24",
                   "-fec", "-transport", transport, *(["-streams"] if streams else []), **env)
        if not streams:
            lab.daemon("cli", tun, "-mode", "client", "-server", f"{SERVER}:39900", "-tun", "ts0",
                       "-tun-addr", "10.252.0.2/24", "-fec", "-transport", transport, **env)
            return "10.252.0.1", None
        (lab.dir / "yamabiko.toml").write_text(
            f'exits = ["lab={SERVER}:39900"]\nsocks-listen = "127.0.0.1:{PROXY}"\n'
            f'transport = "{transport}"\n{look}' "[fec]\nenabled = true\n[streams]\ntcp = true\n")
        lab.daemon("cli", f"{lab.args.tsubasa}/yamabiko", "-config", "yamabiko.toml", **env)
        return "10.252.0.1", PROXY
    return start


def adtp(mode, cipher=None, carrier="adtp-udp"):
    def start(lab):
        lab.congestion("cubic")
        user, key = str(uuid.uuid4()), secrets.token_hex(32)
        ends = {}
        for ns, secret in (("srv", {"psks": [key]}), ("cli", {"psk": key})):
            config = {"mode": mode, **({"cipher": cipher, **secret} if cipher else {})}
            if carrier == "adtp-udp-quic" and ns == "cli":
                config["sni"] = "www.example.com"
            if carrier == "adtp-ftcp":
                config["ftcp-mode"] = "raw"
            ends[ns] = {"type": carrier, "config": config}
        configs = {
            "srv": {"inbounds": [{"name": "in", "type": "vless", "listen": f"{SERVER}:39900",
                                  "users": [{"uuid": user}], "transport": ends["srv"]}], "route": ["MATCH,DIRECT"]},
            "cli": {"inbounds": [{"name": "in", "type": "socks5", "listen": f"127.0.0.1:{PROXY}"}],
                    "outbounds": [{"name": "out", "type": "vless", "server": SERVER, "port": 39900, "uuid": user,
                                   "transport": ends["cli"]}], "route": ["MATCH,out"]},
        }
        for ns, config in configs.items():
            home = lab.dir / f"calibox-{ns}"
            home.mkdir(exist_ok=True)
            (home / "config.yaml").write_text(json.dumps({"dns": {"enable": False}, **config}))
            env = {"HOME": str(home)}
            if not lab.args.no_trace:
                env["CALIBOX_ADTP_TRACE"] = str(home / "adtp.trace")
            lab.daemon(ns, lab.args.calibox, "-c", home / "config.yaml", **env)
        return SERVER, PROXY
    return start


STACKS = {
    "TCP cubic, no tunnel": plain("cubic"),
    "TCP BBR, no tunnel": plain("bbr"),
    "WireGuard, TCP BBR": wireguard,
    "tsubasa-tun, TCP BBR": tsubasa(False),
    "tsubasa-tun, Fake-TCP, TCP BBR": tsubasa(False, transport="faketcp"),
    "tsubasa streams": tsubasa(True),
    "tsubasa streams, Fake-TCP": tsubasa(True, transport="faketcp"),
    # No strangers come here, so neither side needs the website that it would show them.
    "tsubasa streams, QUIC look": tsubasa(True, 'look = "quic"\nlook-name = "www.example.com"\n[obfs]\nenabled = false\n'),
    "ADTP fec": adtp("fec"),
    "ADTP fec, AES-128": adtp("fec", "aes-128-gcm"),
    "ADTP QUIC fec, AES-128": adtp("fec", "aes-128-gcm", "adtp-udp-quic"),
    "ADTP Fake-TCP fec, AES-128": adtp("fec", "aes-128-gcm", "adtp-ftcp"),
    "ADTP retransmit": adtp("retransmit"),
}

RECEIVER = """
import json, socket, struct, sys, time
s = socket.socket(type=socket.SOCK_DGRAM); s.bind(("0.0.0.0", 9)); s.settimeout(0.3)
print("ready", flush=True)
late, end = {}, time.monotonic() + float(sys.argv[1])
while time.monotonic() < end:
    try: data = s.recv(2000)
    except TimeoutError: continue
    number, sent = struct.unpack("!Qd", data[:16])
    late.setdefault(number, (time.monotonic() - sent) * 1000)
print(json.dumps(late))
"""

SENDER = """
import socket, struct, sys, time
host, proxy, count, pps, size = sys.argv[1], int(sys.argv[2]), *map(int, sys.argv[3:])
s, header = socket.socket(type=socket.SOCK_DGRAM), b""
if proxy:
    control = socket.create_connection(("127.0.0.1", proxy))
    control.sendall(b"\\5\\1\\0"); assert control.recv(2) == b"\\5\\0"
    control.sendall(b"\\5\\3\\0\\1" + bytes(6)); reply = control.recv(10); assert reply[1] == 0
    to = ("127.0.0.1", struct.unpack("!H", reply[8:10])[0])
    header = b"\\0\\0\\0\\1" + socket.inet_aton(host) + struct.pack("!H", 9)
else:
    to = (host, 9)
start = time.monotonic()
for i in range(count):
    s.sendto(header + struct.pack("!Qd", i, time.monotonic()) + bytes(size - 16), to)
    time.sleep(max(0, start + (i + 1) / pps - time.monotonic()))
time.sleep(5)
"""


def curl(web, proxy, name, limit):
    via = ["--socks5-hostname", f"127.0.0.1:{proxy}"] if proxy else []
    done = subprocess.run(
        ["ip", "netns", "exec", "cli", "curl", "-s", "-o", "/dev/null", "--max-time", str(limit), *via,
         "-w", "%{http_code} %{size_download} %{time_total}", f"http://{web}:{WEB}/{name}"],
        stdout=subprocess.PIPE, text=True).stdout.split()
    return int(done[0]), int(done[1]), float(done[2])


def measure(lab, name):
    web, proxy = STACKS[name](lab)
    end = time.monotonic() + 30
    while curl(web, proxy, "small", 5)[:2] != (200, 65536):
        if time.monotonic() > end:
            raise RuntimeError("did not come up")
        time.sleep(0.5)
    small = [curl(web, proxy, "small", 30)[2] * 1000 for _ in range(9)]
    wire, cpu = lab.sent("srv"), lab.cpu()
    _, size, secs = curl(web, proxy, "big", lab.args.secs)
    out = {
        "mbps": size * 8 / secs / 1e6, "wire": (lab.sent("srv") - wire) / max(size, 1),
        "small_ms": statistics.median(small), "small_max_ms": max(small),
    }
    if lab.daemons:
        out |= {"cpu_s_per_gb": (lab.cpu() - cpu) / max(size, 1) * 1e9, "peak_rss_mib": max(lab.rss())}
    # A stream has retransmitted datagrams, so UDP is measured only where a stack is meant to carry it.
    if "tsubasa streams" not in name and "TCP cubic" not in name:
        time.sleep(2)
        count = PPS * lab.args.udp_secs
        receiver = subprocess.Popen(["ip", "netns", "exec", "srv", sys.executable, "-c", RECEIVER, str(lab.args.udp_secs + 4)],
                                    stdout=subprocess.PIPE, text=True)
        receiver.stdout.readline()
        wire = lab.sent("cli")
        sender = lab.spawn("cli", sys.executable, "-c", SENDER, web, proxy or 0, count, PPS, SIZE)
        late = sorted(json.loads(receiver.communicate()[0]).values())
        out |= {"udp_lost": 100 * (1 - len(late) / count), "udp_wire": (lab.sent("cli") - wire) / (count * SIZE)}
        if late:
            out |= {"udp_p50_ms": late[len(late) // 2], "udp_p99_ms": late[int(len(late) * 0.99)]}
        sender.wait()
    return out


FLOOD = """
import socket, sys, time
s = socket.socket(type=socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 22)
start, sent, rate = time.monotonic(), 0, float(sys.argv[2]) / 8 * 1e6
while (now := time.monotonic() - start) < 4:
    while sent < now * rate:
        s.sendto(bytes(1400), (sys.argv[1], 9)); sent += 1428
    time.sleep(0.0005)
"""

DRAIN = """
import socket, time
s = socket.socket(type=socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
s.bind(("0.0.0.0", 9)); print("ready", flush=True)
s.recv(2000); start = time.monotonic(); got = 0
while (now := time.monotonic() - start) < 3:
    size = len(s.recv(2000)) + 28
    got += size if now > 1 else 0
print(got * 8 / 2 / 1e6)
"""


def check(lab, offered):
    """Mbit/s that arrive when more than the path takes is sent into it."""
    drain = subprocess.Popen(["ip", "netns", "exec", "cli", sys.executable, "-c", DRAIN], stdout=subprocess.PIPE, text=True)
    drain.stdout.readline()
    flood = lab.spawn("srv", sys.executable, "-c", FLOOD, CLIENT, offered)
    arrived = float(drain.communicate()[0])
    flood.wait()
    return arrived


def slugify(text):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_")


def resolve_stacks(ap, specs, only):
    if specs:
        picked = []
        for spec in specs:
            if spec in STACKS:
                match = spec
            else:
                candidates = [k for k in STACKS if k.startswith(spec)]
                if len(candidates) != 1:
                    ap.error(f"unknown or ambiguous stack: {spec!r}")
                match = candidates[0]
            if match not in picked:
                picked.append(match)
        if only:
            picked = [n for n in picked if re.search(only, n)]
        return picked
    return [n for n in STACKS if not only or re.search(only, n)]


def collect_round_trace(folder):
    trace = {}
    for ns in ("srv", "cli"):
        path = Path(folder) / f"calibox-{ns}" / "adtp.trace"
        if path.is_file():
            text = path.read_text(errors="replace")
            if text:
                trace[ns] = text
    return trace


def attach_slow_traces(rows, traces, loss, result_trace_dir):
    by_stack = {}
    for r in rows:
        if r.get("loss") == loss and "stack" in r and "mbps" in r and "error" not in r:
            by_stack.setdefault(r["stack"], []).append(r)
    for name, ok in by_stack.items():
        for r in ok:
            r.pop("trace", None)
            r.pop("trace_role", None)
        if len(ok) < 2:
            continue
        med = statistics.median(r["mbps"] for r in ok)
        if med <= 0:
            continue
        slow = [r for r in ok if r["mbps"] < 0.7 * med]
        if not slow:
            continue
        normals = [r for r in ok if r["mbps"] >= 0.7 * med and traces.get((loss, name, r["round"]))]
        if not normals:
            normals = [r for r in ok if r["mbps"] >= 0.7 * med]
        normal_pick = min(normals, key=lambda r: abs(r["mbps"] - med)) if normals else None
        chosen = list(slow) + ([normal_pick] if normal_pick is not None else [])
        slug = slugify(name)
        for r in chosen:
            tag = "normal" if r is normal_pick else "slow"
            tr = traces.get((loss, name, r["round"]))
            if not tr:
                continue
            r["trace_role"] = tag
            r["trace"] = tr
            result_trace_dir.mkdir(parents=True, exist_ok=True)
            for ns, text in tr.items():
                (result_trace_dir / f"loss-{loss:g}-round-{r['round']}-{slug}-{tag}-{ns}.tsv").write_text(text)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--calibox", type=os.path.abspath, required=True)
    ap.add_argument("--tsubasa", type=os.path.abspath, help="directory with tsubasa-tun and yamabiko")
    ap.add_argument("--loss", type=float, nargs="+", default=[0, 1, 5, 10, 20, 30], help="percent each way")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--first-round", type=int, default=0, help="for rounds that are split between machines")
    ap.add_argument("--round", type=int, nargs="+", action="extend", help="specific round numbers to run")
    ap.add_argument("--delay", type=int, default=60, help="ms each way")
    ap.add_argument("--rate", type=int, default=100, help="Mbit/s")
    ap.add_argument("--secs", type=int, default=15, help="length of a download")
    ap.add_argument("--udp-secs", type=int, default=8)
    ap.add_argument("--stack", "--stacks", dest="stacks", nargs="+", action="extend",
                    help="exact names (or unique prefixes) of the stacks to run")
    ap.add_argument("--only", help="regular expression for the names of the stacks to run")
    ap.add_argument("--trace-dir", type=Path, help="directory saving every round's ADTP trace")
    ap.add_argument("--no-trace", action="store_true", help="disable CALIBOX_ADTP_TRACE collection")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    names = resolve_stacks(ap, args.stacks, args.only)
    if not names:
        ap.error("no protocol stacks selected")
    if any("tsubasa" in n for n in names) and not args.tsubasa:
        ap.error("--tsubasa is required when running tsubasa stacks")
    round_ids = list(dict.fromkeys(args.round)) if args.round else list(
        range(args.first_round, args.first_round + args.rounds)
    )
    all_trace_dir = args.trace_dir or (args.out.parent / f"{args.out.stem}-all-traces")
    result_trace_dir = args.out.parent / f"{args.out.stem}-traces"
    rows = []
    traces = {}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    for loss in args.loss:
        with tempfile.TemporaryDirectory() as folder:
            lab = Lab(folder, loss, args)
            rows.append({"loss": loss, "path_mbps": check(lab, args.rate * 2)})
            print(json.dumps(rows[-1]), file=sys.stderr, flush=True)
            lab.web.terminate()
            lab.web.wait()
            lab.down()
        for i in round_ids:
            turn = i * 3 % len(names)
            for name in names[turn:] + names[:turn]:
                row = {"loss": loss, "round": i, "stack": name}
                with tempfile.TemporaryDirectory() as folder:
                    lab = Lab(folder, loss, args)
                    try:
                        row |= measure(lab, name)
                    except Exception as error:
                        row["error"] = repr(error)
                        for log in lab.logs[1:]:
                            log.seek(0)
                            print(log.read()[-1500:], file=sys.stderr)
                    finally:
                        lab.stop()
                        trace = collect_round_trace(folder)
                        if trace:
                            traces[(loss, name, i)] = trace
                            all_trace_dir.mkdir(parents=True, exist_ok=True)
                            slug = slugify(name)
                            for ns, text in trace.items():
                                (all_trace_dir / f"loss-{loss:g}-round-{i}-{slug}-{ns}.tsv").write_text(text)
                        lab.web.terminate()
                        lab.web.wait()
                        lab.down()
                print(json.dumps(row), file=sys.stderr, flush=True)
                rows.append(row)
                args.out.write_text(json.dumps(rows, indent=1))
        attach_slow_traces(rows, traces, loss, result_trace_dir)
        args.out.write_text(json.dumps(rows, indent=1))


if __name__ == "__main__":
    main()
