"""One transport, one emulated path, one workload: a JSON spec on stdin, a JSON result out.

run.py starts this under `unshare` as root of its own user, network and PID namespaces. Two
`Site`s, each with a network namespace of its own, are joined by `pathbench emu`: the origin
on its `left` interface runs the servers, the client is on `right`.
"""

import json
import os
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ORIGIN, CLIENT, PROXY = "10.77.1.1", "10.77.2.1", "127.0.0.1:7070"
WEB, ADTP = 9000, 9443


class Failed(Exception):
    pass


class Site:
    """A network namespace kept open by a child process, and what runs in it."""

    def __init__(self, dev, addr, peer):
        r, w = os.pipe()
        self.pid = os.fork()
        if self.pid == 0:
            os.unshare(os.CLONE_NEWNET)
            os.write(w, b"!")
            signal.pause()
        os.read(r, 1)
        subprocess.run(["ip", "link", "set", dev, "netns", str(self.pid)], check=True)
        self.call("ip", "link", "set", "lo", "up")
        self.call("ip", "addr", "add", addr, "peer", peer, "dev", dev)
        self.call("ip", "link", "set", dev, "up", "txqueuelen", "10000")
        self.dev = dev

    def argv(self, *cmd):
        return ["nsenter", f"--net=/proc/{self.pid}/ns/net", "--", *map(str, cmd)]

    def call(self, *cmd):
        r = subprocess.run(self.argv(*cmd), capture_output=True, text=True)
        if r.returncode:
            raise Failed(f"{Path(cmd[0]).name}: {r.stderr.strip()[-300:]}")
        return r.stdout

    def spawn(self, *cmd, **env):
        return Daemon(self.argv(*cmd), env)

    def dropped(self):
        """Packets the interface queue refused, which the emulator never saw."""
        return json.loads(self.call("ip", "-s", "-j", "link", "show", self.dev))[0]["stats64"]["tx"]["dropped"]


class Daemon:
    all = []

    def __init__(self, argv, env={}):
        self.log = Path(f"daemon{len(Daemon.all)}.log")
        with self.log.open("wb") as f:
            self.p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=f, stderr=f, env={**os.environ, **env})
        Daemon.all.append(self)

    def says(self, text, secs=5):
        end = time.monotonic() + secs
        while text not in self.output():
            if time.monotonic() > end or self.p.poll() is not None:
                raise Failed(f"never said {text!r}: {self.output()[-500:]}")
            time.sleep(0.02)
        return self

    def output(self):
        return re.sub(r"[0-9a-f]{8}[0-9a-f-]{24,}", "<id>", self.log.read_text(errors="replace"))

    def cpu_s(self):
        after_name = Path(f"/proc/{self.p.pid}/stat").read_text().rpartition(")")[2].split()
        return sum(map(int, after_name[11:13])) / os.sysconf("SC_CLK_TCK")

    def stop(self):
        self.p.terminate()
        self.p.wait(10)


# Each transport starts its two ends and returns (daemons, proxy or None, address of the web server).


def plain_tcp(stack, origin, client):
    if stack.get("cc"):
        for site in (origin, client):
            site.call("sysctl", "-qw", f"net.ipv4.tcp_congestion_control={stack['cc']}")
    return [], None, ORIGIN


def calibox(stack, origin, client):
    who, key, ends = str(uuid.uuid4()), secrets.token_hex(32), {}
    for end in ("server", "client"):
        cfg = {**stack.get("config", {}), **stack.get(end, {})}
        if cfg.get("cipher", "none") != "none":
            cfg.update({"psks": [key]} if end == "server" else {"psk": key})
        ends[end] = {"type": stack["transport"], "config": cfg}
    origin_cfg = {
        "inbounds": [{"name": "in", "type": "vless", "listen": f"{ORIGIN}:{ADTP}", "users": [{"uuid": who}],
                      "transport": ends["server"]}],
        "route": ["MATCH,DIRECT"],
    }
    client_cfg = {
        "inbounds": [{"name": "in", "type": "mixed", "listen": PROXY}],
        "outbounds": [{"name": "out", "type": "vless", "server": ORIGIN, "port": ADTP, "uuid": who,
                       "transport": ends["client"]}],
        "route": ["MATCH,out"],
    }
    daemons = []
    for site, name, cfg in ((origin, "origin", origin_cfg), (client, "client", client_cfg)):
        home = Path(name).absolute()
        home.mkdir()
        # A JSON document is also a YAML one. A missing privilege must not turn into plain UDP.
        text = json.dumps({"dns": {"enable": False}, "config": {"on-unprivileged": "error"}, **cfg})
        (home / "config.yaml").write_text(text)
        daemons.append(site.spawn(stack["core"], "-c", home / "config.yaml", HOME=str(home)))
        time.sleep(0.4)
    return daemons, PROXY, ORIGIN


def tsubasa(stack, origin, client):
    """The setup its documentation gives for a computer: yamabiko, and a server taking streams."""
    env, inner = {"TSUBASA_PASSWORD": secrets.token_urlsafe(24)}, "10.9.0.1"
    exit_ = origin.spawn(stack["server"], "-mode", "server", "-tun-addr", f"{inner}/24", "-fec", "-streams", **env)
    time.sleep(0.4)
    Path("client.toml").write_text("\n".join([
        f"exits = {json.dumps([f'origin={ORIGIN}:15300'])}", f"socks-listen = {json.dumps(PROXY)}",
        "[fec]", "enabled = true", "[streams]", "tcp = true", ""]))
    user = client.spawn(stack["client"], "-config", "client.toml", **env)
    user.says("takes streams", 15)
    return [exit_, user], PROXY, inner


def probe(spec, origin, client):
    """The adtp_path_probe example: ADTP's own API, with the counters of the sending end."""
    stack, work = spec["stack"], spec["work"]
    conf = [f"{ORIGIN}:{ADTP}", json.dumps(stack["config"])]
    server = origin.spawn(stack["probe"], "server", *conf).says("READY")
    if work["kind"] == "datagrams":
        todo = ["dgram", work["pps"], work["size"], work["secs"]]
    else:
        todo = ["bulk", work["secs"]]
    said = client.call(stack["probe"], "client", *conf, *todo)
    time.sleep(0.3)
    server.stop()
    rows = {}
    for line in (said + server.log.read_text()).splitlines():
        tag, *rest = line.split()
        rows.setdefault(tag, []).append([float(x) for x in rest])
    start, end, count = map(int, rows["SENT"][0])
    out = {"start": start, "end": end, "samples": rows.get("S", []), "got": rows.get("G", [])}
    if work["kind"] == "datagrams":
        out |= {"sent": count, "pps": work["pps"], "size": work["size"], "arrived": rows.get("D", [])}
    return out


def workload(work, client, web, daemons, proxy, bench):
    aim = ["-to", web] + (["-socks", proxy] if proxy else [])

    def tool(cmd, **flags):
        return json.loads(client.call(bench, cmd, *aim, *(f"-{k}={v}" for k, v in flags.items())))

    deadline = time.monotonic() + 30
    while tool("get", small=1, size=1, limit="5s")["small_failed"]:
        if time.monotonic() > deadline:
            raise Failed("tunnel down: " + " / ".join(d.output()[-300:] for d in daemons))
        time.sleep(0.2)
    time.sleep(1)
    before = [d.cpu_s() for d in daemons]
    if work["kind"] == "download":
        out = tool("get", **{"for": f"{work['secs']}s"}, flows=work.get("flows", 1))["bulk"]
    elif work["kind"] == "fetch":
        out = tool("get", small=work["count"], size=work["size"], gap=work["gap"])
    else:
        out = tool("udp", pps=work["pps"], size=work["size"], **{"for": f"{work['secs']}s"})
    out["cpu_s"] = [d.cpu_s() - b for d, b in zip(daemons, before)]
    return out


def main():
    spec = json.load(sys.stdin)
    bench, stack, work = spec["pathbench"], spec["stack"], spec["work"]
    emu = Daemon([bench, "emu", "-trace=trace", *(f"-{k}={v}" for k, v in spec["path"].items())]).says("READY")
    origin, client = Site("left", ORIGIN, CLIENT), Site("right", CLIENT, ORIGIN)
    result = {"spec": spec, "when": time.time(), "load": [os.getloadavg()[0]]}
    if stack["kind"] == "probe":
        result["out"] = probe(spec, origin, client)
    else:
        web = origin.spawn(bench, "serve", f"-listen=0.0.0.0:{WEB}", "-udp-log=datagrams").says("READY")
        start = {"tcp": plain_tcp, "calibox": calibox, "tsubasa": tsubasa}[stack["kind"]]
        daemons, proxy, host = start(stack, origin, client)
        result["out"] = workload(work, client, f"{host}:{WEB}", daemons, proxy, bench)
        web.stop()
        if work["kind"] == "datagrams":
            rows = (x.split() for x in Path("datagrams").read_text().splitlines())
            result["out"]["arrived"] = [[int(seq), int(ns) // 1000] for seq, ns in rows]
    result["dropped"] = [origin.dropped(), client.dropped()]
    emu.stop()
    result["load"].append(os.getloadavg()[0])
    result["trace"] = [[int(x) for x in row.split()] for row in Path("trace").read_text().splitlines()]
    return result


if __name__ == "__main__":
    os.environ["PATH"] = "/usr/sbin:/usr/bin"
    with tempfile.TemporaryDirectory(prefix="pathbench-") as scratch:
        os.chdir(scratch)
        try:
            json.dump(main(), sys.stdout)
        except Failed as e:
            sys.exit(str(e))
        finally:
            os.chdir("/")
