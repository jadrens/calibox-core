"""Exercise Linux TUN and GSettings in a disposable network namespace and keyfile."""

import fcntl
import ipaddress
import select
import json
from http.client import HTTPConnection
import os
import re
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

if __name__ != "__main__":
    raise ImportError("run directly from the workspace root")
if "--isolated" not in sys.argv:
    sp.run(
        [
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
            sys.executable,
            __file__,
            "--isolated",
        ],
        env=dict(os.environ, PARENT_NET_NAMESPACE=os.readlink("/proc/self/ns/net")),
        check=True,
    )
    sys.exit(0)
if os.readlink("/proc/self/ns/net") == os.environ["PARENT_NET_NAMESPACE"]:
    raise RuntimeError("network namespace isolation failed")
sp.run(["ip", "link", "set", "lo", "up"], check=True)
with tempfile.TemporaryDirectory() as workspace:
    env = dict(
        os.environ,
        GSETTINGS_BACKEND="keyfile",
        XDG_CONFIG_HOME=workspace,
        RUST_LOG="calibox=debug",
    )

    def get(schema, key):
        return sp.check_output(
            ["gsettings", "get", "org.gnome.system.proxy" + schema, key],
            env=env,
            text=True,
        ).strip()

    def snapshot():
        return sp.check_output(
            ["gsettings", "list-recursively", "org.gnome.system.proxy"], env=env
        )

    previous = snapshot()
    config = Path(workspace) / "test.yaml"

    def kernel_listener(transport):
        address = socket.inet_aton("172.19.0.1")
        encoded = f"{int.from_bytes(address, sys.byteorder):08X}"
        state = "0A" if transport == "tcp" else "07"
        rows = Path(f"/proc/net/{transport}").read_text().splitlines()[1:]
        return any(row.split()[1].startswith(encoded + ":") and row.split()[3] == state for row in rows)

    def routes(*args):
        return json.loads(sp.check_output(['ip', '-N', '-j', *args]))

    def policy_state():
        return [(routes(family, 'rule'), [route for route in routes(family, 'route', 'show', 'table', 'all')
                 if str(route.get('table')) == '2026']) for family in ('-4', '-6')]

    def check_fullcone():
        def external_endpoint(client, destination):
            client.sendto(b'endpoint', (destination, 4242))
            deadline = time.monotonic() + 3
            while (remaining := deadline - time.monotonic()) > 0 and select.select([uplink], [], [], remaining)[0]:
                packet = uplink.read(2048)
                if packet.endswith(b'endpoint') and packet[16:20] == socket.inet_aton(destination):
                    return socket.inet_ntoa(packet[12:16]), int.from_bytes(packet[20:22], 'big')
            raise AssertionError(f'missing UDP packet for {destination}')

        with socket.socket(type=socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            external = external_endpoint(client, '172.17.0.1')
            assert external == external_endpoint(client, '172.17.0.3')
            # Inject a datagram from a third peer on the simulated external link.
            src = socket.inet_aton('172.17.0.4')
            dst = socket.inet_aton(external[0])
            header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 32, 1, 0, 64, 17, 0, src, dst)
            total = sum(struct.unpack('!10H', header))
            while total > 65535:
                total = (total & 65535) + (total >> 16)
            header = header[:10] + struct.pack('!H', 65535 - total) + header[12:]
            uplink.write(header + struct.pack('!HHHH', 4243, external[1], 12, 0) + b'peer')
            assert client.recvfrom(32) == (b'peer', ('172.17.0.4', 4243))
            print('Fullcone shared endpoint and third-party response OK')

    def exercise(stack, enable, hijack, ipv6, auto=False):
        before = policy_state()
        policy = """enable-auto-route: true
    routing-mark: 7001
    route-exclude-address: [172.31.0.0/16, 'fd31::/64']""" if auto else 'enable-auto-route: false'
        print(f"TUN stack={stack} enable={enable} dns-hijack={hijack} ipv6={ipv6}", flush=True)
        config.write_text(f"""inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:17890' }}
api:
  enable: true
  listen: 127.0.0.1:19090
dns:
  enable: {str(enable).lower()}
  mode: fake-ip
  enable-ipv6: {str(ipv6).lower()}
  prefer: ipv6
  enable-dns-hijack: {str(hijack).lower()}
proxy:
  tun:
    inbound: local
    device: calibox0
    stack: {stack}
    enable-endpoint-independent-nat: {str(auto).lower()}
    forward-icmp: local
    mtu: 1420
    max-tcp-sessions: 3000
    max-udp-sessions: 700
    {policy}
    addresses: [172.19.0.1/32, 'fd00:19::1/128']
  system-proxy: {{ inbound: local }}
route:
  - AND,((IN-NAME,local),(DOMAIN,localhost)),DIRECT
  - DST-IP-CIDR,172.17.0.0/24,DIRECT
  - DST-IP-CIDR6,fd17::/64,DIRECT
  - MATCH,REJECT
""")
        log = Path(workspace) / "calibox.log"
        with log.open("w") as output:
            proc = sp.Popen(["target/debug/calibox-core", "-c", str(config)], env=env, stdout=output)
        try:
            for _ in range(80):
                assert proc.poll() is None
                if (
                    get("", "mode") == "'manual'"
                    and sp.run(
                        ["ip", "link", "show", "calibox0"], capture_output=True
                    ).returncode
                    == 0
                    and "TUN started" in log.read_text()
                ):
                    break
                time.sleep(0.05)
            assert get("", "mode") == "'manual'" and get(".socks", "port") == "17890"
            print("GSettings SOCKS5 enabled", flush=True)
            controller = HTTPConnection("127.0.0.1", 19090, timeout=3)
            controller.request("GET", "/configs")
            response = controller.getresponse()
            assert response.status == 200
            tun = json.load(response)['tun']
            assert tun['stack'] == stack and tun['auto-route'] == auto
            assert tun['endpoint-independent-nat'] == auto
            assert tun['mtu'] == 1420 and tun['forward-icmp'] == 'local'
            assert tun['max-tcp-sessions'] == 3000 and tun['max-udp-sessions'] == 700
            controller.close()
            if auto:
                for included, excluded in [('172.17.0.1', '172.31.0.1'), ('fd17::1', 'fd31::1')]:
                    assert routes('route', 'get', included)[0]['dev'] == 'calibox0'
                    assert routes('route', 'get', included, 'mark', '7001')[0]['dev'] == 'test0'
                    assert routes('route', 'get', excluded)[0]['dev'] == 'test0'
                    address = ipaddress.ip_address(included)
                    with socket.socket(socket.AF_INET if address.version == 4 else socket.AF_INET6, socket.SOCK_DGRAM) as client:
                        client.sendto(b'egress', (included, 4242))
                        deadline = time.monotonic() + 3
                        while time.monotonic() < deadline and select.select([uplink], [], [], 3)[0]:
                            packet = uplink.read(2048)
                            dst = packet[16:20] if address.version == 4 else packet[24:40]
                            if packet.endswith(b'egress') and dst == address.packed:
                                break
                        else:
                            raise AssertionError(f'no DIRECT packet on original link for {included}')
                print('dual-stack auto-route, exclusions and mark OK')
                check_fullcone()
                for dest in ['172.17.0.1', 'fd17::1']:
                    sp.run(['ping', '-q', '-c1', '-W2', '-s', '2300', '-M', 'dont', dest],
                           check=True, timeout=5, stdout=sp.DEVNULL)
                print('IPv4 and IPv6 fragmented ICMP echo OK')
            else:
                for net in ('2001:2::/64', '198.18.0.0/15', '192.0.2.53/32'):
                    sp.run(['ip', 'route', 'add', net, 'dev', 'calibox0'], check=True)
            query = struct.pack("!6H", 42, 256, 1, 0, 0, 0) + b"\x09localhost\0\0\1\0\1"
            destination = ("192.0.2.53", 53)
            with socket.socket(type=socket.SOCK_DGRAM) as dns:
                dns.settimeout(3 if hijack else 0.5)
                dns.connect(destination)
                dns.send(query)
                if hijack:
                    answer = dns.recv(512)
                    assert answer[:2] == query[:2] and int.from_bytes(answer[6:8], "big") > 0
                    address = socket.inet_ntoa(answer[-4:])
                    network = "198.18.0.0/15" if enable else "127.0.0.0/8"
                    assert ipaddress.ip_address(address) in ipaddress.ip_network(network), address
                    aaaa = query[:-4] + struct.pack("!HH", 28, 1)
                    dns.send(aaaa)
                    answer6 = dns.recv(512)
                    assert answer6[:2] == aaaa[:2] and answer6[3] & 15 == 0
                    if not ipv6:
                        assert int.from_bytes(answer6[6:8], "big") == 0
                    elif enable:
                        assert int.from_bytes(answer6[6:8], "big") == 1
                        assert ipaddress.ip_address(answer6[-16:]) in ipaddress.ip_network("2001:2::/64")
                else:
                    try:
                        dns.recv(512)
                    except TimeoutError:
                        pass
                    else:
                        raise AssertionError("UDP DNS bypassed MATCH,REJECT")
            try:
                with socket.create_connection(destination, timeout=3) as dns:
                    dns.sendall(len(query).to_bytes(2, "big") + query)
                    if hijack:
                        header = read_exact(dns, 2)
                        n = int.from_bytes(header, "big")
                        assert read_exact(dns, n) == answer
                        dns.sendall(len(aaaa).to_bytes(2, "big") + aaaa)
                        n = int.from_bytes(read_exact(dns, 2), "big")
                        assert read_exact(dns, n) == answer6
                    else:
                        # A denied flow may close immediately or silently drop the query.
                        dns.settimeout(0.5)
                        try:
                            assert not dns.recv(2), "TCP DNS bypassed MATCH,REJECT"
                        except TimeoutError:
                            pass
            except (ConnectionResetError, BrokenPipeError, ConnectionRefusedError):
                if hijack:
                    raise
            if not hijack:
                trace = re.sub(r"\x1b\[[0-9;]*m", "", log.read_text())
                for network in ("tcp", "udp"):
                    expected = f'host=192.0.2.53 port=53 network="{network}" target=REJECT name=REJECT'
                    assert expected in trace, trace
            assert kernel_listener("tcp") == (stack in ("system", "mixed"))
            assert kernel_listener("udp") == (stack == "system")
            print("TUN UDP/TCP DNS ok")
            if not (enable and hijack):
                return
            targets = [address]
            if ipv6:
                targets.append(str(ipaddress.ip_address(answer6[-16:])))
            for target in targets:
                echo(target, ipv6)
            print("TUN Fake-IP TCP + UDP echo ok", targets)
        finally:
            proc.terminate()
            assert proc.wait(timeout=6) == 0
            assert policy_state() == before
            assert snapshot() == previous
            assert (
                sp.run(["ip", "link", "show", "calibox0"], capture_output=True).returncode
                != 0
            )
            print("GSettings restored and TUN released")

    def read_exact(stream, size):
        data = bytearray()
        while len(data) < size:
            part = stream.recv(size - len(data))
            assert part, f"EOF at {len(data)} of {size} bytes"
            data.extend(part)
        return bytes(data)

    def echo(target, ipv6):
        family = socket.AF_INET6 if ":" in target else socket.AF_INET
        # DIRECT resolves localhost with the configured family preference.
        local = socket.AF_INET6 if ipv6 else socket.AF_INET
        loopback = "::1" if ipv6 else "127.0.0.1"
        with socket.socket(socket.AF_INET) as origin:
            origin.settimeout(4)
            origin.bind(("127.0.0.1", 0))
            origin.listen()
            with socket.create_connection((target, origin.getsockname()[1]), timeout=3) as app:
                with origin.accept()[0] as peer:
                    peer.settimeout(3)
                    payload = bytes(range(256)) * 128
                    app.sendall(payload)
                    assert read_exact(peer, len(payload)) == payload
                    peer.sendall(payload[::-1])
                    assert read_exact(app, len(payload)) == payload[::-1]
        # One client port, two destinations and replies in reverse order.
        with (socket.socket(family, socket.SOCK_DGRAM) as app,
              socket.socket(local, socket.SOCK_DGRAM) as a,
              socket.socket(local, socket.SOCK_DGRAM) as b):
            app.settimeout(3)
            for server, request in [(a, b"one"), (b, b"two")]:
                server.settimeout(3)
                server.bind((loopback, 0))
                app.sendto(request, (target, server.getsockname()[1]))
            for server, request in [(b, b"two"), (a, b"one")]:
                data, src = server.recvfrom(64)
                assert data == request
                server.sendto(data, src)
                reply, remote = app.recvfrom(64)
                assert reply == request and remote[:2] == (target, server.getsockname()[1])
                server.sendto(b"extra", src)
                assert app.recvfrom(64) == (b"extra", remote)
                app.sendto(b"again", remote)
                assert server.recvfrom(64) == (b"again", src)

    for stack in ("system", "mixed", "smoltcp"):
        for enable in (True, False):
            for hijack in (True, False):
                for ipv6 in (True, False):
                    exercise(stack, enable, hijack, ipv6)

    # A second TUN acts as the original external link. Observe real DIRECT output.
    uplink = open('/dev/net/tun', 'r+b', buffering=0)
    fcntl.ioctl(uplink, 0x400454CA, struct.pack('16sH', b'test0', 0x1001))
    sp.run(['ip', 'link', 'set', 'test0', 'up'], check=True)
    for ip in ['172.17.0.2/24', '172.31.0.2/16', 'fd17::2/64', 'fd31::2/64']:
        flags = ['nodad'] if ':' in ip else []
        sp.run(['ip', 'addr', 'add', ip, 'dev', 'test0', *flags], check=True)
    for stack in ('system', 'mixed', 'smoltcp'):
        exercise(stack, True, True, True, auto=True)

    for conflict in [['-6', 'rule', 'add', 'priority', '8798', 'lookup', 'main'],
                     ['-6', 'rule', 'add', 'priority', '8800', 'lookup', 'main'],
                     ['-4', 'route', 'add', 'table', '2026', '192.0.2.0/24', 'dev', 'test0']]:
        sp.run(['ip', *conflict], check=True)
        before = policy_state()
        result = sp.run(['target/debug/calibox-core', '-c', str(config)], env=env, timeout=5, capture_output=True)
        assert result.returncode != 0 and b'is in use' in result.stderr, result.stderr
        assert policy_state() == before and snapshot() == previous
        conflict[2] = 'del'
        sp.run(['ip', *conflict], check=True)
    print('collision rejection and rollback OK')
