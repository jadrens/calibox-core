"""Linux loopback TLS and Fake-IP tests with two calibox-core instances."""

import base64
import contextlib
import datetime
import errno
import json
import os
import secrets
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.x509.oid import NameOID


def fd(data):
    f = os.memfd_create("calibox-loopback")
    os.write(f, data)
    os.lseek(f, 0, 0)
    return f


# A configuration can refer to several listeners before any of them start.
_selected_ports = set()


def port():
    for _ in range(32):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind(("127.0.0.1", 0))
            address = tcp.getsockname()
            if address[1] in _selected_ports:
                continue
            try:
                udp.bind(address)
            except OSError as error:
                if error.errno == errno.EADDRINUSE:
                    continue
                raise
            _selected_ports.add(address[1])
            return address[1]
    raise RuntimeError("no unused TCP/UDP loopback port found")


def certificate_pair(host="localhost"):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    t = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(t - datetime.timedelta(minutes=1))
        .not_valid_after(t + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
        .sign(key, hashes.SHA256())
    )
    cert = certificate.public_bytes(serialization.Encoding.PEM)
    return cert, key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def tls_origin(s):
    cert, key = certificate_pair()
    c = fd(cert)
    k = fd(key)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(f"/proc/self/fd/{c}", f"/proc/self/fd/{k}")
    os.close(c)
    os.close(k)

    def echo():
        try:
            raw, _ = s.accept()
            raw.settimeout(6)
            with ctx.wrap_socket(raw, server_side=True) as client:
                client.sendall(client.recv(4096))
        except OSError as e:
            print("origin", type(e).__name__)

    threading.Thread(target=echo, daemon=True).start()
    return ssl.create_default_context(cadata=cert.decode())


def encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@contextlib.contextmanager
def launch(config):
    with tempfile.TemporaryDirectory() as folder:
        f = fd(json.dumps(config).encode())
        (Path(folder) / "route.lua").write_text(
            'return function(f) return f.host == "localhost" and f.network == "tcp" end'
        )
        path = Path(folder) / "config.yaml"
        path.symlink_to(f"/proc/self/fd/{f}")
        args = ["target/debug/calibox-core"]
        proc = subprocess.Popen(
            args + ["-c", str(path)],
            pass_fds=(f,),
            env=dict(os.environ, PATH=""),
            stdout=None if os.getenv("TEST_DEBUG") else subprocess.DEVNULL,
            stderr=None if os.getenv("TEST_DEBUG") else subprocess.DEVNULL,
        )
        os.close(f)
        try:
            inbound = config["inbounds"][0]
            port_number = int(inbound['listen'].rsplit(':',1)[1])
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError(f"test service exited during startup with status {proc.returncode}")
                try:
                    with socket.create_connection(
                        ("127.0.0.1", port_number), timeout=0.1
                    ):
                        break
                except OSError:
                    time.sleep(0.025)
            else:
                raise TimeoutError("test service did not start")
            try:
                yield proc
            except Exception as error:
                if proc.poll() is not None:
                    raise RuntimeError(f"test service on port {port_number} exited with status {proc.returncode}") from error
                raise
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def fake_address(listen):
    query = struct.pack("!6H", 42, 256, 1, 0, 0, 0) + b"\x09localhost\0\0\1\0\1"
    with socket.socket(type=socket.SOCK_DGRAM) as dns:
        dns.settimeout(3)
        dns.connect(("127.0.0.1", int(listen.rsplit(":", 1)[1])))
        dns.send(query)
        reply = dns.recv(512)
        assert reply[6:8] == b"\0\1" and reply[-4:-3] == bytes([198])
        return reply[-4:]


def check():
    addr = "127.0.0.1"
    entry = port()
    relay = port()
    cover = port()
    sk = x25519.X25519PrivateKey.generate()
    private = encode(sk.private_bytes_raw())
    public = encode(sk.public_key().public_bytes_raw())
    uid = str(uuid.uuid4())
    secret = secrets.token_hex(16)
    seed = {
        "packets": 2, "regular-min": 8, "regular-max": 16, "long-min": 16,
        "long-max": 32, "delay-min-ms": 0, "delay-max-ms": 1, "interval-ms": 1,
        "scheme": ["0=128-256", "stop=2"],
    }
    sc = {
        "dns": {"listen": f"{addr}:{port()}"},
        "inbounds": [
            {
                "name": "dirtls",
                "type": "vless",
                "listen": f"{addr}:{relay}",
                "users": [{"uuid": uid}],
                "transport": {
                    "type": "reality",
                    "config": {
                        "server-name": "cover.test",
                        "flow": "xtls-rprx-vision",
                        "target": f"{addr}:{cover}",
                        "private-key": private,
                        "ext": {"enable-dirtls": True, "splice-secret": secret, "vision-seed": seed},
                    },
                },
            }
        ],
        "route": ["DOMAIN,localhost,DIRECT", "MATCH,REJECT"],
    }
    cc = {
        "dns": {"listen": f"{addr}:{port()}"},
        "inbounds": [
            {"name": "app", "type": "socks5", "listen": f"{addr}:{entry}"}
        ],
        "outbounds": [
            {
                "name": "dirtls",
                "type": "vless",
                "server": addr,
                "port": relay,
                "uuid": uid,
                "transport": {
                    "type": "reality",
                    "config": {
                        "server-name": "cover.test",
                        "flow": "xtls-rprx-vision",
                        "public-key": public,
                        "ext": {"enable-dirtls": True, "splice-secret": secret, "vision-seed": seed},
                    },
                },
            }
        ],
        "route": ["LUA,route.lua,dirtls", "MATCH,REJECT"],
    }
    with socket.socket() as s, launch(sc), launch(cc):
        s.bind((addr, 0))
        s.listen()
        s.settimeout(8)
        ctx = tls_origin(s)
        with socket.create_connection((addr, entry), timeout=7) as sock:
            sock.sendall(b"\x05\x01\x00")
            assert sock.recv(2, socket.MSG_WAITALL) == b"\x05\x00"
            destination = b"\x01" + fake_address(cc["dns"]["listen"])
            sock.sendall(
                b"\x05\x01\x00" + destination + s.getsockname()[1].to_bytes(2, "big")
            )
            assert sock.recv(10, socket.MSG_WAITALL)[:2] == b"\x05\x00"
            with ctx.wrap_socket(sock, server_hostname="localhost") as channel:
                payload = os.urandom(128)
                channel.sendall(payload)
                assert channel.recv(128) == payload
                print('dirtls Fake-IP', channel.version(), 'verified echo')


if __name__ == '__main__':
    check()
