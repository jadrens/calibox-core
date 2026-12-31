#!/usr/bin/env python3
"""Bidirectional wire-protocol interoperability test suite against official external cores.

Tests BOTH directions (`calibox -> external` and `external -> calibox`) across:
  - XTLS/Xray-core       (VLESS REALITY+Vision, ML-DSA-65, empty short-id, TLS, WSS Early-Data,
                          XHTTP H2, PQ VLESS Encryption, XUDP, Hysteria2 + Salamander, SS AEAD, SS2022)
  - MetaCubeX/mihomo     (VLESS REALITY+Vision, DirTLS server compat, TLS, WSS Early-Data,
                          XHTTP H2, XUDP, Hysteria2 + Salamander, SS AEAD + UoT v2, SS2022)
  - SagerNet/sing-box    (VLESS REALITY+Vision, empty short-id, DirTLS server compat, TLS,
                          WSS Early-Data, XUDP, Hysteria2 BBR/Brutal/Salamander, SS AEAD + UoT v2, SS2022)
  - HyNetworks/hysteria  (Hysteria2 BBR, Brutal bandwidth negotiation, Salamander obfs, SHA-256 cert pinning,
                          HTTP/3 masquerade unauthenticated probe, >1200B fragmented QUIC Datagrams)
  - shadowsocks-rust     (ssserver / sslocal: Classic AEAD & all three SIP022 SS2022 ciphers, TCP + UDP)
  - klzgrad/naiveproxy   (Official Chromium NaiveProxy client over HTTPS HTTP/2 and QUIC HTTP/3 + Variant-1
                          padding + Preamble GET / + active-probing decoy & non-HTTP fallback)

Wire-boundary assertions per case:
  - Domain (`localhost`) & IPv4 (`127.0.0.1`) ATYP TCP round-trip + fragmented writes
  - Server-first greeting (origin writes banner before client sends payload)
  - Streaming multi-chunk TCP echo (256 KiB) + clean EOF propagation
  - Vision cases: inner TLS 1.3 multi-record (128 KiB, exercises `0x02` direct splice),
    inner TLS 1.2 (`0x01` padding end), and delayed ClientHello
  - UDP cases: multi-reply & burst source-port stability + 2400-byte payload (> QUIC datagram MTU,
    exercising Hysteria2 datagram fragmentation/reassembly and XUDP/SS2022 framing)
  - XUDP cases: single SOCKS5 UDP ASSOCIATE multiplexed across multiple distinct UDP origins
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import datetime
import errno
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, x25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HOST = "127.0.0.1"
TIMEOUT = 15.0

_PORT_LOCK = threading.Lock()
_SELECTED_PORTS: set[int] = set()


def alloc_port() -> int:
    with _PORT_LOCK:
        for _ in range(128):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp, socket.socket(
                socket.AF_INET, socket.SOCK_DGRAM
            ) as udp:
                tcp.bind((HOST, 0))
                addr = tcp.getsockname()
                if addr[1] in _SELECTED_PORTS:
                    continue
                try:
                    udp.bind(addr)
                except OSError as exc:
                    if exc.errno == errno.EADDRINUSE:
                        continue
                    raise
                _SELECTED_PORTS.add(addr[1])
                return addr[1]
    raise RuntimeError("unable to allocate free loopback TCP+UDP port")


def b64url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def build_pki(cert_dir: Path) -> dict[str, str]:
    """Generate an ephemeral Root CA + ECDSA P-256 server leaf + >4 KiB chain for ML-DSA-65 cover."""
    now = datetime.datetime.now(datetime.timezone.utc)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Calibox Interop Test Root CA")])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(ca_ski, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("localhost"),
            x509.DNSName("cover.test"),
            x509.IPAddress(ipaddress.ip_address(HOST)),
        ]
    )
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
        .add_extension(san, critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    # Large certificate chain (>3500 bytes DER on the wire) required by Xray REALITY ML-DSA-65 cover targets.
    big_ca_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    big_ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Big Cover Root CA")])
    big_ca_ski = x509.SubjectKeyIdentifier.from_public_key(big_ca_key.public_key())
    big_ca = (
        x509.CertificateBuilder()
        .subject_name(big_ca_name)
        .issuer_name(big_ca_name)
        .public_key(big_ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(big_ca_ski, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(big_ca_ski), critical=False)
        .sign(big_ca_key, hashes.SHA256())
    )
    big_leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    extra_sans = [x509.DNSName("localhost"), x509.DNSName("cover.test")] + [
        x509.DNSName(f"sub-{i:02d}.cover-padding-domain.example.test") for i in range(40)
    ]
    big_leaf = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(big_ca_name)
        .public_key(big_leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(big_leaf_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(big_ca_ski), critical=False)
        .add_extension(x509.SubjectAlternativeName(extra_sans), critical=False)
        .sign(big_ca_key, hashes.SHA256())
    )

    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)
    leaf_key_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    big_chain_pem = big_leaf.public_bytes(serialization.Encoding.PEM) + big_ca.public_bytes(
        serialization.Encoding.PEM
    )
    big_key_pem = big_leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    ca_path = cert_dir / "ca.pem"
    cert_path = cert_dir / "cert.pem"
    fullchain_path = cert_dir / "fullchain.pem"
    key_path = cert_dir / "key.pem"
    big_chain_path = cert_dir / "big_chain.pem"
    big_key_path = cert_dir / "big_key.pem"

    ca_path.write_bytes(ca_pem)
    cert_path.write_bytes(leaf_pem)
    fullchain_path.write_bytes(leaf_pem + ca_pem)
    key_path.write_bytes(leaf_key_pem)
    big_chain_path.write_bytes(big_chain_pem)
    big_key_path.write_bytes(big_key_pem)

    fp_bytes = leaf_cert.fingerprint(hashes.SHA256())
    fp_hex = fp_bytes.hex()
    fp_colons = ":".join(f"{b:02x}" for b in fp_bytes)

    return {
        "ca": str(ca_path),
        "cert": str(cert_path),
        "fullchain": str(fullchain_path),
        "key": str(key_path),
        "big_chain": str(big_chain_path),
        "big_key": str(big_key_path),
        "leaf_sha256": fp_hex,
        "leaf_sha256_colons": fp_colons,
    }


class Origins:
    """Shared local TCP/TLS/UDP origin servers for protocol verification."""

    def __init__(self, pki: dict[str, str]):
        self._stop = threading.Event()
        self._socks: list[socket.socket] = []

        self.tcp_echo_port = self._start_tcp(self._handle_echo)
        self.server_first_port = self._start_tcp(self._handle_server_first)
        self.origin_eof_port = self._start_tcp(self._handle_origin_eof)

        tls13_srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls13_srv.minimum_version = ssl.TLSVersion.TLSv1_3
        tls13_srv.maximum_version = ssl.TLSVersion.TLSv1_3
        tls13_srv.load_cert_chain(pki["fullchain"], pki["key"])
        self.tls13_echo_port = self._start_tcp(lambda c: self._handle_tls_echo(c, tls13_srv))

        tls12_srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls12_srv.minimum_version = ssl.TLSVersion.TLSv1_2
        tls12_srv.maximum_version = ssl.TLSVersion.TLSv1_2
        tls12_srv.load_cert_chain(pki["fullchain"], pki["key"])
        self.tls12_echo_port = self._start_tcp(lambda c: self._handle_tls_echo(c, tls12_srv))

        cover_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cover_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        cover_ctx.set_alpn_protocols(["h2", "http/1.1"])
        cover_ctx.load_cert_chain(pki["fullchain"], pki["key"])
        self.cover_port = self._start_tcp(lambda c: self._handle_cover(c, cover_ctx))

        big_cover_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        big_cover_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        big_cover_ctx.set_alpn_protocols(["h2", "http/1.1"])
        big_cover_ctx.load_cert_chain(pki["big_chain"], pki["big_key"])
        self.big_cover_port = self._start_tcp(lambda c: self._handle_cover(c, big_cover_ctx))

        self.tls13_client_ctx = ssl.create_default_context(cafile=pki["ca"])
        self.tls13_client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.tls13_client_ctx.maximum_version = ssl.TLSVersion.TLSv1_3

        self.tls12_client_ctx = ssl.create_default_context(cafile=pki["ca"])
        self.tls12_client_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls12_client_ctx.maximum_version = ssl.TLSVersion.TLSv1_2

        self.udp_echo_port = self._start_udp_echo()

    def _start_tcp(self, handler: Callable[[socket.socket], None]) -> int:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, 0))
        srv.listen(256)
        srv.settimeout(0.25)
        self._socks.append(srv)

        def accept_loop() -> None:
            while not self._stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                threading.Thread(target=handler, args=(conn,), daemon=True).start()

        threading.Thread(target=accept_loop, daemon=True).start()
        return srv.getsockname()[1]

    def _start_udp_echo(self) -> int:
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
        udp.bind((HOST, 0))
        udp.settimeout(0.25)
        self._socks.append(udp)

        def loop() -> None:
            while not self._stop.is_set():
                try:
                    data, peer = udp.recvfrom(65535)
                    if data.startswith(b"MULTI:"):
                        udp.sendto(data + b":1", peer)
                        udp.sendto(data + b":2", peer)
                    else:
                        udp.sendto(data, peer)
                except TimeoutError:
                    continue
                except OSError:
                    break

        threading.Thread(target=loop, daemon=True).start()
        return udp.getsockname()[1]

    @staticmethod
    def _handle_echo(conn: socket.socket) -> None:
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(TIMEOUT)
            buf = bytearray(65536)
            view = memoryview(buf)
            while True:
                n = conn.recv_into(view)
                if n <= 0:
                    break
                conn.sendall(view[:n])
        except OSError:
            pass
        finally:
            conn.close()

    @staticmethod
    def _handle_server_first(conn: socket.socket) -> None:
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(TIMEOUT)
            conn.sendall(b"220-calibox-interop-banner\r\n")
            req = recv_exact(conn, 10)
            conn.sendall(b"ACK:" + req)
        except Exception:
            pass
        finally:
            conn.close()

    @staticmethod
    def _handle_origin_eof(conn: socket.socket) -> None:
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(TIMEOUT)
            token = recv_exact(conn, 16)
            body = (token * 4096)  # 65536 bytes deterministic body before origin EOF
            conn.sendall(body)
        except Exception:
            pass
        finally:
            conn.close()

    @staticmethod
    def _handle_tls_echo(conn: socket.socket, ctx: ssl.SSLContext) -> None:
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(TIMEOUT)
            with ctx.wrap_socket(conn, server_side=True) as tls:
                buf = bytearray(65536)
                view = memoryview(buf)
                while True:
                    n = tls.recv_into(view)
                    if n <= 0:
                        break
                    tls.sendall(view[:n])
        except OSError:
            pass
        finally:
            conn.close()

    @staticmethod
    def _handle_cover(conn: socket.socket, ctx: ssl.SSLContext) -> None:
        try:
            conn.settimeout(4.0)
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.recv(1024)
        except OSError:
            pass
        finally:
            conn.close()

    def close(self) -> None:
        self._stop.set()
        for s in self._socks:
            try:
                s.close()
            except OSError:
                pass


def recv_exact(sock: socket.socket, size: int) -> bytes:
    out = bytearray(size)
    view = memoryview(out)
    got = 0
    while got < size:
        n = sock.recv_into(view[got:])
        if n <= 0:
            raise AssertionError(f"unexpected TCP EOF after {got}/{size} bytes")
        got += n
    return bytes(out)


def socks5_tcp(socks_port: int, target_host: str, target_port: int) -> socket.socket:
    s = socket.create_connection((HOST, socks_port), timeout=TIMEOUT)
    s.settimeout(TIMEOUT)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(b"\x05\x01\x00")
    if recv_exact(s, 2) != b"\x05\x00":
        s.close()
        raise AssertionError("SOCKS5 greeting rejected")
    try:
        addr = b"\x01" + socket.inet_aton(target_host)
    except OSError:
        hb = target_host.encode()
        addr = b"\x03" + bytes([len(hb)]) + hb
    s.sendall(b"\x05\x01\x00" + addr + struct.pack("!H", target_port))
    hdr = recv_exact(s, 4)
    if hdr[:2] != b"\x05\x00":
        s.close()
        raise AssertionError(f"SOCKS5 CONNECT failed: {hdr.hex()}")
    atyp = hdr[3]
    if atyp == 1:
        recv_exact(s, 6)
    elif atyp == 4:
        recv_exact(s, 18)
    elif atyp == 3:
        ln = recv_exact(s, 1)[0]
        recv_exact(s, ln + 2)
    else:
        s.close()
        raise AssertionError(f"unexpected SOCKS5 ATYP {atyp}")
    return s


def socks5_udp(socks_port: int) -> tuple[socket.socket, socket.socket, tuple[str, int]]:
    ctrl = socket.create_connection((HOST, socks_port), timeout=TIMEOUT)
    ctrl.settimeout(TIMEOUT)
    ctrl.sendall(b"\x05\x01\x00")
    assert recv_exact(ctrl, 2) == b"\x05\x00"
    ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    hdr = recv_exact(ctrl, 4)
    if hdr[:2] != b"\x05\x00":
        ctrl.close()
        raise AssertionError(f"SOCKS5 UDP ASSOCIATE failed: {hdr.hex()}")
    if hdr[3] == 1:
        ip = socket.inet_ntoa(recv_exact(ctrl, 4))
    elif hdr[3] == 4:
        ip = socket.inet_ntop(socket.AF_INET6, recv_exact(ctrl, 16))
    else:
        ctrl.close()
        raise AssertionError(f"unexpected UDP ASSOCIATE ATYP {hdr[3]}")
    port = struct.unpack("!H", recv_exact(ctrl, 2))[0]
    if ip in ("0.0.0.0", "::"):
        ip = HOST
    udp = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(8.0)
    udp.bind((HOST, 0))
    return ctrl, udp, (ip, port)


def strip_socks5_udp_header(packet: bytes) -> bytes:
    assert len(packet) >= 7 and packet[:3] == b"\x00\x00\x00"
    atyp = packet[3]
    if atyp == 1:
        return packet[10:]
    if atyp == 4:
        return packet[22:]
    if atyp == 3:
        ln = packet[4]
        return packet[5 + ln + 2 :]
    raise AssertionError(f"bad SOCKS5 UDP reply ATYP {atyp}")


def assert_tcp_suite(socks_port: int, origins: Origins, stream_bytes: int = 262144) -> None:
    # 1. Domain ATYP + fragmented small writes (tests early-data & frame coalescing boundaries).
    with socks5_tcp(socks_port, "localhost", origins.tcp_echo_port) as conn:
        parts = [b"GET ", b"/interop-boundary ", b"HTTP/1.1\r\nHost: localhost\r\n\r\n"]
        for p in parts:
            conn.sendall(p)
            time.sleep(0.005)
        expected = b"".join(parts)
        assert recv_exact(conn, len(expected)) == expected

    # 2. IPv4 ATYP + 256 KiB concurrent full-duplex streaming.
    payload = os.urandom(stream_bytes)
    with socks5_tcp(socks_port, HOST, origins.tcp_echo_port) as conn:
        send_err: list[BaseException] = []

        def writer() -> None:
            try:
                mv = memoryview(payload)
                off = 0
                step = 32768
                while off < len(mv):
                    conn.sendall(mv[off : off + step])
                    off += step
            except BaseException as exc:
                send_err.append(exc)

        t = threading.Thread(target=writer, daemon=True)
        t.start()
        echoed = recv_exact(conn, len(payload))
        t.join(timeout=5.0)
        if send_err:
            raise send_err[0]
        assert echoed == payload

    # 3. Server-first banner before client sends any payload.
    with socks5_tcp(socks_port, HOST, origins.server_first_port) as conn:
        banner = recv_exact(conn, 28)
        assert banner == b"220-calibox-interop-banner\r\n", f"bad server-first banner: {banner!r}"
        probe = b"HELO-probe"
        conn.sendall(probe)
        assert recv_exact(conn, 14) == b"ACK:" + probe

    # 4. Origin-initiated close after 64 KiB download (verifies full downlink flush before EOF).
    with socks5_tcp(socks_port, HOST, origins.origin_eof_port) as conn:
        tok = secrets.token_bytes(16)
        conn.sendall(tok)
        body = recv_exact(conn, 65536)
        assert body == tok * 4096
        try:
            tail = conn.recv(64)
            assert tail == b"", f"expected clean EOF after 64 KiB body, got {len(tail)} extra bytes"
        except ConnectionResetError:
            pass


def assert_server_first_only(socks_port: int, origins: Origins) -> None:
    with socks5_tcp(socks_port, HOST, origins.server_first_port) as conn:
        banner = recv_exact(conn, 28)
        assert banner == b"220-calibox-interop-banner\r\n", f"bad server-first banner: {banner!r}"
        probe = b"HELO-probe"
        conn.sendall(probe)
        assert recv_exact(conn, 14) == b"ACK:" + probe


def assert_vision_tls_suite(socks_port: int, origins: Origins) -> None:
    # 1. Inner TLS 1.3 multi-record echo (128 KiB -> exercises Vision 0x00/0x01 -> 0x02 direct splice).
    blob = os.urandom(131072)
    with socks5_tcp(socks_port, "localhost", origins.tls13_echo_port) as raw:
        with origins.tls13_client_ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            assert tls.version() == "TLSv1.3"
            # Split writes across multiple TLS 1.3 ApplicationData records.
            for off in range(0, len(blob), 16384):
                tls.sendall(blob[off : off + 16384])
            got = bytearray()
            while len(got) < len(blob):
                chunk = tls.recv(len(blob) - len(got))
                assert chunk, "unexpected inner TLS 1.3 EOF"
                got.extend(chunk)
            assert bytes(got) == blob

    # 2. Inner TLS 1.2 echo (exercises Vision padding end 0x01 without TLS 1.3 direct splice).
    small = os.urandom(8192)
    with socks5_tcp(socks_port, "localhost", origins.tls12_echo_port) as raw:
        with origins.tls12_client_ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            assert tls.version() == "TLSv1.2"
            tls.sendall(small)
            got = bytearray()
            while len(got) < len(small):
                chunk = tls.recv(len(small) - len(got))
                assert chunk, "unexpected inner TLS 1.2 EOF"
                got.extend(chunk)
            assert bytes(got) == small

    # 3. Delayed ClientHello (withhold ClientHello briefly so DirTLS/Vision exercises handshake wait).
    with socks5_tcp(socks_port, "localhost", origins.tls13_echo_port) as raw:
        time.sleep(0.42)
        with origins.tls13_client_ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            msg = os.urandom(1024)
            tls.sendall(msg)
            assert tls.recv(1024) == msg


def assert_udp_suite(socks_port: int, origins: Origins, check_multi_target: bool = False) -> None:
    hdr = b"\x00\x00\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", origins.udp_echo_port)
    ctrl, udp, relay_addr = socks5_udp(socks_port)
    with ctrl, udp:
        # 1. Single request -> multiple replies from origin.
        token = b"MULTI:" + secrets.token_hex(8).encode()
        udp.sendto(hdr + token, relay_addr)
        replies = {
            strip_socks5_udp_header(udp.recvfrom(4096)[0]),
            strip_socks5_udp_header(udp.recvfrom(4096)[0]),
        }
        assert replies == {token + b":1", token + b":2"}, f"multi-reply mismatch: {replies!r}"

        # 2. Large UDP datagram (2400 B > ~1200 B QUIC maxDatagramFrameSize) to exercise
        #    Hysteria 2 PacketID/FragID/FragCount fragmentation & XUDP/SS2022 framing.
        large = os.urandom(2400)
        for attempt in range(3):
            udp.sendto(hdr + large, relay_addr)
            try:
                pkt, _ = udp.recvfrom(8192)
                if strip_socks5_udp_header(pkt) == large:
                    break
            except TimeoutError:
                if attempt == 2:
                    raise
        else:
            raise AssertionError("2400-byte UDP datagram echo failed")

        # 3. Multi-destination UDP over one SOCKS5 UDP ASSOCIATE + source-port stability.
        if check_multi_target:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as o1, socket.socket(
                socket.AF_INET, socket.SOCK_DGRAM
            ) as o2:
                for o in (o1, o2):
                    o.settimeout(6.0)
                    o.bind((HOST, 0))
                h1 = b"\x00\x00\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", o1.getsockname()[1])
                h2 = b"\x00\x00\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", o2.getsockname()[1])
                udp.sendto(h1 + b"ping-1", relay_addr)
                udp.sendto(h2 + b"ping-2", relay_addr)
                d1, src1 = o1.recvfrom(128)
                d2, src2 = o2.recvfrom(128)
                assert d1 == b"ping-1" and d2 == b"ping-2"
                o2.sendto(b"pong-2", src2)
                assert udp.recvfrom(128)[0] == h2 + b"pong-2"
                o1.sendto(b"pong-1", src1)
                assert udp.recvfrom(128)[0] == h1 + b"pong-1"


@dataclass
class ProcSpec:
    cmd: list[str]
    cwd: Path
    ready_port: int
    ready_proto: str  # "tcp" | "udp"
    label: str
    settle: float = 0.05
    env: dict[str, str] | None = None


@contextmanager
def run_daemon(spec: ProcSpec):
    log_path = spec.cwd / f"{spec.label}.log"
    with log_path.open("w+b") as log:
        proc = subprocess.Popen(
            spec.cmd,
            cwd=spec.cwd,
            env=spec.env,
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 12.0
            while True:
                if proc.poll() is not None:
                    log.seek(0)
                    out = log.read().decode(errors="replace")
                    raise RuntimeError(f"{spec.label} exited early ({proc.returncode}):\n{out}")
                if spec.ready_proto == "tcp":
                    try:
                        with socket.create_connection((HOST, spec.ready_port), timeout=0.25):
                            if spec.settle > 0:
                                time.sleep(spec.settle)
                            break
                    except OSError:
                        pass
                else:
                    time.sleep(max(0.35, spec.settle))
                    if proc.poll() is None:
                        break
                if time.monotonic() >= deadline:
                    log.seek(0)
                    out = log.read().decode(errors="replace")
                    raise TimeoutError(f"{spec.label} did not listen on {spec.ready_port}:\n{out}")
                time.sleep(0.03)
            yield proc, log_path
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2.5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


# ---------------------------------------------------------------------------
# Engine Config Builders (Server listening on `sp`, Client SOCKS5 on `cp`)
# ---------------------------------------------------------------------------

XRAY_FREEDOM_LOOPBACK = {
    "tag": "direct",
    "protocol": "freedom",
    "settings": {
        "firewall": [
            {
                "action": "allow",
                "network": "tcp,udp",
                "ip": ["127.0.0.1/32", "::1/128"],
            }
        ]
    },
}


def calibox_server(calibox_bin: Path, work: Path, sp: int, inbound: dict, ready_proto: str = "tcp") -> ProcSpec:
    sdir = work / "cb_srv"
    sdir.mkdir(exist_ok=True)
    cfg = {
        "config": {"data-dir": str(sdir), "log-level": "warning"},
        "dns": {"enable": False},
        "api": {"enable": False},
        "inbounds": [dict(inbound, name="in", listen=f"{HOST}:{sp}")],
        "route": ["MATCH,DIRECT"],
    }
    cpath = sdir / "server.yaml"
    cpath.write_text(json.dumps(cfg))
    return ProcSpec([str(calibox_bin), "-c", str(cpath)], sdir, sp, ready_proto, "calibox-srv")


def calibox_client(
    calibox_bin: Path, work: Path, cp: int, outbound: dict, log_level: str = "warning"
) -> ProcSpec:
    cdir = work / "cb_cli"
    cdir.mkdir(exist_ok=True)
    cfg = {
        "config": {"data-dir": str(cdir), "log-level": log_level},
        "dns": {"enable": False},
        "api": {"enable": False},
        "inbounds": [{"name": "socks", "type": "socks5", "listen": f"{HOST}:{cp}"}],
        "outbounds": [dict(outbound, name="out")],
        "route": ["MATCH,out"],
    }
    cpath = cdir / "client.yaml"
    cpath.write_text(json.dumps(cfg))
    return ProcSpec([str(calibox_bin), "-c", str(cpath)], cdir, cp, "tcp", "calibox-cli")


def xray_server(xray_bin: Path, work: Path, sp: int, inbound: dict, ready_proto: str = "tcp") -> ProcSpec:
    sdir = work / "xr_srv"
    sdir.mkdir(exist_ok=True)
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [dict(inbound, listen=HOST, port=sp)],
        "outbounds": [XRAY_FREEDOM_LOOPBACK],
    }
    cpath = sdir / "server.json"
    cpath.write_text(json.dumps(cfg))
    return ProcSpec([str(xray_bin), "run", "-c", str(cpath)], sdir, sp, ready_proto, "xray-srv", settle=0.1)


def xray_client(xray_bin: Path, work: Path, cp: int, outbound: dict) -> ProcSpec:
    cdir = work / "xr_cli"
    cdir.mkdir(exist_ok=True)
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": HOST,
                "port": cp,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True, "ip": HOST},
            }
        ],
        "outbounds": [outbound],
    }
    cpath = cdir / "client.json"
    cpath.write_text(json.dumps(cfg))
    return ProcSpec([str(xray_bin), "run", "-c", str(cpath)], cdir, cp, "tcp", "xray-cli", settle=0.1)


def mihomo_server(mihomo_bin: Path, work: Path, sp: int, listener: dict, ready_proto: str = "tcp") -> ProcSpec:
    sdir = work / "mh_srv"
    sdir.mkdir(exist_ok=True)
    cfg = {
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "listeners": [dict(listener, name="in", listen=HOST, port=sp)],
        "rules": ["MATCH,DIRECT"],
    }
    cpath = sdir / "config.yaml"
    cpath.write_text(json.dumps(cfg))
    env = dict(os.environ, SAFE_PATHS=os.pathsep.join([str(sdir), tempfile.gettempdir()]))
    return ProcSpec(
        [str(mihomo_bin), "-d", str(sdir), "-f", str(cpath)],
        sdir,
        sp,
        ready_proto,
        "mihomo-srv",
        settle=0.25,
        env=env,
    )


def mihomo_client(mihomo_bin: Path, work: Path, cp: int, proxy: dict) -> ProcSpec:
    cdir = work / "mh_cli"
    cdir.mkdir(exist_ok=True)
    cfg = {
        "mode": "rule",
        "socks-port": cp,
        "bind-address": HOST,
        "log-level": "warning",
        "ipv6": False,
        "proxies": [dict(proxy, name="out")],
        "rules": ["MATCH,out"],
    }
    cpath = cdir / "config.yaml"
    cpath.write_text(json.dumps(cfg))
    env = dict(os.environ, SAFE_PATHS=os.pathsep.join([str(cdir), tempfile.gettempdir()]))
    return ProcSpec(
        [str(mihomo_bin), "-d", str(cdir), "-f", str(cpath)],
        cdir,
        cp,
        "tcp",
        "mihomo-cli",
        settle=0.25,
        env=env,
    )


def singbox_server(sb_bin: Path, work: Path, sp: int, inbound: dict, ready_proto: str = "tcp") -> ProcSpec:
    sdir = work / "sb_srv"
    sdir.mkdir(exist_ok=True)
    cfg = {
        "log": {"level": "warn"},
        "inbounds": [dict(inbound, tag="in", listen=HOST, listen_port=sp)],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"},
    }
    cpath = sdir / "server.json"
    cpath.write_text(json.dumps(cfg))
    return ProcSpec([str(sb_bin), "run", "-c", str(cpath)], sdir, sp, ready_proto, "singbox-srv", settle=0.1)


def singbox_client(sb_bin: Path, work: Path, cp: int, outbound: dict) -> ProcSpec:
    cdir = work / "sb_cli"
    cdir.mkdir(exist_ok=True)
    cfg = {
        "log": {"level": "warn"},
        "inbounds": [{"type": "socks", "tag": "socks", "listen": HOST, "listen_port": cp}],
        "outbounds": [dict(outbound, tag="out")],
        "route": {"final": "out"},
    }
    cpath = cdir / "client.json"
    cpath.write_text(json.dumps(cfg))
    return ProcSpec([str(sb_bin), "run", "-c", str(cpath)], cdir, cp, "tcp", "singbox-cli", settle=0.1)


def hysteria_server(hy_bin: Path, work: Path, sp: int, cfg_body: dict) -> ProcSpec:
    sdir = work / "hy_srv"
    sdir.mkdir(exist_ok=True)
    cfg = dict(cfg_body, listen=f"{HOST}:{sp}")
    cpath = sdir / "server.yaml"
    cpath.write_text(json.dumps(cfg))
    return ProcSpec([str(hy_bin), "server", "-c", str(cpath)], sdir, sp, "udp", "hysteria-srv", settle=0.35)


def hysteria_client(hy_bin: Path, work: Path, cp: int, sp: int, cfg_body: dict) -> ProcSpec:
    cdir = work / "hy_cli"
    cdir.mkdir(exist_ok=True)
    cfg = dict(
        cfg_body,
        server=f"{HOST}:{sp}",
        socks5={"listen": f"{HOST}:{cp}", "disableUDP": False},
    )
    cpath = cdir / "client.yaml"
    cpath.write_text(json.dumps(cfg))
    return ProcSpec([str(hy_bin), "client", "-c", str(cpath)], cdir, cp, "tcp", "hysteria-cli", settle=0.2)


def ssrust_server(ssserver_bin: Path, work: Path, sp: int, cipher: str, password: str) -> ProcSpec:
    sdir = work / "ss_srv"
    sdir.mkdir(exist_ok=True)
    cfg = {
        "server": HOST,
        "server_port": sp,
        "method": cipher,
        "password": password,
        "mode": "tcp_and_udp",
        "timeout": 60,
    }
    cpath = sdir / "ssserver.json"
    cpath.write_text(json.dumps(cfg))
    return ProcSpec([str(ssserver_bin), "-c", str(cpath)], sdir, sp, "tcp", "ssserver")


def ssrust_client(sslocal_bin: Path, work: Path, cp: int, sp: int, cipher: str, password: str) -> ProcSpec:
    cdir = work / "ss_cli"
    cdir.mkdir(exist_ok=True)
    cfg = {
        "server": HOST,
        "server_port": sp,
        "local_address": HOST,
        "local_port": cp,
        "method": cipher,
        "password": password,
        "mode": "tcp_and_udp",
        "timeout": 60,
    }
    cpath = cdir / "sslocal.json"
    cpath.write_text(json.dumps(cfg))
    return ProcSpec([str(sslocal_bin), "-c", str(cpath)], cdir, cp, "tcp", "sslocal")


def gen_sudoku_keys() -> tuple[str, str, str]:
    raw = os.urandom(32)
    sk = x25519.X25519PrivateKey.from_private_bytes(raw)
    pub = sk.public_key().public_bytes_raw()
    digest = hashes.Hash(hashes.SHA256())
    digest.update(raw)
    uid = digest.finalize()[:8]
    return b64url_nopad(raw), b64url_nopad(pub), b64url_nopad(uid + pub)


def tsudoku_server(tsudoku_bin: Path, work: Path, sp: int, cfg_body: dict, ready_proto: str = "tcp") -> ProcSpec:
    sdir = work / "ts_srv"
    sdir.mkdir(exist_ok=True)
    cfg = dict(cfg_body, listen=f"{HOST}:{sp}", log="debug")
    cpath = sdir / "server.json"
    cpath.write_text(json.dumps(cfg))
    return ProcSpec([str(tsudoku_bin), "-c", str(cpath)], sdir, sp, ready_proto, "tsudoku-srv", settle=0.25)


def tsudoku_client(tsudoku_bin: Path, work: Path, cp: int, sp: int, cfg_body: dict) -> ProcSpec:
    cdir = work / "ts_cli"
    cdir.mkdir(exist_ok=True)
    cfg = dict(
        cfg_body,
        server=f"{HOST}:{sp}",
        listen=f"{HOST}:{cp}",
        mode="global",
        rules=[],
        log="debug",
    )
    cpath = cdir / "client.json"
    cpath.write_text(json.dumps(cfg))
    return ProcSpec([str(tsudoku_bin), "-c", str(cpath)], cdir, cp, "tcp", "tsudoku-cli", settle=0.25)


def naive_client(
    naive_bin: Path,
    work: Path,
    cp: int,
    sp: int,
    proto: str,
    user: str,
    pw: str,
    ca_pem: str,
    concurrency: int = 2,
) -> ProcSpec:
    cdir = work / f"naive_{proto}_cli"
    cdir.mkdir(exist_ok=True)
    env = dict(os.environ, SSL_CERT_FILE=ca_pem)
    cmd = [
        str(naive_bin),
        f"--listen=socks://{HOST}:{cp}",
        f"--proxy={proto}://{user}:{pw}@localhost:{sp}",
        f"--host-resolver-rules=MAP localhost {HOST}",
        f"--insecure-concurrency={concurrency}",
        "--extra-headers=X-Interop: official-naiveproxy",
    ]
    return ProcSpec(cmd, cdir, cp, "tcp", f"naive-{proto}-cli", settle=0.15, env=env)


def calibox_sudoku_server_with_domain_map(
    calibox_bin: Path, work: Path, sp: int, inbound: dict, domain: str, ready_proto: str = "tcp"
) -> ProcSpec:
    sdir = work / "cb_srv"
    sdir.mkdir(exist_ok=True)
    cfg = {
        "config": {"data-dir": str(sdir), "log-level": "debug"},
        "dns": {
            "enable": True,
            "listen": f"{HOST}:{alloc_port()}",
            "hosts": {
                "enable": True,
                "use-system": False,
                "use-config": True,
                "entries": {domain: HOST},
            },
        },
        "api": {"enable": False},
        "inbounds": [dict(inbound, name="in", listen=f"{HOST}:{sp}")],
        "route": ["MATCH,DIRECT"],
    }
    cpath = sdir / "server.yaml"
    cpath.write_text(json.dumps(cfg))
    return ProcSpec([str(calibox_bin), "-c", str(cpath)], sdir, sp, ready_proto, "calibox-srv")


# ---------------------------------------------------------------------------
# Bidirectional Test Case Definitions
# ---------------------------------------------------------------------------

@dataclass
class Case:
    peer: str
    name: str
    direction: str  # "calibox->peer" | "peer->calibox"
    run: Callable[[Path, dict[str, Path], dict[str, str], Origins], None]


def execute_pair(
    srv_spec: ProcSpec,
    cli_spec: ProcSpec,
    socks_port: int,
    origins: Origins,
    *,
    tcp: bool = True,
    server_first_only_tcp: bool = False,
    vision_tls: bool = False,
    udp: bool = True,
    xudp_cone: bool = False,
    extra_check: Callable[[], None] | None = None,
) -> None:
    with ExitStack() as stack:
        _, srv_log = stack.enter_context(run_daemon(srv_spec))
        _, cli_log = stack.enter_context(run_daemon(cli_spec))
        try:
            if server_first_only_tcp:
                assert_server_first_only(socks_port, origins)
            elif tcp:
                assert_tcp_suite(socks_port, origins)
            if vision_tls:
                assert_vision_tls_suite(socks_port, origins)
            if udp:
                assert_udp_suite(socks_port, origins, check_multi_target=xudp_cone)
            if extra_check is not None:
                extra_check()
        except Exception as exc:
            srv_tail = srv_log.read_text(errors="replace")[-3000:] if srv_log.exists() else ""
            cli_tail = cli_log.read_text(errors="replace")[-3000:] if cli_log.exists() else ""
            raise AssertionError(
                f"{exc}\n--- {srv_spec.label} log ---\n{srv_tail}\n--- {cli_spec.label} log ---\n{cli_tail}"
            ) from exc


def gen_reality_keys() -> tuple[str, str]:
    sk = x25519.X25519PrivateKey.generate()
    return b64url_nopad(sk.private_bytes_raw()), b64url_nopad(sk.public_key().public_bytes_raw())


def xray_keygen_vlessenc(xray_bin: Path) -> tuple[str, str]:
    out = subprocess.check_output([str(xray_bin), "vlessenc"], text=True, timeout=5)
    # Parse the ML-KEM-768 Post-Quantum pair (second block).
    decs, encs = [], []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith('"decryption":'):
            decs.append(json.loads("{" + line + "}")["decryption"])
        elif line.startswith('"encryption":'):
            encs.append(json.loads("{" + line + "}")["encryption"])
    return decs[-1], encs[-1]


def xray_keygen_mldsa65(xray_bin: Path) -> tuple[str, str]:
    out = subprocess.check_output([str(xray_bin), "mldsa65"], text=True, timeout=5)
    seed = verify = ""
    for line in out.splitlines():
        if line.startswith("Seed:"):
            seed = line.split(":", 1)[1].strip()
        elif line.startswith("Verify:"):
            verify = line.split(":", 1)[1].strip()
    assert seed and verify, f"unexpected xray mldsa65 output: {out}"
    return seed, verify


def build_cases(bins: dict[str, Path]) -> list[Case]:
    cases: list[Case] = []
    cb = bins["calibox"]

    # =========================================================================
    # 1. XTLS/Xray-core (v26.12.31)
    # =========================================================================
    xr = bins["xray"]

    for sid_label, sid in [("hex-sid", "0123456789abcdef"), ("empty-sid", "")]:
        def _xr_rv(direction: str, sid_val: str = sid, dirtls_srv: bool = False):
            def _run(work: Path, _b: dict[str, Path], _pki: dict[str, str], origins: Origins) -> None:
                sp, cp = alloc_port(), alloc_port()
                uid = str(uuid.uuid4())
                priv, pub = gen_reality_keys()
                cb_in_cfg = {
                    "flow": "xtls-rprx-vision",
                    "target": f"{HOST}:{origins.cover_port}",
                    "server-name": "localhost",
                    "private-key": priv,
                    "short-ids": [sid_val],
                }
                if dirtls_srv:
                    cb_in_cfg["ext"] = {"dirtls": {"enable": True, "secret": secrets.token_hex(16)}}
                cb_in = {
                    "type": "vless",
                    "allow-udp": True,
                    "users": [{"uuid": uid}],
                    "transport": {"type": "reality", "config": cb_in_cfg},
                }
                cb_out = {
                    "type": "vless",
                    "server": HOST,
                    "port": sp,
                    "uuid": uid,
                    "allow-udp": True,
                    "transport": {
                        "type": "reality",
                        "config": {
                            "flow": "xtls-rprx-vision-udp443",
                            "server-name": "localhost",
                            "public-key": pub,
                            "short-id": sid_val,
                            "x25519mlkem768": True,
                        },
                    },
                }
                xr_in = {
                    "protocol": "vless",
                    "settings": {"clients": [{"id": uid, "flow": "xtls-rprx-vision"}], "decryption": "none"},
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "target": f"{HOST}:{origins.cover_port}",
                            "serverNames": ["localhost"],
                            "privateKey": priv,
                            "shortIds": [sid_val],
                        },
                    },
                }
                xr_out = {
                    "protocol": "vless",
                    "settings": {
                        "address": HOST,
                        "port": sp,
                        "id": uid,
                        "encryption": "none",
                        "flow": "xtls-rprx-vision",
                    },
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "serverName": "localhost",
                            "fingerprint": "chrome",
                            "password": pub,
                            "shortId": sid_val,
                        },
                    },
                }
                if direction == "calibox->peer":
                    srv, cli = xray_server(xr, work, sp, xr_in), calibox_client(cb, work, cp, cb_out)
                else:
                    srv, cli = calibox_server(cb, work, sp, cb_in), xray_client(xr, work, cp, xr_out)
                execute_pair(srv, cli, cp, origins, vision_tls=True, udp=True, xudp_cone=True)

            return _run

        cases.append(Case("xray", f"vless-reality-vision-{sid_label}", "calibox->peer", _xr_rv("calibox->peer")))
        cases.append(Case("xray", f"vless-reality-vision-{sid_label}", "peer->calibox", _xr_rv("peer->calibox")))

    # Standard Xray REALITY+Vision client -> Calibox DirTLS server fallback compatibility
    cases.append(
        Case("xray", "vless-dirtls-server-fallback", "peer->calibox", _xr_rv("peer->calibox", "01020304", dirtls_srv=True))
    )

    # Xray REALITY + Vision + ML-DSA-65 Post-Quantum Cert Verification
    for direction in ("calibox->peer", "peer->calibox"):
        def _xr_mldsa(d: str = direction):
            def _run(work: Path, _b: dict[str, Path], _pki: dict[str, str], origins: Origins) -> None:
                sp, cp = alloc_port(), alloc_port()
                uid = str(uuid.uuid4())
                priv, pub = gen_reality_keys()
                seed, verify = xray_keygen_mldsa65(xr)
                cb_in = {
                    "type": "vless",
                    "allow-udp": True,
                    "users": [{"uuid": uid}],
                    "transport": {
                        "type": "reality",
                        "config": {
                            "flow": "xtls-rprx-vision",
                            "target": f"{HOST}:{origins.big_cover_port}",
                            "server-name": "localhost",
                            "private-key": priv,
                            "mldsa65-seed": seed,
                            "short-ids": ["aabbccdd"],
                        },
                    },
                }
                cb_out = {
                    "type": "vless",
                    "server": HOST,
                    "port": sp,
                    "uuid": uid,
                    "allow-udp": True,
                    "transport": {
                        "type": "reality",
                        "config": {
                            "flow": "xtls-rprx-vision-udp443",
                            "server-name": "localhost",
                            "public-key": pub,
                            "mldsa65-verify": verify,
                            "short-id": "aabbccdd",
                            "x25519mlkem768": True,
                        },
                    },
                }
                xr_in = {
                    "protocol": "vless",
                    "settings": {"clients": [{"id": uid, "flow": "xtls-rprx-vision"}], "decryption": "none"},
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "target": f"{HOST}:{origins.big_cover_port}",
                            "serverNames": ["localhost"],
                            "privateKey": priv,
                            "mldsa65Seed": seed,
                            "shortIds": ["aabbccdd"],
                        },
                    },
                }
                xr_out = {
                    "protocol": "vless",
                    "settings": {
                        "address": HOST,
                        "port": sp,
                        "id": uid,
                        "encryption": "none",
                        "flow": "xtls-rprx-vision",
                    },
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "serverName": "localhost",
                            "fingerprint": "chrome",
                            "password": pub,
                            "mldsa65Verify": verify,
                            "shortId": "aabbccdd",
                        },
                    },
                }
                srv, cli = (
                    (xray_server(xr, work, sp, xr_in), calibox_client(cb, work, cp, cb_out))
                    if d == "calibox->peer"
                    else (calibox_server(cb, work, sp, cb_in), xray_client(xr, work, cp, xr_out))
                )
                execute_pair(srv, cli, cp, origins, vision_tls=True, udp=True)

            return _run

        cases.append(Case("xray", "vless-reality-mldsa65-pq", direction, _xr_mldsa()))

    # Xray VLESS + TLS + XUDP, VLESS + WSS Early-Data, VLESS + XHTTP H2, VLESS + PQ Encryption
    for direction in ("calibox->peer", "peer->calibox"):
        def _xr_tls(d: str = direction):
            def _run(work: Path, _b: dict[str, Path], pki: dict[str, str], origins: Origins) -> None:
                sp, cp = alloc_port(), alloc_port()
                uid = str(uuid.uuid4())
                cb_in = {
                    "type": "vless",
                    "allow-udp": True,
                    "users": [{"uuid": uid}],
                    "transport": {"type": "tls", "config": {"certs": [{"cert-file": pki["fullchain"], "key-file": pki["key"]}]}},
                }
                cb_out = {
                    "type": "vless",
                    "server": HOST,
                    "port": sp,
                    "uuid": uid,
                    "allow-udp": True,
                    "transport": {"type": "tls", "config": {"server-name": "localhost", "ca-file": pki["ca"]}},
                }
                xr_in = {
                    "protocol": "vless",
                    "settings": {"clients": [{"id": uid}], "decryption": "none"},
                    "streamSettings": {
                        "network": "raw",
                        "security": "tls",
                        "tlsSettings": {"certificates": [{"certificateFile": pki["fullchain"], "keyFile": pki["key"]}]},
                    },
                }
                xr_out = {
                    "protocol": "vless",
                    "settings": {"address": HOST, "port": sp, "id": uid, "encryption": "none"},
                    "streamSettings": {
                        "network": "raw",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": "localhost",
                            "pinnedPeerCertSha256": pki["leaf_sha256"],
                            "verifyPeerCertByName": "localhost",
                        },
                    },
                }
                srv, cli = (
                    (xray_server(xr, work, sp, xr_in), calibox_client(cb, work, cp, cb_out))
                    if d == "calibox->peer"
                    else (calibox_server(cb, work, sp, cb_in), xray_client(xr, work, cp, xr_out))
                )
                execute_pair(srv, cli, cp, origins, udp=True, xudp_cone=True)

            return _run

        cases.append(Case("xray", "vless-tls-xudp", direction, _xr_tls()))

        def _xr_wss(d: str = direction):
            def _run(work: Path, _b: dict[str, Path], pki: dict[str, str], origins: Origins) -> None:
                sp, cp = alloc_port(), alloc_port()
                uid = str(uuid.uuid4())
                cb_in = {
                    "type": "vless",
                    "allow-udp": True,
                    "users": [{"uuid": uid}],
                    "transport": {
                        "type": "wss",
                        "config": {
                            "path": "/ws",
                            "max-early-data": 2048,
                            "early-data-header-name": "Sec-WebSocket-Protocol",
                            "tls": {"alpn": ["http/1.1"], "certs": [{"cert-file": pki["fullchain"], "key-file": pki["key"]}]},
                        },
                    },
                }
                cb_out = {
                    "type": "vless",
                    "server": HOST,
                    "port": sp,
                    "uuid": uid,
                    "allow-udp": True,
                    "transport": {
                        "type": "wss",
                        "config": {
                            "path": "/ws",
                            "max-early-data": 2048,
                            "early-data-header-name": "Sec-WebSocket-Protocol",
                            "tls": {"alpn": ["http/1.1"], "server-name": "localhost", "ca-file": pki["ca"]},
                        },
                    },
                }
                xr_in = {
                    "protocol": "vless",
                    "settings": {"clients": [{"id": uid}], "decryption": "none"},
                    "streamSettings": {
                        "network": "ws",
                        "security": "tls",
                        "tlsSettings": {"alpn": ["http/1.1"], "certificates": [{"certificateFile": pki["fullchain"], "keyFile": pki["key"]}]},
                        "wsSettings": {"path": "/ws"},
                    },
                }
                xr_out = {
                    "protocol": "vless",
                    "settings": {"address": HOST, "port": sp, "id": uid, "encryption": "none"},
                    "streamSettings": {
                        "network": "ws",
                        "security": "tls",
                        "tlsSettings": {
                            "alpn": ["http/1.1"],
                            "serverName": "localhost",
                            "pinnedPeerCertSha256": pki["leaf_sha256"],
                            "verifyPeerCertByName": "localhost",
                        },
                        "wsSettings": {"path": "/ws?ed=2048"},
                    },
                }
                srv, cli = (
                    (xray_server(xr, work, sp, xr_in), calibox_client(cb, work, cp, cb_out))
                    if d == "calibox->peer"
                    else (calibox_server(cb, work, sp, cb_in), xray_client(xr, work, cp, xr_out))
                )
                execute_pair(srv, cli, cp, origins, udp=True)

            return _run

        cases.append(Case("xray", "vless-wss-earlydata", direction, _xr_wss()))

        for xmode in ("packet-up", "stream-one"):
            def _xr_xhttp(d: str = direction, mode_val: str = xmode):
                def _run(work: Path, _b: dict[str, Path], pki: dict[str, str], origins: Origins) -> None:
                    sp, cp = alloc_port(), alloc_port()
                    uid = str(uuid.uuid4())
                    cb_in = {
                        "type": "vless",
                        "allow-udp": True,
                        "users": [{"uuid": uid}],
                        "transport": {
                            "type": "xhttp",
                            "config": {
                                "path": "/xhttp",
                                "mode": "auto",
                                "tls": {"alpn": ["h2"], "certs": [{"cert-file": pki["fullchain"], "key-file": pki["key"]}]},
                            },
                        },
                    }
                    cb_out = {
                        "type": "vless",
                        "server": HOST,
                        "port": sp,
                        "uuid": uid,
                        "allow-udp": True,
                        "transport": {
                            "type": "xhttp",
                            "config": {
                                "path": "/xhttp",
                                "mode": mode_val,
                                "tls": {"alpn": ["h2"], "server-name": "localhost", "ca-file": pki["ca"]},
                            },
                        },
                    }
                    xr_in = {
                        "protocol": "vless",
                        "settings": {"clients": [{"id": uid}], "decryption": "none"},
                        "streamSettings": {
                            "network": "xhttp",
                            "security": "tls",
                            "tlsSettings": {"alpn": ["h2"], "certificates": [{"certificateFile": pki["fullchain"], "keyFile": pki["key"]}]},
                            "xhttpSettings": {"path": "/xhttp", "mode": "auto"},
                        },
                    }
                    xr_out = {
                        "protocol": "vless",
                        "settings": {"address": HOST, "port": sp, "id": uid, "encryption": "none"},
                        "streamSettings": {
                            "network": "xhttp",
                            "security": "tls",
                            "tlsSettings": {
                                "alpn": ["h2"],
                                "serverName": "localhost",
                                "pinnedPeerCertSha256": pki["leaf_sha256"],
                                "verifyPeerCertByName": "localhost",
                            },
                            "xhttpSettings": {"path": "/xhttp", "mode": mode_val},
                        },
                    }
                    srv, cli = (
                        (xray_server(xr, work, sp, xr_in), calibox_client(cb, work, cp, cb_out))
                        if d == "calibox->peer"
                        else (calibox_server(cb, work, sp, cb_in), xray_client(xr, work, cp, xr_out))
                    )
                    execute_pair(srv, cli, cp, origins, udp=(mode_val == "stream-one"))

                return _run

            cases.append(Case("xray", f"vless-xhttp-{xmode}", direction, _xr_xhttp()))

        def _xr_pq(d: str = direction):
            def _run(work: Path, _b: dict[str, Path], _pki: dict[str, str], origins: Origins) -> None:
                sp, cp = alloc_port(), alloc_port()
                uid = str(uuid.uuid4())
                dec, enc = xray_keygen_vlessenc(xr)
                cb_in = {"type": "vless", "allow-udp": True, "decryption": dec, "users": [{"uuid": uid}]}
                cb_out = {"type": "vless", "server": HOST, "port": sp, "uuid": uid, "allow-udp": True, "encryption": enc}
                xr_in = {
                    "protocol": "vless",
                    "settings": {"clients": [{"id": uid}], "decryption": dec},
                    "streamSettings": {"network": "raw", "security": "none"},
                }
                xr_out = {
                    "protocol": "vless",
                    "settings": {"address": HOST, "port": sp, "id": uid, "encryption": enc},
                    "streamSettings": {"network": "raw", "security": "none"},
                }
                srv, cli = (
                    (xray_server(xr, work, sp, xr_in), calibox_client(cb, work, cp, cb_out))
                    if d == "calibox->peer"
                    else (calibox_server(cb, work, sp, cb_in), xray_client(xr, work, cp, xr_out))
                )
                execute_pair(srv, cli, cp, origins, udp=True)

            return _run

        cases.append(Case("xray", "vless-pq-mlkem768x25519plus", direction, _xr_pq()))

        # Xray Hysteria 2 (BBR, Salamander and packet headers)
        for use_obfs, use_header in ((False, ""), (True, ""), (False, "srtp"), (True, "wechat"), (True, "dtls")):
            def _xr_hy2(d: str = direction, obfs_on: bool = use_obfs, header: str = use_header):
                def _run(work: Path, _b: dict[str, Path], pki: dict[str, str], origins: Origins) -> None:
                    sp, cp = alloc_port(), alloc_port()
                    auth = secrets.token_hex(12)
                    obfs_pw = secrets.token_hex(10)
                    cb_sec = (
                        {"security": {"type": "obfs", "config": {"type": "salamander", "password": obfs_pw}}}
                        if obfs_on
                        else {}
                    )
                    xr_fm = {"quicParams": {"congestion": "bbr"}}
                    if obfs_on:
                        xr_fm["udp"] = [{"type": "salamander", "settings": {"password": obfs_pw}}]
                    if header:
                        obfs = cb_sec.setdefault("security", {"type": "obfs", "config": {"type": "header"}})
                        obfs["config"]["header"] = header
                        # The last mask is the one next to the network.
                        xr_fm.setdefault("udp", []).append({"type": "mkcp-legacy", "settings": {"header": header}})
                    cb_in = dict(
                        {
                            "type": "hy2",
                            "allow-udp": True,
                            "users": [{"auth": auth}],
                            "tls": {"certs": [{"cert-file": pki["fullchain"], "key-file": pki["key"]}]},
                            "quic": {"congestion": "bbr"},
                        },
                        **cb_sec,
                    )
                    cb_out = dict(
                        {
                            "type": "hy2",
                            "server": HOST,
                            "port": sp,
                            "password": auth,
                            "allow-udp": True,
                            "tls": {"server-name": "localhost", "ca-file": pki["ca"]},
                            "quic": {"congestion": "bbr"},
                        },
                        **cb_sec,
                    )
                    xr_in = {
                        "protocol": "hysteria",
                        "settings": {"version": 2, "users": [{"auth": auth}]},
                        "streamSettings": {
                            "network": "hysteria",
                            "security": "tls",
                            "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": pki["fullchain"], "keyFile": pki["key"]}]},
                            "hysteriaSettings": {"version": 2},
                            "finalmask": xr_fm,
                        },
                    }
                    xr_out = {
                        "protocol": "hysteria",
                        "settings": {"version": 2, "address": HOST, "port": sp},
                        "streamSettings": {
                            "network": "hysteria",
                            "security": "tls",
                            "tlsSettings": {
                                "serverName": "localhost",
                                "alpn": ["h3"],
                                "pinnedPeerCertSha256": pki["leaf_sha256"],
                                "verifyPeerCertByName": "localhost",
                            },
                            "hysteriaSettings": {"version": 2, "auth": auth},
                            "finalmask": xr_fm,
                        },
                    }
                    srv, cli = (
                        (xray_server(xr, work, sp, xr_in, "udp"), calibox_client(cb, work, cp, cb_out))
                        if d == "calibox->peer"
                        else (calibox_server(cb, work, sp, cb_in, "udp"), xray_client(xr, work, cp, xr_out))
                    )
                    execute_pair(srv, cli, cp, origins, udp=True)

                return _run

            kind = "hy2-salamander" if use_obfs else "hy2-bbr"
            cases.append(Case("xray", f"{kind}-{use_header}" if use_header else kind, direction, _xr_hy2()))

        # Xray SS AEAD & SS2022
        for kind, cipher, klen in [
            ("ss", "chacha20-ietf-poly1305", 32),
            ("ss2022", "2022-blake3-aes-128-gcm", 16),
            ("ss2022", "2022-blake3-aes-256-gcm", 32),
            ("ss2022", "2022-blake3-chacha20-poly1305", 32),
        ]:
            def _xr_ss(d: str = direction, kd: str = kind, cp_name: str = cipher, kl: int = klen):
                def _run(work: Path, _b: dict[str, Path], _pki: dict[str, str], origins: Origins) -> None:
                    sp, cp = alloc_port(), alloc_port()
                    pw = base64.b64encode(os.urandom(kl)).decode() if kd == "ss2022" else secrets.token_hex(16)
                    cb_in = {"type": kd, "cipher": cp_name, "password": pw, "allow-udp": True}
                    cb_out = {"type": kd, "server": HOST, "port": sp, "cipher": cp_name, "password": pw, "allow-udp": True}
                    xr_in = {
                        "protocol": "shadowsocks",
                        "settings": {"method": cp_name, "password": pw, "network": "tcp,udp"},
                    }
                    xr_out = {
                        "protocol": "shadowsocks",
                        "settings": {"address": HOST, "port": sp, "method": cp_name, "password": pw},
                    }
                    srv, cli = (
                        (xray_server(xr, work, sp, xr_in), calibox_client(cb, work, cp, cb_out))
                        if d == "calibox->peer"
                        else (calibox_server(cb, work, sp, cb_in), xray_client(xr, work, cp, xr_out))
                    )
                    execute_pair(srv, cli, cp, origins, udp=True)

                return _run

            cases.append(Case("xray", f"{kind}-{cipher}", direction, _xr_ss()))

    # =========================================================================
    # 2. MetaCubeX/mihomo (v1.19.36)
    # =========================================================================
    mh = bins["mihomo"]

    for dirtls_srv in (False, True):
        for direction in (("peer->calibox",) if dirtls_srv else ("calibox->peer", "peer->calibox")):
            def _mh_rv(d: str = direction, dt: bool = dirtls_srv):
                def _run(work: Path, _b: dict[str, Path], _pki: dict[str, str], origins: Origins) -> None:
                    sp, cp = alloc_port(), alloc_port()
                    uid = str(uuid.uuid4())
                    priv, pub = gen_reality_keys()
                    sid = "01020304"
                    cb_cfg = {
                        "flow": "xtls-rprx-vision",
                        "target": f"{HOST}:{origins.cover_port}",
                        "server-name": "localhost",
                        "private-key": priv,
                        "short-ids": [sid],
                    }
                    if dt:
                        cb_cfg["ext"] = {"dirtls": {"enable": True, "secret": secrets.token_hex(16)}}
                    cb_in = {
                        "type": "vless",
                        "allow-udp": True,
                        "users": [{"uuid": uid}],
                        "transport": {"type": "reality", "config": cb_cfg},
                    }
                    cb_out = {
                        "type": "vless",
                        "server": HOST,
                        "port": sp,
                        "uuid": uid,
                        "allow-udp": True,
                        "transport": {
                            "type": "reality",
                            "config": {
                                "flow": "xtls-rprx-vision-udp443",
                                "server-name": "localhost",
                                "public-key": pub,
                                "short-id": sid,
                                "x25519mlkem768": True,
                            },
                        },
                    }
                    mh_in = {
                        "type": "vless",
                        "users": [{"username": "u", "uuid": uid, "flow": "xtls-rprx-vision"}],
                        "reality-config": {
                            "dest": f"{HOST}:{origins.cover_port}",
                            "private-key": priv,
                            "short-id": [sid],
                            "server-names": ["localhost"],
                        },
                    }
                    mh_out = {
                        "type": "vless",
                        "server": HOST,
                        "port": sp,
                        "uuid": uid,
                        "flow": "xtls-rprx-vision",
                        "udp": True,
                        "packet-encoding": "xudp",
                        "tls": True,
                        "servername": "localhost",
                        "client-fingerprint": "chrome",
                        "reality-opts": {"public-key": pub, "short-id": sid, "support-x25519mlkem768": True},
                    }
                    srv, cli = (
                        (mihomo_server(mh, work, sp, mh_in), calibox_client(cb, work, cp, cb_out))
                        if d == "calibox->peer"
                        else (calibox_server(cb, work, sp, cb_in), mihomo_client(mh, work, cp, mh_out))
                    )
                    execute_pair(srv, cli, cp, origins, vision_tls=True, udp=True)

                return _run

            cname = "vless-dirtls-server-fallback" if dirtls_srv else "vless-reality-vision"
            cases.append(Case("mihomo", cname, direction, _mh_rv()))

    for direction in ("calibox->peer", "peer->calibox"):
        def _mh_tls(d: str = direction):
            def _run(work: Path, _b: dict[str, Path], pki: dict[str, str], origins: Origins) -> None:
                sp, cp = alloc_port(), alloc_port()
                uid = str(uuid.uuid4())
                cb_in = {
                    "type": "vless",
                    "allow-udp": True,
                    "users": [{"uuid": uid}],
                    "transport": {"type": "tls", "config": {"certs": [{"cert-file": pki["fullchain"], "key-file": pki["key"]}]}},
                }
                cb_out = {
                    "type": "vless",
                    "server": HOST,
                    "port": sp,
                    "uuid": uid,
                    "allow-udp": True,
                    "transport": {"type": "tls", "config": {"server-name": "localhost", "ca-file": pki["ca"]}},
                }
                mh_in = {
                    "type": "vless",
                    "users": [{"username": "u", "uuid": uid}],
                    "certificate": pki["fullchain"],
                    "private-key": pki["key"],
                }
                mh_out = {
                    "type": "vless",
                    "server": HOST,
                    "port": sp,
                    "uuid": uid,
                    "udp": True,
                    "packet-encoding": "xudp",
                    "tls": True,
                    "servername": "localhost",
                    "fingerprint": pki["leaf_sha256"],
                }
                srv, cli = (
                    (mihomo_server(mh, work, sp, mh_in), calibox_client(cb, work, cp, cb_out))
                    if d == "calibox->peer"
                    else (calibox_server(cb, work, sp, cb_in), mihomo_client(mh, work, cp, mh_out))
                )
                execute_pair(srv, cli, cp, origins, udp=True)

            return _run

        cases.append(Case("mihomo", "vless-tls-xudp", direction, _mh_tls()))

        def _mh_wss(d: str = direction):
            def _run(work: Path, _b: dict[str, Path], pki: dict[str, str], origins: Origins) -> None:
                sp, cp = alloc_port(), alloc_port()
                uid = str(uuid.uuid4())
                cb_in = {
                    "type": "vless",
                    "allow-udp": True,
                    "users": [{"uuid": uid}],
                    "transport": {
                        "type": "wss",
                        "config": {
                            "path": "/ws",
                            "max-early-data": 2048,
                            "early-data-header-name": "Sec-WebSocket-Protocol",
                            "tls": {"alpn": ["http/1.1"], "certs": [{"cert-file": pki["fullchain"], "key-file": pki["key"]}]},
                        },
                    },
                }
                cb_out = {
                    "type": "vless",
                    "server": HOST,
                    "port": sp,
                    "uuid": uid,
                    "allow-udp": True,
                    "transport": {
                        "type": "wss",
                        "config": {
                            "path": "/ws",
                            "max-early-data": 2048,
                            "early-data-header-name": "Sec-WebSocket-Protocol",
                            "tls": {"alpn": ["http/1.1"], "server-name": "localhost", "ca-file": pki["ca"]},
                        },
                    },
                }
                mh_in = {
                    "type": "vless",
                    "users": [{"username": "u", "uuid": uid}],
                    "ws-path": "/ws",
                    "certificate": pki["fullchain"],
                    "private-key": pki["key"],
                }
                mh_out = {
                    "type": "vless",
                    "server": HOST,
                    "port": sp,
                    "uuid": uid,
                    "udp": True,
                    "packet-encoding": "xudp",
                    "tls": True,
                    "servername": "localhost",
                    "fingerprint": pki["leaf_sha256"],
                    "network": "ws",
                    "ws-opts": {
                        "path": "/ws",
                        "max-early-data": 2048,
                        "early-data-header-name": "Sec-WebSocket-Protocol",
                    },
                }
                srv, cli = (
                    (mihomo_server(mh, work, sp, mh_in), calibox_client(cb, work, cp, cb_out))
                    if d == "calibox->peer"
                    else (calibox_server(cb, work, sp, cb_in), mihomo_client(mh, work, cp, mh_out))
                )
                execute_pair(srv, cli, cp, origins, udp=True)

            return _run

        cases.append(Case("mihomo", "vless-wss-earlydata", direction, _mh_wss()))

        def _mh_xhttp(d: str = direction):
            def _run(work: Path, _b: dict[str, Path], pki: dict[str, str], origins: Origins) -> None:
                sp, cp = alloc_port(), alloc_port()
                uid = str(uuid.uuid4())
                cb_in = {
                    "type": "vless",
                    "allow-udp": True,
                    "users": [{"uuid": uid}],
                    "transport": {
                        "type": "xhttp",
                        "config": {
                            "path": "/xhttp",
                            "mode": "auto",
                            "tls": {"alpn": ["h2"], "certs": [{"cert-file": pki["fullchain"], "key-file": pki["key"]}]},
                        },
                    },
                }
                cb_out = {
                    "type": "vless",
                    "server": HOST,
                    "port": sp,
                    "uuid": uid,
                    "allow-udp": True,
                    "transport": {
                        "type": "xhttp",
                        "config": {
                            "path": "/xhttp",
                            "mode": "stream-one",
                            "tls": {"alpn": ["h2"], "server-name": "localhost", "ca-file": pki["ca"]},
                        },
                    },
                }
                mh_in = {
                    "type": "vless",
                    "users": [{"username": "u", "uuid": uid}],
                    "xhttp-config": {"path": "/xhttp", "mode": "auto"},
                    "certificate": pki["fullchain"],
                    "private-key": pki["key"],
                }
                mh_out = {
                    "type": "vless",
                    "server": HOST,
                    "port": sp,
                    "uuid": uid,
                    "udp": True,
                    "packet-encoding": "xudp",
                    "tls": True,
                    "alpn": ["h2"],
                    "servername": "localhost",
                    "fingerprint": pki["leaf_sha256"],
                    "network": "xhttp",
                    "xhttp-opts": {"path": "/xhttp", "mode": "stream-one"},
                }
                srv, cli = (
                    (mihomo_server(mh, work, sp, mh_in), calibox_client(cb, work, cp, cb_out))
                    if d == "calibox->peer"
                    else (calibox_server(cb, work, sp, cb_in), mihomo_client(mh, work, cp, mh_out))
                )
                execute_pair(srv, cli, cp, origins, udp=True)

            return _run

        cases.append(Case("mihomo", "vless-xhttp-stream-one", direction, _mh_xhttp()))

        for use_obfs in (False, True):
            def _mh_hy2(d: str = direction, obfs_on: bool = use_obfs):
                def _run(work: Path, _b: dict[str, Path], pki: dict[str, str], origins: Origins) -> None:
                    sp, cp = alloc_port(), alloc_port()
                    auth = secrets.token_hex(12)
                    obfs_pw = secrets.token_hex(10)
                    cb_sec = (
                        {"security": {"type": "obfs", "config": {"type": "salamander", "password": obfs_pw}}}
                        if obfs_on
                        else {}
                    )
                    mh_obfs = {"obfs": "salamander", "obfs-password": obfs_pw} if obfs_on else {}
                    cb_in = dict(
                        {
                            "type": "hy2",
                            "allow-udp": True,
                            "users": [{"auth": auth}],
                            "tls": {"certs": [{"cert-file": pki["fullchain"], "key-file": pki["key"]}]},
                            "quic": {"congestion": "bbr"},
                        },
                        **cb_sec,
                    )
                    cb_out = dict(
                        {
                            "type": "hy2",
                            "server": HOST,
                            "port": sp,
                            "password": auth,
                            "allow-udp": True,
                            "tls": {"server-name": "localhost", "ca-file": pki["ca"]},
                            "quic": {"congestion": "bbr"},
                        },
                        **cb_sec,
                    )
                    mh_in = dict(
                        {
                            "type": "hysteria2",
                            "users": {"u": auth},
                            "certificate": pki["fullchain"],
                            "private-key": pki["key"],
                            "ignore-client-bandwidth": True,
                        },
                        **mh_obfs,
                    )
                    mh_out = dict(
                        {
                            "type": "hysteria2",
                            "server": HOST,
                            "port": sp,
                            "password": auth,
                            "sni": "localhost",
                            "fingerprint": pki["leaf_sha256"],
                        },
                        **mh_obfs,
                    )
                    srv, cli = (
                        (mihomo_server(mh, work, sp, mh_in, "udp"), calibox_client(cb, work, cp, cb_out))
                        if d == "calibox->peer"
                        else (calibox_server(cb, work, sp, cb_in, "udp"), mihomo_client(mh, work, cp, mh_out))
                    )
                    # Note: mihomo v1.19.36 listeners[].type=hysteria2 omits ReportHandshakeSuccess
                    # on DIRECT TCP dials (delaying the HY2 0x00 TCP response frame until the origin
                    # writes downlink bytes, which also deadlocks official HyNetworks/hysteria client
                    # on client-first TCP). Exercise server-first TCP + full QUIC Datagram UDP when
                    # mihomo is the HY2 server, and the full TCP + UDP suite when calibox is server.
                    execute_pair(
                        srv,
                        cli,
                        cp,
                        origins,
                        server_first_only_tcp=(d == "calibox->peer"),
                        udp=True,
                    )

                return _run

            cases.append(Case("mihomo", "hy2-salamander" if use_obfs else "hy2-bbr", direction, _mh_hy2()))

        for kind, cipher, klen, uot in [
            ("ss", "chacha20-ietf-poly1305", 32, False),
            ("ss", "aes-128-gcm", 16, True),
            ("ss2022", "2022-blake3-aes-128-gcm", 16, False),
            ("ss2022", "2022-blake3-aes-256-gcm", 32, False),
            ("ss2022", "2022-blake3-chacha20-poly1305", 32, False),
        ]:
            def _mh_ss(d: str = direction, kd: str = kind, cp_name: str = cipher, kl: int = klen, uot_on: bool = uot):
                def _run(work: Path, _b: dict[str, Path], _pki: dict[str, str], origins: Origins) -> None:
                    sp, cp = alloc_port(), alloc_port()
                    pw = base64.b64encode(os.urandom(kl)).decode() if kd == "ss2022" else secrets.token_hex(16)
                    cb_in = {"type": kd, "cipher": cp_name, "password": pw, "allow-udp": True}
                    cb_out = {
                        "type": kd,
                        "server": HOST,
                        "port": sp,
                        "cipher": cp_name,
                        "password": pw,
                        "allow-udp": True,
                        "udp-over-tcp": 2 if uot_on else False,
                    }
                    mh_in = {"type": "shadowsocks", "cipher": cp_name, "password": pw, "udp": True}
                    mh_out = {
                        "type": "ss",
                        "server": HOST,
                        "port": sp,
                        "cipher": cp_name,
                        "password": pw,
                        "udp": True,
                        "udp-over-tcp": uot_on,
                        "udp-over-tcp-version": 2,
                    }
                    srv, cli = (
                        (mihomo_server(mh, work, sp, mh_in), calibox_client(cb, work, cp, cb_out))
                        if d == "calibox->peer"
                        else (calibox_server(cb, work, sp, cb_in), mihomo_client(mh, work, cp, mh_out))
                    )
                    execute_pair(srv, cli, cp, origins, udp=True)

                return _run

            label = f"{kind}-{cipher}-uot-v2" if uot else f"{kind}-{cipher}"
            cases.append(Case("mihomo", label, direction, _mh_ss()))

    # =========================================================================
    # 3. SagerNet/sing-box (v1.14.11)
    # =========================================================================
    sb = bins["sing-box"]

    for sid_label, sid, dirtls_srv in [
        ("hex-sid", "0123456789abcdef", False),
        ("empty-sid", "", False),
        ("dirtls-fallback", "01020304", True),
    ]:
        dirs = ("peer->calibox",) if dirtls_srv else ("calibox->peer", "peer->calibox")
        for direction in dirs:
            def _sb_rv(d: str = direction, sid_val: str = sid, dt: bool = dirtls_srv):
                def _run(work: Path, _b: dict[str, Path], _pki: dict[str, str], origins: Origins) -> None:
                    sp, cp = alloc_port(), alloc_port()
                    uid = str(uuid.uuid4())
                    priv, pub = gen_reality_keys()
                    cb_cfg = {
                        "flow": "xtls-rprx-vision",
                        "target": f"{HOST}:{origins.cover_port}",
                        "server-name": "localhost",
                        "private-key": priv,
                        "short-ids": [sid_val],
                    }
                    if dt:
                        cb_cfg["ext"] = {"dirtls": {"enable": True, "secret": secrets.token_hex(16)}}
                    cb_in = {
                        "type": "vless",
                        "allow-udp": True,
                        "users": [{"uuid": uid}],
                        "transport": {"type": "reality", "config": cb_cfg},
                    }
                    cb_out = {
                        "type": "vless",
                        "server": HOST,
                        "port": sp,
                        "uuid": uid,
                        "allow-udp": True,
                        "transport": {
                            "type": "reality",
                            "config": {
                                "flow": "xtls-rprx-vision-udp443",
                                "server-name": "localhost",
                                "public-key": pub,
                                "short-id": sid_val,
                            },
                        },
                    }
                    sb_in = {
                        "type": "vless",
                        "users": [{"uuid": uid, "flow": "xtls-rprx-vision"}],
                        "tls": {
                            "enabled": True,
                            "server_name": "localhost",
                            "reality": {
                                "enabled": True,
                                "handshake": {"server": HOST, "server_port": origins.cover_port},
                                "private_key": priv,
                                "short_id": [sid_val],
                            },
                        },
                    }
                    sb_out = {
                        "type": "vless",
                        "server": HOST,
                        "server_port": sp,
                        "uuid": uid,
                        "flow": "xtls-rprx-vision",
                        "packet_encoding": "xudp",
                        "tls": {
                            "enabled": True,
                            "server_name": "localhost",
                            "utls": {"enabled": True, "fingerprint": "chrome"},
                            "reality": {"enabled": True, "public_key": pub, "short_id": sid_val},
                        },
                    }
                    srv, cli = (
                        (singbox_server(sb, work, sp, sb_in), calibox_client(cb, work, cp, cb_out))
                        if d == "calibox->peer"
                        else (calibox_server(cb, work, sp, cb_in), singbox_client(sb, work, cp, sb_out))
                    )
                    execute_pair(srv, cli, cp, origins, vision_tls=True, udp=True, xudp_cone=True)

                return _run

            cname = "vless-dirtls-server-fallback" if dirtls_srv else f"vless-reality-vision-{sid_label}"
            cases.append(Case("sing-box", cname, direction, _sb_rv()))

    for direction in ("calibox->peer", "peer->calibox"):
        def _sb_tls(d: str = direction):
            def _run(work: Path, _b: dict[str, Path], pki: dict[str, str], origins: Origins) -> None:
                sp, cp = alloc_port(), alloc_port()
                uid = str(uuid.uuid4())
                cb_in = {
                    "type": "vless",
                    "allow-udp": True,
                    "users": [{"uuid": uid}],
                    "transport": {"type": "tls", "config": {"certs": [{"cert-file": pki["fullchain"], "key-file": pki["key"]}]}},
                }
                cb_out = {
                    "type": "vless",
                    "server": HOST,
                    "port": sp,
                    "uuid": uid,
                    "allow-udp": True,
                    "transport": {"type": "tls", "config": {"server-name": "localhost", "ca-file": pki["ca"]}},
                }
                sb_in = {
                    "type": "vless",
                    "users": [{"uuid": uid}],
                    "tls": {"enabled": True, "certificate_path": pki["fullchain"], "key_path": pki["key"]},
                }
                sb_out = {
                    "type": "vless",
                    "server": HOST,
                    "server_port": sp,
                    "uuid": uid,
                    "packet_encoding": "xudp",
                    "tls": {"enabled": True, "server_name": "localhost", "certificate_path": pki["ca"]},
                }
                srv, cli = (
                    (singbox_server(sb, work, sp, sb_in), calibox_client(cb, work, cp, cb_out))
                    if d == "calibox->peer"
                    else (calibox_server(cb, work, sp, cb_in), singbox_client(sb, work, cp, sb_out))
                )
                execute_pair(srv, cli, cp, origins, udp=True, xudp_cone=True)

            return _run

        cases.append(Case("sing-box", "vless-tls-xudp", direction, _sb_tls()))

        def _sb_wss(d: str = direction):
            def _run(work: Path, _b: dict[str, Path], pki: dict[str, str], origins: Origins) -> None:
                sp, cp = alloc_port(), alloc_port()
                uid = str(uuid.uuid4())
                cb_in = {
                    "type": "vless",
                    "allow-udp": True,
                    "users": [{"uuid": uid}],
                    "transport": {
                        "type": "wss",
                        "config": {
                            "path": "/ws",
                            "max-early-data": 2048,
                            "early-data-header-name": "Sec-WebSocket-Protocol",
                            "tls": {"alpn": ["http/1.1"], "certs": [{"cert-file": pki["fullchain"], "key-file": pki["key"]}]},
                        },
                    },
                }
                cb_out = {
                    "type": "vless",
                    "server": HOST,
                    "port": sp,
                    "uuid": uid,
                    "allow-udp": True,
                    "transport": {
                        "type": "wss",
                        "config": {
                            "path": "/ws",
                            "max-early-data": 2048,
                            "early-data-header-name": "Sec-WebSocket-Protocol",
                            "tls": {"alpn": ["http/1.1"], "server-name": "localhost", "ca-file": pki["ca"]},
                        },
                    },
                }
                sb_in = {
                    "type": "vless",
                    "users": [{"uuid": uid}],
                    "tls": {"enabled": True, "alpn": ["http/1.1"], "certificate_path": pki["fullchain"], "key_path": pki["key"]},
                    "transport": {
                        "type": "ws",
                        "path": "/ws",
                        "max_early_data": 2048,
                        "early_data_header_name": "Sec-WebSocket-Protocol",
                    },
                }
                sb_out = {
                    "type": "vless",
                    "server": HOST,
                    "server_port": sp,
                    "uuid": uid,
                    "packet_encoding": "xudp",
                    "tls": {"enabled": True, "alpn": ["http/1.1"], "server_name": "localhost", "certificate_path": pki["ca"]},
                    "transport": {
                        "type": "ws",
                        "path": "/ws",
                        "max_early_data": 2048,
                        "early_data_header_name": "Sec-WebSocket-Protocol",
                    },
                }
                srv, cli = (
                    (singbox_server(sb, work, sp, sb_in), calibox_client(cb, work, cp, cb_out))
                    if d == "calibox->peer"
                    else (calibox_server(cb, work, sp, cb_in), singbox_client(sb, work, cp, sb_out))
                )
                execute_pair(srv, cli, cp, origins, udp=True)

            return _run

        cases.append(Case("sing-box", "vless-wss-earlydata", direction, _sb_wss()))

        for hy_mode in ("bbr", "brutal", "salamander"):
            def _sb_hy2(d: str = direction, hm: str = hy_mode):
                def _run(work: Path, _b: dict[str, Path], pki: dict[str, str], origins: Origins) -> None:
                    sp, cp = alloc_port(), alloc_port()
                    auth = secrets.token_hex(12)
                    obfs_pw = secrets.token_hex(10)
                    cb_quic = (
                        {"congestion": "brutal", "brutal": {"up": "80 Mbps", "down": "80 Mbps"}}
                        if hm == "brutal"
                        else {"congestion": "bbr"}
                    )
                    cb_sec = (
                        {"security": {"type": "obfs", "config": {"type": "salamander", "password": obfs_pw}}}
                        if hm == "salamander"
                        else {}
                    )
                    sb_extra = {"up_mbps": 80, "down_mbps": 80} if hm == "brutal" else {}
                    if hm == "salamander":
                        sb_extra["obfs"] = {"type": "salamander", "password": obfs_pw}

                    cb_in = dict(
                        {
                            "type": "hy2",
                            "allow-udp": True,
                            "users": [{"auth": auth}],
                            "tls": {"certs": [{"cert-file": pki["fullchain"], "key-file": pki["key"]}]},
                            "quic": cb_quic,
                        },
                        **cb_sec,
                    )
                    cb_out = dict(
                        {
                            "type": "hy2",
                            "server": HOST,
                            "port": sp,
                            "password": auth,
                            "allow-udp": True,
                            "tls": {"server-name": "localhost", "ca-file": pki["ca"]},
                            "quic": cb_quic,
                        },
                        **cb_sec,
                    )
                    sb_in = dict(
                        {
                            "type": "hysteria2",
                            "users": [{"password": auth}],
                            "tls": {"enabled": True, "certificate_path": pki["fullchain"], "key_path": pki["key"]},
                        },
                        **sb_extra,
                    )
                    sb_out = dict(
                        {
                            "type": "hysteria2",
                            "server": HOST,
                            "server_port": sp,
                            "password": auth,
                            "tls": {"enabled": True, "server_name": "localhost", "certificate_path": pki["ca"]},
                        },
                        **sb_extra,
                    )
                    srv, cli = (
                        (singbox_server(sb, work, sp, sb_in, "udp"), calibox_client(cb, work, cp, cb_out))
                        if d == "calibox->peer"
                        else (calibox_server(cb, work, sp, cb_in, "udp"), singbox_client(sb, work, cp, sb_out))
                    )
                    execute_pair(srv, cli, cp, origins, udp=True)

                return _run

            cases.append(Case("sing-box", f"hy2-{hy_mode}", direction, _sb_hy2()))

        for kind, cipher, klen, uot in [
            ("ss", "chacha20-ietf-poly1305", 32, False),
            ("ss", "aes-256-gcm", 32, True),
            ("ss2022", "2022-blake3-aes-128-gcm", 16, False),
            ("ss2022", "2022-blake3-aes-256-gcm", 32, False),
            ("ss2022", "2022-blake3-chacha20-poly1305", 32, False),
            ("ss2022", "2022-blake3-aes-128-gcm", 16, True),
        ]:
            def _sb_ss(d: str = direction, kd: str = kind, cp_name: str = cipher, kl: int = klen, uot_on: bool = uot):
                def _run(work: Path, _b: dict[str, Path], _pki: dict[str, str], origins: Origins) -> None:
                    sp, cp = alloc_port(), alloc_port()
                    pw = base64.b64encode(os.urandom(kl)).decode() if kd == "ss2022" else secrets.token_hex(16)
                    cb_in = {"type": kd, "cipher": cp_name, "password": pw, "allow-udp": True}
                    cb_out = {
                        "type": kd,
                        "server": HOST,
                        "port": sp,
                        "cipher": cp_name,
                        "password": pw,
                        "allow-udp": True,
                        "udp-over-tcp": 2 if uot_on else False,
                    }
                    sb_in = {"type": "shadowsocks", "method": cp_name, "password": pw}
                    sb_out = {
                        "type": "shadowsocks",
                        "server": HOST,
                        "server_port": sp,
                        "method": cp_name,
                        "password": pw,
                    }
                    if uot_on:
                        sb_out["udp_over_tcp"] = {"enabled": True, "version": 2}
                    srv, cli = (
                        (singbox_server(sb, work, sp, sb_in), calibox_client(cb, work, cp, cb_out))
                        if d == "calibox->peer"
                        else (calibox_server(cb, work, sp, cb_in), singbox_client(sb, work, cp, sb_out))
                    )
                    execute_pair(srv, cli, cp, origins, udp=True)

                return _run

            label = f"{kind}-{cipher}-uot-v2" if uot else f"{kind}-{cipher}"
            cases.append(Case("sing-box", label, direction, _sb_ss()))

    # `calibox -> sing-box` NaiveProxy outbound (HTTP/2, HTTP/3 Chrome QUIC, sing-uot v1/v2, pin-sha256, dialer-proxy)
    for nlabel, nquic, nuot_ver, nchain in [
        ("naive-h2-uot-v2", False, 2, False),
        ("naive-h2-uot-v1", False, 1, False),
        ("naive-h3-quic-uot-v2", True, 2, False),
        ("naive-h3-dialer-chain", True, 2, True),
    ]:
        def _sb_naive(quic_on: bool = nquic, uot_v: int = nuot_ver, chained: bool = nchain):
            def _run(work: Path, _b: dict[str, Path], pki: dict[str, str], origins: Origins) -> None:
                sp, cp = alloc_port(), alloc_port()
                user = "u_" + secrets.token_hex(4)
                pw = "p_" + secrets.token_hex(8)
                sb_in = {
                    "type": "naive",
                    "users": [{"username": user, "password": pw}],
                    "tls": {
                        "enabled": True,
                        "server_name": "localhost",
                        "certificate_path": pki["fullchain"],
                        "key_path": pki["key"],
                    },
                }
                srv = singbox_server(sb, work, sp, sb_in, "udp" if quic_on else "tcp")
                cb_out: dict = {
                    "type": "naive",
                    "server": HOST,
                    "port": sp,
                    "username": user,
                    "password": pw,
                    "quic": quic_on,
                    "quic-congestion-control": "bbr" if quic_on else "cubic",
                    "insecure-concurrency": 2,
                    "extra-headers": {"X-Test-Client": "calibox-naive"},
                    "allow-udp": True,
                    "udp-over-tcp": {"enabled": True, "version": uot_v},
                    "tls": {
                        "server-name": "localhost",
                        "ca-file": pki["ca"],
                        "pin-sha256": pki["leaf_sha256"],
                    },
                }
                if not chained:
                    cli = calibox_client(cb, work, cp, cb_out)
                    execute_pair(srv, cli, cp, origins, udp=True, xudp_cone=True)
                else:
                    tp = alloc_port()
                    tdir = work / "transit"
                    tdir.mkdir(exist_ok=True)
                    transit_srv = calibox_server(cb, tdir, tp, {"type": "socks5"}, "tcp")
                    cdir = work / "cb_chain_cli"
                    cdir.mkdir(exist_ok=True)
                    cb_out_chain = dict(cb_out, name="out", **{"dialer-proxy": "hop"})
                    cfg = {
                        "config": {"data-dir": str(cdir), "log-level": "warning"},
                        "dns": {"enable": False},
                        "api": {"enable": False},
                        "inbounds": [{"name": "socks", "type": "socks5", "listen": f"{HOST}:{cp}"}],
                        "outbounds": [
                            {"name": "hop", "type": "socks5", "server": HOST, "port": tp},
                            cb_out_chain,
                        ],
                        "route": ["MATCH,out"],
                    }
                    cpath = cdir / "client.yaml"
                    cpath.write_text(json.dumps(cfg))
                    cli = ProcSpec([str(cb), "-c", str(cpath)], cdir, cp, "tcp", "calibox-chain-cli")
                    with run_daemon(transit_srv):
                        execute_pair(srv, cli, cp, origins, udp=True, xudp_cone=True)

            return _run

        cases.append(Case("sing-box", nlabel, "calibox->peer", _sb_naive()))

    # =========================================================================
    # 4. Official HyNetworks/hysteria (app/v2.14.1)
    # =========================================================================
    hy = bins["hysteria"]

    for hy_mode in ("bbr", "brutal", "salamander", "pin-sha256"):
        for direction in ("calibox->peer", "peer->calibox"):
            def _hy_official(d: str = direction, hm: str = hy_mode):
                def _run(work: Path, _b: dict[str, Path], pki: dict[str, str], origins: Origins) -> None:
                    sp, cp = alloc_port(), alloc_port()
                    auth = secrets.token_hex(12)
                    obfs_pw = secrets.token_hex(10)

                    cb_quic = (
                        {"congestion": "brutal", "brutal": {"up": "64 Mbps", "down": "64 Mbps"}}
                        if hm == "brutal"
                        else {"congestion": "bbr"}
                    )
                    cb_sec = (
                        {"security": {"type": "obfs", "config": {"type": "salamander", "password": obfs_pw}}}
                        if hm == "salamander"
                        else {}
                    )
                    cb_tls_out = {"server-name": "localhost", "ca-file": pki["ca"]}
                    if hm == "pin-sha256":
                        cb_tls_out["pin-sha256"] = pki["leaf_sha256"]

                    cb_in = dict(
                        {
                            "type": "hy2",
                            "allow-udp": True,
                            "users": [{"auth": auth}],
                            "tls": {"certs": [{"cert-file": pki["fullchain"], "key-file": pki["key"]}]},
                            "quic": cb_quic,
                        },
                        **cb_sec,
                    )
                    cb_out = dict(
                        {
                            "type": "hy2",
                            "server": HOST,
                            "port": sp,
                            "password": auth,
                            "allow-udp": True,
                            "tls": cb_tls_out,
                            "quic": cb_quic,
                        },
                        **cb_sec,
                    )

                    hy_srv_cfg: dict = {
                        "tls": {"cert": pki["fullchain"], "key": pki["key"]},
                        "auth": {"type": "password", "password": auth},
                        "ignoreClientBandwidth": hm != "brutal",
                    }
                    hy_cli_cfg: dict = {
                        "auth": auth,
                        "tls": {"sni": "localhost", "ca": pki["ca"], "insecure": False},
                    }
                    if hm == "brutal":
                        hy_srv_cfg["bandwidth"] = {"up": "64 mbps", "down": "64 mbps"}
                        hy_cli_cfg["bandwidth"] = {"up": "64 mbps", "down": "64 mbps"}
                    elif hm == "salamander":
                        hy_srv_cfg["obfs"] = {"type": "salamander", "salamander": {"password": obfs_pw}}
                        hy_cli_cfg["obfs"] = {"type": "salamander", "salamander": {"password": obfs_pw}}
                    elif hm == "pin-sha256":
                        hy_cli_cfg["tls"]["pinSHA256"] = pki["leaf_sha256_colons"]

                    srv, cli = (
                        (hysteria_server(hy, work, sp, hy_srv_cfg), calibox_client(cb, work, cp, cb_out))
                        if d == "calibox->peer"
                        else (calibox_server(cb, work, sp, cb_in, "udp"), hysteria_client(hy, work, cp, sp, hy_cli_cfg))
                    )
                    execute_pair(srv, cli, cp, origins, udp=True)

                return _run

            cases.append(Case("hysteria", f"hy2-{hy_mode}", direction, _hy_official()))

    # =========================================================================
    # 5. Official shadowsocks/shadowsocks-rust (v1.25.0: ssserver + sslocal)
    # =========================================================================
    ssserver = bins["ssserver"]
    sslocal = bins["sslocal"]

    for kind, cipher, klen in [
        ("ss", "aes-128-gcm", 16),
        ("ss", "aes-256-gcm", 32),
        ("ss", "chacha20-ietf-poly1305", 32),
        ("ss2022", "2022-blake3-aes-128-gcm", 16),
        ("ss2022", "2022-blake3-aes-256-gcm", 32),
        ("ss2022", "2022-blake3-chacha20-poly1305", 32),
    ]:
        for direction in ("calibox->peer", "peer->calibox"):
            def _ss_rust(d: str = direction, kd: str = kind, cp_name: str = cipher, kl: int = klen):
                def _run(work: Path, _b: dict[str, Path], _pki: dict[str, str], origins: Origins) -> None:
                    sp, cp = alloc_port(), alloc_port()
                    pw = base64.b64encode(os.urandom(kl)).decode() if kd == "ss2022" else secrets.token_hex(16)
                    cb_in = {"type": kd, "cipher": cp_name, "password": pw, "allow-udp": True}
                    cb_out = {"type": kd, "server": HOST, "port": sp, "cipher": cp_name, "password": pw, "allow-udp": True}
                    srv, cli = (
                        (ssrust_server(ssserver, work, sp, cp_name, pw), calibox_client(cb, work, cp, cb_out))
                        if d == "calibox->peer"
                        else (calibox_server(cb, work, sp, cb_in), ssrust_client(sslocal, work, cp, sp, cp_name, pw))
                    )
                    execute_pair(srv, cli, cp, origins, udp=True)

                return _run

            cases.append(Case("shadowsocks-rust", f"{kind}-{cipher}", direction, _ss_rust()))

    # =========================================================================
    # 6. Official SUDOKU-ASCII/tsudoku (v2.0.0, commit 853aaf6ea9e3)
    # =========================================================================
    if "tsudoku" in bins:
        ts = bins["tsudoku"]
        sudoku_domain = "origin.interop.test"

        def assert_domain_tcp_and_udp(socks_port: int, origins: Origins) -> None:
            with socks5_tcp(socks_port, sudoku_domain, origins.tcp_echo_port) as conn:
                payload = os.urandom(131072)
                conn.sendall(payload)
                assert recv_exact(conn, len(payload)) == payload
            with socks5_tcp(socks_port, sudoku_domain, origins.server_first_port) as conn:
                assert recv_exact(conn, 28) == b"220-calibox-interop-banner\r\n"
                conn.sendall(b"HELO-probe")
                assert recv_exact(conn, 14) == b"ACK:HELO-probe"
            hb = sudoku_domain.encode()
            hdr = b"\x00\x00\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", origins.udp_echo_port)
            ctrl, udp, relay_addr = socks5_udp(socks_port)
            with ctrl, udp:
                token = b"MULTI:" + secrets.token_hex(8).encode()
                udp.sendto(hdr + token, relay_addr)
                replies = {
                    strip_socks5_udp_header(udp.recvfrom(4096)[0]),
                    strip_socks5_udp_header(udp.recvfrom(4096)[0]),
                }
                assert replies == {token + b":1", token + b":2"}
                large = os.urandom(2400)
                udp.sendto(hdr + large, relay_addr)
                pkt, _ = udp.recvfrom(8192)
                assert strip_socks5_udp_header(pkt) == large

        for smode, udp_mode, low_ent, use_httpht in [
            ("tcp-uot", "off", False, False),
            ("low-entropy", "off", True, False),
            ("native-udp", "on", False, False),
            ("force-quic", "force", False, False),
            ("httpht", "off", False, True),
        ]:
            for direction in ("calibox->peer", "peer->calibox"):
                def _ts_case(
                    d: str = direction,
                    um: str = udp_mode,
                    le: bool = low_ent,
                    ht: bool = use_httpht,
                ):
                    def _run(work: Path, _b: dict[str, Path], _pki: dict[str, str], origins: Origins) -> None:
                        sp, cp = alloc_port(), alloc_port()
                        srv_priv, srv_pub, _ = gen_sudoku_keys()
                        usr_priv, _, usr_cred = gen_sudoku_keys()
                        fb_addr = f"{HOST}:{origins.server_first_port}"
                        ready = "udp" if um == "force" else "tcp"

                        cb_in: dict = {
                            "type": "sudoku",
                            "private-key": srv_priv,
                            "users": [{"name": "u", "credential": usr_cred}],
                            "udp-mode": um,
                            "padding-rate": 0.1,
                            "allow-udp": True,
                        }
                        if um != "force":
                            cb_in["fallback"] = fb_addr
                        if ht:
                            cb_in["httpmask"] = {"enable": True}

                        cb_out: dict = {
                            "type": "sudoku",
                            "server": HOST,
                            "port": sp,
                            "private-key": usr_priv,
                            "server-key": srv_pub,
                            "udp-mode": um,
                            "padding-rate": 0.1,
                            "table-type": "prefer-entropy" if le else "prefer-ascii",
                            "allow-udp": True,
                        }
                        if ht:
                            cb_out["httpmask"] = {"enable": True, "tls": False, "host": f"{HOST}:{sp}"}

                        ts_in: dict = {
                            "private-key": srv_priv,
                            "users": [{"alias": "u", "key": usr_cred}],
                            "udp": um,
                            "padding-rate": 0.1,
                        }
                        if um != "force":
                            ts_in["fallback"] = fb_addr
                        if ht:
                            ts_in["httpht"] = {"enable": True}

                        ts_out: dict = {
                            "server-key": srv_pub,
                            "private-key": usr_priv,
                            "udp": um,
                            "padding-rate": 0.1,
                            "low-entropy": le,
                        }
                        if ht:
                            ts_out["httpht"] = {"enable": True, "host": f"http://{HOST}:{sp}"}

                        if d == "calibox->peer":
                            srv = tsudoku_server(ts, work, sp, ts_in, ready)
                            cli = calibox_client(cb, work, cp, cb_out, log_level="debug")
                            execute_pair(srv, cli, cp, origins, udp=True)
                        else:
                            srv = calibox_sudoku_server_with_domain_map(cb, work, sp, cb_in, sudoku_domain, ready)
                            cli = tsudoku_client(ts, work, cp, sp, ts_out)
                            execute_pair(
                                srv,
                                cli,
                                cp,
                                origins,
                                tcp=False,
                                udp=False,
                                extra_check=lambda: assert_domain_tcp_and_udp(cp, origins),
                            )

                    return _run

                cases.append(Case("tsudoku", f"sudoku-{smode}", direction, _ts_case()))

    # =========================================================================
    # 7. Official klzgrad/naiveproxy (v154.0.8037.49-5: HTTPS H2 & QUIC H3)
    # =========================================================================
    if "naive" in bins:
        nv = bins["naive"]

        for proto, cname in [("https", "naive-https-h2"), ("quic", "naive-quic-h3")]:
            def _nv_case(pr: str = proto):
                def _run(work: Path, _b: dict[str, Path], pki: dict[str, str], origins: Origins) -> None:
                    sp, cp = alloc_port(), alloc_port()
                    user = "u_" + secrets.token_hex(4)
                    pw = "p_" + secrets.token_hex(8)
                    ready_proto = "udp" if pr == "quic" else "tcp"
                    cb_in = {
                        "type": "naive",
                        "network": ["tcp", "udp"],
                        "users": [{"name": "alice", "username": user, "password": pw}],
                        "fallback": f"{HOST}:{origins.server_first_port}",
                        "tls": {"certs": [{"cert-file": pki["fullchain"], "key-file": pki["key"]}]},
                        "masquerade": {
                            "type": "string",
                            "status-code": 200,
                            "headers": {"X-Masq": "ok"},
                            "content": "hello browser",
                        },
                    }
                    srv = calibox_server(cb, work, sp, cb_in, ready_proto)
                    cli = naive_client(nv, work, cp, sp, pr, user, pw, pki["ca"], concurrency=2)

                    def _check_probe_resistance() -> None:
                        if pr != "https":
                            return
                        ctx = ssl.create_default_context(cafile=pki["ca"])
                        ctx.set_alpn_protocols(["http/1.1"])
                        with socket.create_connection((HOST, sp), timeout=5) as raw:
                            with ctx.wrap_socket(raw, server_hostname="localhost") as tls_s:
                                tls_s.sendall(
                                    b"CONNECT 127.0.0.1:80 HTTP/1.1\r\n"
                                    b"Host: 127.0.0.1:80\r\n"
                                    b"Proxy-Authorization: Basic YmFkOmNyZWQ=\r\n\r\n"
                                )
                                resp = tls_s.recv(4096)
                                assert resp.startswith(b"HTTP/1.1 405 "), f"bad decoy: {resp!r}"
                                assert b"407" not in resp and b"proxy-authenticate" not in resp.lower()
                        with socket.create_connection((HOST, sp), timeout=5) as raw:
                            with ctx.wrap_socket(raw, server_hostname="localhost") as tls_s:
                                tls_s.sendall(b"\x16\x03\x01binary-non-http")
                                assert recv_exact(tls_s, 28) == b"220-calibox-interop-banner\r\n"

                    execute_pair(srv, cli, cp, origins, udp=False, extra_check=_check_probe_resistance)

                return _run

            cases.append(Case("naiveproxy", cname, "peer->calibox", _nv_case()))

    return cases


def resolve_bins(calibox_arg: Path | None, bin_dir_arg: Path | None, peer: str = "all") -> dict[str, Path]:
    if calibox_arg is not None:
        calibox = calibox_arg
    else:
        target_dir = Path(os.environ.get("CARGO_TARGET_DIR", "target"))
        calibox = target_dir / "debug" / "calibox-core"
    calibox = calibox.resolve(strict=True)

    if bin_dir_arg is not None:
        bdir = bin_dir_arg
    elif os.environ.get("INTEROP_BIN_DIR"):
        bdir = Path(os.environ["INTEROP_BIN_DIR"])
    else:
        bdir = Path(os.environ.get("HOME", "/tmp")) / ".cache" / "calibox-interop" / "v1" / "bin"

    bins = {"calibox": calibox}
    optional_unless = {"tsudoku": ("all", "tsudoku"), "naive": ("all", "naiveproxy")}
    for name in ("xray", "mihomo", "sing-box", "hysteria", "ssserver", "sslocal", "tsudoku", "naive"):
        candidate = bdir / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            bins[name] = candidate.resolve()
        else:
            found = shutil.which(name)
            if found:
                bins[name] = Path(found).resolve()
            elif name not in optional_unless or peer in optional_unless[name]:
                raise FileNotFoundError(
                    f"missing external binary '{name}' in {bdir} (run tests/interop/fetch_external_bins.sh first)"
                )
    return bins


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--calibox", type=Path, help="Path to calibox-core binary")
    ap.add_argument("--bin-dir", type=Path, help="Directory holding external official binaries")
    ap.add_argument(
        "--peer",
        choices=("all", "xray", "mihomo", "sing-box", "hysteria", "shadowsocks-rust", "tsudoku", "naiveproxy"),
        default="all",
        help="Filter by external implementation",
    )
    ap.add_argument("--filter", default="", help="Substring filter on '<peer>/<name>/<direction>'")
    ap.add_argument("--jobs", type=int, default=4, help="Parallel worker threads across isolated cases")
    ap.add_argument("--summary-file", type=Path, help="Append Markdown summary row to file (e.g. GITHUB_STEP_SUMMARY)")
    ap.add_argument("--list", action="store_true", help="List matched test cases and exit")
    args = ap.parse_args()

    bins = resolve_bins(args.calibox, args.bin_dir, args.peer)
    all_cases = build_cases(bins)
    selected = [
        c
        for c in all_cases
        if (args.peer == "all" or c.peer == args.peer)
        and (not args.filter or args.filter in f"{c.peer}/{c.name}/{c.direction}")
    ]
    if not selected:
        print("no test cases matched filter", file=sys.stderr)
        return 1

    if args.list:
        for c in selected:
            print(f"{c.peer}/{c.name} [{c.direction}]")
        print(f"Total: {len(selected)} cases")
        return 0

    t_start = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="calibox-interop-pki-") as pki_dir:
        pki = build_pki(Path(pki_dir))
        origins = Origins(pki)
        failures: list[tuple[Case, str]] = []
        print_lock = threading.Lock()

        def run_one(case: Case) -> tuple[Case, float, str | None]:
            t0 = time.perf_counter()
            last_err: str | None = None
            for attempt in range(3):
                with tempfile.TemporaryDirectory(prefix=f"interop-{case.peer}-") as td:
                    try:
                        case.run(Path(td), bins, pki, origins)
                        return case, time.perf_counter() - t0, None
                    except Exception as exc:
                        last_err = str(exc)
                        if (
                            "Address already in use" in last_err
                            or "os error 98" in last_err
                        ) and attempt < 2:
                            continue
                        return case, time.perf_counter() - t0, last_err
            return case, time.perf_counter() - t0, last_err

        try:
            with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
                futs = [pool.submit(run_one, c) for c in selected]
                for fut in as_completed(futs):
                    case, dt, err = fut.result()
                    tag = f"{case.peer:16s} | {case.name:34s} | {case.direction:13s}"
                    with print_lock:
                        if err is None:
                            print(f"[PASS] {tag} ({dt:.2f}s)", flush=True)
                        else:
                            print(f"[FAIL] {tag} ({dt:.2f}s)\n{err}\n", file=sys.stderr, flush=True)
                            failures.append((case, err))
        finally:
            origins.close()

    elapsed = time.perf_counter() - t_start
    passed = len(selected) - len(failures)
    print(
        f"\nInterop summary: {passed}/{len(selected)} passed, {len(failures)} failed in {elapsed:.2f}s",
        flush=True,
    )
    if args.summary_file is not None:
        c2p = sum(1 for c in selected if c.direction == "calibox->peer")
        p2c = sum(1 for c in selected if c.direction == "peer->calibox")
        peer_label = args.peer if args.peer != "all" else "all (5 cores)"
        status_cell = f"{passed}/{len(selected)} PASS" if not failures else f"{len(failures)} FAIL ({passed}/{len(selected)})"
        with args.summary_file.open("a", encoding="utf-8") as sf:
            sf.write(f"| `{peer_label}` | `{c2p}` `calibox->peer` / `{p2c}` `peer->calibox` | {status_cell} | {elapsed:.1f}s |\n")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
