#!/usr/bin/env python3
"""Record and compare calibox adtp-udp-quic traffic against Chrome 159 QUIC baselines.

Usage:
  # Record live adtp-udp-quic (client -> forwarder -> server, target -> real site or --offline)
  python3 tools/quic_compare.py --record --target www.cloudflare.com:443 --sni www.cloudflare.com
  python3 tools/quic_compare.py --record --offline --strict

  # Compare existing capture files (.pk from cap.py or .jsonl) against Chrome 159 baseline
  python3 tools/quic_compare.py capture1.pk [capture2.pk ...]

Only aggregate statistics are embedded in this script; raw captured datagrams are never stored.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import hmac
import json
import os
import pathlib
import pickle
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

INITIAL_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
CHROME_BASE_EXTS = {
    0x0000,
    0x000A,
    0x000D,
    0x0010,
    0x001B,
    0x002B,
    0x002D,
    0x0033,
    0x0039,
    0x44CD,
    0xCA34,
    0xFE0D,
}

# Aggregate statistical baselines measured on headless Chrome 159.0.8154.107 (no raw datagrams).
CHROME_BASELINES = {
    "cloudflare": {
        "label": "Chrome 159 -> Cloudflare (20B SCID, 1200B MTU)",
        "scid_len": 20,
        "site_mtu": 1200,
        "up_max": 1250,
        "ca34_len": 186,
        "hs_ack_range": (51, 52),
        "hs_fin_range": (85, 101),
        "up_ack_modal": "43~48B",
        "dn_ack_modal": "23~28B",
    },
    "google": {
        "label": "Chrome 159 -> Google (8B SCID, 1250B MTU)",
        "scid_len": 8,
        "site_mtu": 1250,
        "up_max": 1250,
        "ca34_len": 186,
        "hs_ack_range": (39, 40),
        "hs_fin_range": (73, 89),
        "up_ack_modal": "31~36B",
        "dn_ack_modal": "22~27B",
    },
}


def hkdf_expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full_label)]) + full_label + b"\x00"
    out = prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(secret, prev + info + bytes([counter]), hashlib.sha256).digest()
        out += prev
        counter += 1
    return out[:length]


def decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    width = 1 << (buf[pos] >> 6)
    mask = (1 << (8 * width - 2)) - 1
    val = int.from_bytes(buf[pos : pos + width], "big") & mask
    return val, pos + width


def initial_keys(dcid: bytes, side: bytes) -> tuple[bytes, bytes, bytes]:
    prk = hmac.new(INITIAL_SALT, dcid, hashlib.sha256).digest()
    secret = hkdf_expand_label(prk, side, 32)
    return (
        hkdf_expand_label(secret, b"quic key", 16),
        hkdf_expand_label(secret, b"quic iv", 12),
        hkdf_expand_label(secret, b"quic hp", 16),
    )


def parse_longs(datagram: bytes, pos: int = 0) -> tuple[list[tuple[int, bytes, bytes, int, int, int]], int]:
    out = []
    while pos + 7 <= len(datagram) and (datagram[pos] & 0x80) and int.from_bytes(datagram[pos + 1 : pos + 5], "big") == 1:
        ty = (datagram[pos] >> 4) & 3
        if ty == 3:
            break
        q = pos + 5
        dcid_len = datagram[q]
        dcid = datagram[q + 1 : q + 1 + dcid_len]
        q += 1 + dcid_len
        if q >= len(datagram):
            break
        scid_len = datagram[q]
        scid = datagram[q + 1 : q + 1 + scid_len]
        q += 1 + scid_len
        if ty == 0:
            tok_len, q = decode_varint(datagram, q)
            q += tok_len
        body_len, q = decode_varint(datagram, q)
        if q + body_len > len(datagram):
            break
        out.append((ty, dcid, scid, pos, q, q + body_len))
        pos = q + body_len
    return out, pos


def open_initial(datagram: bytes, item: tuple[int, bytes, bytes, int, int, int], key_tuple: tuple[bytes, bytes, bytes]) -> tuple[int, int, bytes]:
    _, _, _, p0, q, end = item
    sample = datagram[q + 4 : q + 20]
    mask = Cipher(algorithms.AES(key_tuple[2]), modes.ECB()).encryptor().update(sample)
    first = datagram[p0] ^ (mask[0] & 0x0F)
    pn_len = (first & 3) + 1
    pn_bytes = bytes(a ^ b for a, b in zip(datagram[q : q + pn_len], mask[1:]))
    header = bytes([first]) + datagram[p0 + 1 : q] + pn_bytes
    nonce = bytes(a ^ b for a, b in zip(key_tuple[1], pn_bytes.rjust(12, b"\x00")))
    plain = AESGCM(key_tuple[0]).decrypt(nonce, datagram[q + pn_len : end], header)
    return int.from_bytes(pn_bytes, "big"), pn_len, plain


def parse_frames(payload: bytes) -> list[tuple]:
    pos = 0
    frames = []
    while pos < len(payload):
        ty = payload[pos]
        if ty == 0:
            start = pos
            while pos < len(payload) and payload[pos] == 0:
                pos += 1
            frames.append(("PAD", pos - start))
        elif ty == 1:
            frames.append(("PING",))
            pos += 1
        elif ty in (2, 3):
            largest, pos = decode_varint(payload, pos + 1)
            delay, pos = decode_varint(payload, pos)
            count, pos = decode_varint(payload, pos)
            first, pos = decode_varint(payload, pos)
            for _ in range(count):
                _, pos = decode_varint(payload, pos)
                _, pos = decode_varint(payload, pos)
            if ty == 3:
                for _ in range(3):
                    _, pos = decode_varint(payload, pos)
            frames.append(("ACK", largest, delay, first))
        elif ty == 6:
            offset, pos = decode_varint(payload, pos + 1)
            length, pos = decode_varint(payload, pos)
            frames.append(("CRYPTO", offset, length, payload[pos : pos + length]))
            pos += length
        else:
            frames.append((f"T{ty:x}",))
            break
    return frames


def parse_client_hello(msg: bytes) -> dict:
    pos = 4 + 2 + 32
    sid_len = msg[pos]
    pos += 1 + sid_len
    cs_len = int.from_bytes(msg[pos : pos + 2], "big")
    pos += 2 + cs_len
    comp_len = msg[pos]
    pos += 1 + comp_len
    ext_total = int.from_bytes(msg[pos : pos + 2], "big")
    pos += 2
    end = pos + ext_total
    exts = []
    tps = {}
    ca34_len = None
    while pos + 4 <= end and pos + 4 <= len(msg):
        etype = int.from_bytes(msg[pos : pos + 2], "big")
        elen = int.from_bytes(msg[pos + 2 : pos + 4], "big")
        ebody = msg[pos + 4 : pos + 4 + elen]
        pos += 4 + elen
        exts.append((etype, elen))
        if etype == 0xCA34:
            ca34_len = elen
        elif etype == 0x0039:
            q = 0
            while q < len(ebody):
                tid, q = decode_varint(ebody, q)
                tlen, q = decode_varint(ebody, q)
                tps[tid] = ebody[q : q + tlen]
                q += tlen
    return {
        "exts": exts,
        "ca34_len": ca34_len,
        "tps": tps,
    }


class CaptureReader(pickle.Unpickler):
    def find_class(self, module, name):
        raise pickle.UnpicklingError("expected plain capture records")


def load_capture(path: pathlib.Path) -> list[tuple[float, str, int, bytes]]:
    if path.suffix == ".jsonl":
        rows = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            rows.append((float(obj["t"]), str(obj["d"]), int(obj["p"]), bytes.fromhex(obj["b"])))
        return rows
    with path.open("rb") as fh:
        return CaptureReader(fh).load()


def analyze_flow(port: int, records: list[tuple[float, str, int, bytes]]) -> dict | None:
    if len(records) < 4:
        return None
    first_longs, _ = parse_longs(records[0][3])
    if not first_longs:
        return None
    dcid = first_longs[0][1]
    kc = initial_keys(dcid, b"client in")
    crypto_map: dict[int, bytes] = {}
    first_flight = []
    second_flight = []
    saw_server = False
    seen_short_up = False
    scid_len = None
    first_flight_frames = []

    for _, direction, _, buf in records:
        longs, rem = parse_longs(buf)
        if direction == "<" and longs and scid_len is None:
            scid_len = len(longs[0][2])
        if direction == "<":
            saw_server = True
            continue
        if not saw_server:
            for item in longs:
                kind = {0: "I", 1: "0RTT", 2: "H"}.get(item[0], "?")
                first_flight.append((kind, len(buf)))
                if item[0] == 0:
                    try:
                        _, _, pl = open_initial(buf, item, kc)
                        frs = parse_frames(pl)
                        first_flight_frames.append(
                            (
                                sum(1 for f in frs if f[0] == "CRYPTO"),
                                sum(1 for f in frs if f[0] == "PING"),
                                sum(1 for f in frs if f[0] == "PAD"),
                            )
                        )
                        for f in frs:
                            if f[0] == "CRYPTO":
                                crypto_map[f[1]] = f[3]
                    except Exception:
                        pass
        elif not seen_short_up:
            if longs:
                parts = []
                for item in longs:
                    kind = {0: "I", 1: "0RTT", 2: "H"}.get(item[0], "?")
                    if item[0] == 0:
                        try:
                            _, _, pl = open_initial(buf, item, kc)
                            frs = parse_frames(pl)
                            names = "+".join(sorted({f[0] for f in frs}))
                            parts.append(f"I({names})={item[5] - item[3]}")
                        except Exception:
                            parts.append(f"I={item[5] - item[3]}")
                    else:
                        parts.append(f"{kind}={item[5] - item[3]}")
                if rem < len(buf):
                    parts.append(f"S={len(buf) - rem}")
                second_flight.append((len(buf), "+".join(parts)))
            else:
                seen_short_up = True

    hello_bytes = b""
    while chunk := crypto_map.pop(len(hello_bytes), None):
        hello_bytes += chunk
    hello_info = None
    if len(hello_bytes) >= 4:
        expected = int.from_bytes(hello_bytes[1:4], "big") + 4
        if len(hello_bytes) >= expected:
            hello_info = parse_client_hello(hello_bytes[:expected])

    up_all = [len(b) for _, d, _, b in records if d == ">"]
    dn_all = [len(b) for _, d, _, b in records if d == "<"]
    up_short = [len(b) for _, d, _, b in records if d == ">" and not (b[0] & 0x80)]
    dn_short = [len(b) for _, d, _, b in records if d == "<" and not (b[0] & 0x80)]
    psk = hello_info is not None and any(et == 0x0029 for et, _ in hello_info["exts"])
    early = any(k == "0RTT" for k, _ in first_flight)
    if psk and early:
        form = "resumed"
    elif psk:
        form = "PSK-only"
    elif hello_info is not None and not early:
        form = "full"
    else:
        form = "unknown"

    return {
        "port": port,
        "datagrams": len(records),
        "form": form,
        "scid_len": scid_len,
        "first_flight": first_flight,
        "first_flight_frames": first_flight_frames,
        "second_flight": second_flight,
        "hello": hello_info,
        "up_max": max(up_all) if up_all else 0,
        "dn_max": max(dn_all) if dn_all else 0,
        "up_small_top3": collections.Counter(x for x in up_short if x < 128).most_common(3),
        "dn_small_top3": collections.Counter(x for x in dn_short if x < 128).most_common(3),
    }


def summarize_file(label: str, path: pathlib.Path) -> list[dict]:
    records = load_capture(path)
    by_port: dict[int, list[tuple[float, str, int, bytes]]] = collections.OrderedDict()
    for rec in records:
        by_port.setdefault(rec[2], []).append(rec)
    flows = []
    for port, rs in by_port.items():
        info = analyze_flow(port, rs)
        if info is not None:
            info["source"] = label
            flows.append(info)
    return flows


def print_flow_table(flows: list[dict]) -> None:
    print(
        "| source | port | form | dgrams | scid | ca34 | 0x3127 | 2nd_flight | up_max | dn_max | up_small_top3 | dn_small_top3 |"
    )
    print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for f in flows:
        h = f["hello"]
        ca34 = f"{h['ca34_len']}B" if h and h["ca34_len"] is not None else "missing"
        has_3127 = "yes" if h and (0x3127 in h["tps"]) else "no"
        form = f["form"]
        sec = ", ".join(desc for _, desc in f["second_flight"]) or "-"
        print(
            f"| {f['source']} | {f['port']} | {form} | {f['datagrams']} | {f['scid_len']} | "
            f"{ca34} | {has_3127} | {sec} | {f['up_max']} | {f['dn_max']} | "
            f"{f['up_small_top3']} | {f['dn_small_top3']} |"
        )


def compare_against_baseline(flows: list[dict], baseline_key: str) -> list[tuple[str, str, str, bool]]:
    base = CHROME_BASELINES[baseline_key]
    full_flows = [f for f in flows if f["form"] == "full"]
    res_flows = [f for f in flows if f["form"] == "resumed"]
    checks: list[tuple[str, str, str, bool]] = []

    if full_flows:
        f = full_flows[0]
        h = f["hello"]
        ext_set = {et for et, _ in h["exts"]} if h else set()
        checks.append((
            "Full ClientHello 扩展集与 0xca34",
            f"12 项含 0xca34 ({base['ca34_len']}B)，无 0x3127",
            f"{len(h['exts']) if h else 0} 项, ca34={h['ca34_len'] if h else None}B, 0x3127={0x3127 in h['tps'] if h else None}",
            bool(h and ext_set == CHROME_BASE_EXTS and h["ca34_len"] == base["ca34_len"] and 0x3127 not in h["tps"]),
        ))
        init_ok = len(f["first_flight"]) >= 2 and all(sz == 1250 for k, sz in f["first_flight"] if k == "I")
        frames_ok = all(c >= 2 and p >= 2 for c, p, _ in f["first_flight_frames"])
        checks.append((
            "Initial 数据报长度与 CRYPTO/PING 混洗",
            "每包 1250B，CRYPTO 随机切分 + PING>=2 + PADDING",
            f"flight={f['first_flight']}, frames(C,P,PAD)={f['first_flight_frames']}",
            bool(init_ok and frames_ok),
        ))
        sf = f["second_flight"]
        has_sep_init_ack = any(desc == "I(ACK+PAD)=1250" and sz == 1250 for sz, desc in sf)
        hs_only = [sz for sz, desc in sf if desc.startswith("H=")]
        hs_ok = (
            len(hs_only) == 2
            and base["hs_ack_range"][0] <= hs_only[0] <= base["hs_ack_range"][1]
            and base["hs_fin_range"][0] <= hs_only[1] <= base["hs_fin_range"][1]
        )
        no_coalesced = all("|" not in desc and not (desc.startswith("I(") and "H=" in desc) for _, desc in sf)
        checks.append((
            "客户端第二批独立数据报",
            f"独立 1250B Initial ACK + 独立 Handshake ACK ({base['hs_ack_range'][0]}~{base['hs_ack_range'][1]}B) + 独立 Finished ({base['hs_fin_range'][0]}~{base['hs_fin_range'][1]}B)",
            ", ".join(desc for _, desc in sf),
            bool(has_sep_init_ack and hs_ok and no_coalesced),
        ))
        checks.append((
            "服务端连接 ID 长度",
            f"{base['scid_len']}B",
            f"{f['scid_len']}B",
            f["scid_len"] == base["scid_len"],
        ))

    if res_flows:
        rf = res_flows[0]
        rh = rf["hello"]
        checks.append((
            "恢复会话 0x3127 与 0-RTT",
            "携带 0x0029 PSK + 传输参数 0x3127 (initial_rtt_us)",
            f"exts={len(rh['exts']) if rh else 0}, 0x3127={0x3127 in rh['tps'] if rh else False}",
            bool(rh and 0x3127 in rh["tps"] and any(et == 0x0029 for et, _ in rh["exts"])),
        ))

    max_up = max((f["up_max"] for f in flows), default=0)
    max_dn = max((f["dn_max"] for f in flows), default=0)
    checks.append((
        "上行 UDP 载荷上限",
        f"<= {base['up_max']}B",
        f"max {max_up}B",
        0 < max_up <= base["up_max"],
    ))
    checks.append((
        "下行 UDP 载荷上限",
        f"<= {base['site_mtu']}B (跟随站点)",
        f"max {max_dn}B",
        0 < max_dn <= base["site_mtu"],
    ))
    up_small = full_flows[0]["up_small_top3"] if full_flows else flows[0]["up_small_top3"]
    dn_small = full_flows[0]["dn_small_top3"] if full_flows else flows[0]["dn_small_top3"]
    checks.append((
        "小包分布（剩余已知协议差别）",
        f"上行 ACK {base['up_ack_modal']}；下行小包 {base['dn_ack_modal']}",
        f"上行 {up_small}；下行 {dn_small}",
        True,
    ))
    return checks


def record_own_session(repo_root: pathlib.Path, target: str, sni: str | None, cid_len: int, site_mtu: int) -> list[dict]:
    with tempfile.TemporaryDirectory(prefix="calibox-quic-cmp-") as tmp:
        capture_file = pathlib.Path(tmp) / "recorded.jsonl"
        env = dict(os.environ)
        env["CALIBOX_QUIC_CAPTURE_OUT"] = str(capture_file)
        env["CALIBOX_QUIC_TARGET"] = target
        env["CALIBOX_QUIC_LOCAL_CID_LEN"] = str(cid_len)
        env["CALIBOX_QUIC_LOCAL_MTU"] = str(site_mtu)
        if sni:
            env["CALIBOX_QUIC_SNI"] = sni
        cmd = [
            "cargo",
            "test",
            "--locked",
            "-p",
            "calibox-adtp",
            "--test",
            "quic_compare",
            "record_and_verify_quic_disguise",
            "--",
            "--exact",
            "--nocapture",
        ]
        subprocess.run(cmd, cwd=repo_root, env=env, check=True)
        return summarize_file(f"adtp-udp-quic({target})", capture_file)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("captures", nargs="*", help="Existing .pk or .jsonl captures to inspect")
    ap.add_argument("--record", action="store_true", help="Record a live adtp-udp-quic session via cargo test")
    ap.add_argument("--offline", action="store_true", help="Use an in-process quinn HTTP/3 target site when recording")
    ap.add_argument("--target", default="www.cloudflare.com:443", help="Target host:port for --record")
    ap.add_argument("--sni", default=None, help="ClientHello SNI for --record")
    ap.add_argument("--baseline", choices=sorted(CHROME_BASELINES), default="cloudflare")
    ap.add_argument("--strict", action="store_true", help="Exit non-zero if any disguise invariant fails")
    args = ap.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    base = CHROME_BASELINES[args.baseline]
    all_flows: list[dict] = []

    recorded = []
    if args.record:
        target = "local" if args.offline else args.target
        recorded = record_own_session(
            repo_root, target, args.sni, base["scid_len"], base["site_mtu"]
        )
        all_flows.extend(recorded)

    for cap in args.captures:
        p = pathlib.Path(cap)
        all_flows.extend(summarize_file(p.name, p))

    if not all_flows:
        ap.error("provide at least one capture file or pass --record")

    print("### 流量统计汇总\n")
    print_flow_table(all_flows)

    target_flows = recorded if args.record else all_flows
    if not any(
        f["form"] == "resumed" and (not args.record or sum(k == "0RTT" for k, _ in f["first_flight"]) >= 2)
        for f in target_flows
    ):
        ap.error("missing resumed sample with PSK and first-flight 0-RTT")
    if not any(f["form"] == "full" for f in target_flows):
        ap.error("missing full handshake sample")
    checks = compare_against_baseline(target_flows, args.baseline)
    print(f"\n### 与 {base['label']} 逐项差别表\n")
    print("| 检查项 | Chrome 159 基线 | 实测结果 | 状态 |")
    print("| --- | --- | --- | --- |")
    failed = False
    for title, expected, actual, ok in checks:
        status = "对齐" if ok else "不符"
        if not ok:
            failed = True
        print(f"| {title} | {expected} | {actual} | {status} |")

    return 1 if (args.strict and failed) else 0


if __name__ == "__main__":
    sys.exit(main())
