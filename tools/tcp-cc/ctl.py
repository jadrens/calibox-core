#!/usr/bin/env python3
"""Show or tune the cb_bbr profiles at runtime.

  ctl.py show [standard|conservative|aggressive|insane]
  ctl.py set PROFILE key=value [key=value ...]

Gains (keys ending in _gain, full_bw_thresh) take ratios such as 2.885 and are
stored as x/256. loss_thresh_pct takes an integer percentage. warm_cwnd_cap
is in packets, with 0 removing the profile cap on send history. Warm-start
settings apply at initialization. Changes are lost on unload. Needs root and bpftool.
"""
import json
import math
import os
import struct
import subprocess
import sys

PIN = os.environ.get("PIN", "/sys/fs/bpf/calibox-tcp-cc") + "/profiles"
BPFTOOL = os.environ.get("BPFTOOL", "bpftool")
NAMES = ["standard", "conservative", "aggressive", "insane"]
# Order of struct cbcc_profile in cbcc.h, followed by 3 reserved u32.
FIELDS = [
    "startup_pacing_gain", "startup_cwnd_gain", "drain_gain", "cwnd_gain",
    "probe_up_gain", "probe_down_gain", "full_bw_thresh", "full_bw_cnt",
    "startup_loss_pct", "min_rtt_win_ms", "probe_rtt_ms", "extra_acked_gain",
    "loss_thresh_pct", "cwnd_min_target", "warm_default", "warm_cwnd_cap",
    "warm_rx_cwnd_cap", "warm_pacing_pct", "warm_bdp_pct", "warm_rounds",
    "downgrade_pct",
]
RATIO = {f for f in FIELDS if f.endswith("_gain") or f == "full_bw_thresh"}
SIZE = (len(FIELDS) + 3) * 4

# Bounds matching CBCC_FIELDS / valid_overrides() in tuning.bpf.h, plus warm_default.
U32_MAX = (1 << 32) - 1
BOUNDS = {
    "startup_pacing_gain": (1, 4096),
    "startup_cwnd_gain": (1, 4096),
    "drain_gain": (1, 4096),
    "cwnd_gain": (1, 4096),
    "probe_up_gain": (1, 4096),
    "probe_down_gain": (1, 4096),
    "full_bw_thresh": (1, 4096),
    "full_bw_cnt": (1, 255),
    "startup_loss_pct": (0, 100),
    "min_rtt_win_ms": (1, 3600000),
    "probe_rtt_ms": (0, 60000),
    "extra_acked_gain": (0, 4096),
    "loss_thresh_pct": (0, 100),
    "cwnd_min_target": (1, 65535),
    "warm_default": (0, 1),
    "warm_cwnd_cap": (0, U32_MAX),
    "warm_rx_cwnd_cap": (0, U32_MAX),
    "warm_pacing_pct": (0, 1000),
    "warm_bdp_pct": (0, 1000),
    "warm_rounds": (0, 255),
    "downgrade_pct": (0, 100),
}


def _is_u32(val):
    return isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= U32_MAX


def _decode_raw_bytes(raw_list):
    out = bytearray()
    for item in raw_list:
        if isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= 255:
            out.append(item)
        elif isinstance(item, str):
            byte = int(item, 16)
            if not (0 <= byte <= 255):
                raise ValueError("byte out of range")
            out.append(byte)
        else:
            raise ValueError("invalid raw byte")
    return bytes(out)


def load(dump=None):
    if dump:
        try:
            with open(dump, encoding="utf-8") as fh:
                text = fh.read()
        except OSError as exc:
            sys.exit(f"failed to read dump {dump}: {exc}")
    else:
        try:
            text = subprocess.run(
                [BPFTOOL, "-j", "map", "dump", "pinned", PIN],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        except (OSError, subprocess.CalledProcessError) as exc:
            sys.exit(f"failed to dump pinned map {PIN}: {exc}")

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        sys.exit(f"malformed bpftool JSON: {exc}")

    if not isinstance(parsed, list) or not parsed or not isinstance(parsed[0], dict):
        sys.exit("malformed bpftool JSON: expected non-empty list of map entries")

    entry = parsed[0]
    raw_value = entry.get("value")
    if not isinstance(raw_value, list):
        sys.exit("malformed bpftool JSON: missing byte list in entry['value']")
    if len(raw_value) != SIZE * len(NAMES):
        sys.exit(f"unexpected .data size {len(raw_value)}, rebuild ctl.py with cc.bpf.c")

    try:
        profiles = entry["formatted"]["value"][".data"][0]["cbcc_profiles"]
    except (KeyError, IndexError, TypeError):
        sys.exit("malformed bpftool JSON: missing formatted cbcc_profiles")

    if not isinstance(profiles, list) or len(profiles) != len(NAMES):
        sys.exit("malformed bpftool JSON: unexpected cbcc_profiles length")

    raw_bytes = None
    normalized = []
    for idx, p in enumerate(profiles):
        if not isinstance(p, dict):
            sys.exit(f"malformed bpftool JSON: profile {NAMES[idx]} is not an object")
        out = {}
        for f in FIELDS:
            if f not in p or not _is_u32(p[f]):
                sys.exit(f"malformed bpftool JSON: invalid or missing field {f} in {NAMES[idx]}")
            out[f] = p[f]
        if "reserved" in p:
            res = p["reserved"]
            if not isinstance(res, list) or len(res) != 3 or not all(_is_u32(x) for x in res):
                sys.exit(f"malformed bpftool JSON: invalid reserved field in {NAMES[idx]}")
            out["reserved"] = list(res)
        else:
            if raw_bytes is None:
                try:
                    raw_bytes = _decode_raw_bytes(raw_value)
                except ValueError as exc:
                    sys.exit(f"malformed bpftool JSON: invalid raw value bytes: {exc}")
            off = idx * SIZE + len(FIELDS) * 4
            out["reserved"] = list(struct.unpack_from("<3I", raw_bytes, off))
        normalized.append(out)
    return normalized


def show(p, name):
    print(f"[{name}]")
    for f in FIELDS:
        v = p[f]
        print(f"  {f} = {v / 256:.3f}" if f in RATIO else f"  {f} = {v}")


def parse(f, text):
    if f not in FIELDS:
        sys.exit(f"unknown key {f}, see: ctl.py show")
    if f in RATIO:
        try:
            ratio = float(text)
        except ValueError:
            sys.exit(f"invalid number for {f}: {text!r}")
        if not math.isfinite(ratio):
            sys.exit(f"{f} must be a finite number")
        v = round(ratio * 256)
    else:
        try:
            v = int(text, 0)
        except ValueError:
            sys.exit(f"invalid integer for {f}: {text!r}")
    lo, hi = BOUNDS[f]
    if not (lo <= v <= hi):
        if f in RATIO:
            sys.exit(f"{f} out of range ({lo / 256:.4g}..{hi / 256:.4g})")
        sys.exit(f"{f} out of range ({lo}..{hi})")
    return v


def main(argv):
    dump = os.environ.get("CTL_DUMP")  # testing: read a saved dump, print the command
    if len(argv) < 2 or argv[1] not in ("show", "set"):
        sys.exit(__doc__)
    profiles = load(dump)
    if argv[1] == "show":
        for i, name in enumerate(NAMES):
            if len(argv) < 3 or argv[2] == name:
                show(profiles[i], name)
        return
    if len(argv) < 4 or argv[2] not in NAMES:
        sys.exit(__doc__)
    idx = NAMES.index(argv[2])
    for kv in argv[3:]:
        if "=" not in kv:
            sys.exit(f"expected key=value, got {kv!r}")
        k, _, v = kv.partition("=")
        profiles[idx][k] = parse(k, v)
    raw = b"".join(
        struct.pack(
            f"<{len(FIELDS) + 3}I",
            *[p[f] for f in FIELDS],
            *p["reserved"],
        )
        for p in profiles
    )
    cmd = [BPFTOOL, "map", "update", "pinned", PIN, "key", "hex", "00", "00", "00", "00",
           "value", "hex", *[f"{b:02x}" for b in raw]]
    if dump:
        print(" ".join(cmd))
        return
    subprocess.run(cmd, check=True)
    show(profiles[idx], argv[2])


if __name__ == "__main__":
    main(sys.argv)
