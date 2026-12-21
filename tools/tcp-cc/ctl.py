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


def load(dump=None):
    if dump:
        text = open(dump).read()
    else:
        text = subprocess.run([BPFTOOL, "-j", "map", "dump", "pinned", PIN],
                              check=True, capture_output=True, text=True).stdout
    entry = json.loads(text)[0]
    if len(entry["value"]) != SIZE * len(NAMES):
        sys.exit(f"unexpected .data size {len(entry['value'])}, rebuild ctl.py with cc.bpf.c")
    return entry["formatted"]["value"][".data"][0]["cbcc_profiles"]


def show(p, name):
    print(f"[{name}]")
    for f in FIELDS:
        v = p[f]
        print(f"  {f} = {v / 256:.3f}" if f in RATIO else f"  {f} = {v}")


def parse(f, text):
    if f not in FIELDS:
        sys.exit(f"unknown key {f}, see: ctl.py show")
    v = round(float(text) * 256) if f in RATIO else int(text, 0)
    if not 0 <= v < 1 << 32:
        sys.exit(f"{f} out of range")
    if f in RATIO and f not in ("extra_acked_gain",) and v == 0:
        sys.exit(f"{f} must be positive")
    if f in ("full_bw_cnt",) and not 1 <= v <= 255:
        sys.exit("full_bw_cnt must be 1..255")
    if f in ("loss_thresh_pct", "startup_loss_pct") and v > 100:
        sys.exit(f"{f} must be 0..100")
    if f in ("warm_pacing_pct", "warm_bdp_pct") and v > 1000:
        sys.exit(f"{f} must be 0..1000")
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
        k, _, v = kv.partition("=")
        profiles[idx][k] = parse(k, v)
    raw = b"".join(
        struct.pack(f"<{len(FIELDS) + 3}I", *[p[f] for f in FIELDS], 0, 0, 0) for p in profiles)
    cmd = [BPFTOOL, "map", "update", "pinned", PIN, "key", "hex", "00", "00", "00", "00",
           "value", "hex", *[f"{b:02x}" for b in raw]]
    if dump:
        print(" ".join(cmd))
        return
    subprocess.run(cmd, check=True)
    show(profiles[idx], argv[2])


if __name__ == "__main__":
    main(sys.argv)
