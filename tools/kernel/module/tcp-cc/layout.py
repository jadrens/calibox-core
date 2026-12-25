#!/usr/bin/env python3
"""Compare struct layouts used by the module with the phone's kernel BTF.

layout.py UNSTRIPPED_MODULE.ko VMLINUX_BTF LLVM_DWARFDUMP
VMLINUX_BTF is a copy of /sys/kernel/btf/vmlinux."""
import json
import re
import subprocess
import sys

NAMES = """sock sock_common tcp_sock inet_sock inet_connection_sock request_sock_queue
tcp_congestion_ops rate_sample minmax minmax_sample module""".split()


def run(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


btf = {}
for t in json.loads(run("bpftool", "-j", "btf", "dump", "file", sys.argv[2], "format", "raw"))["types"]:
    if t["kind"] == "STRUCT" and t["name"] in NAMES:
        btf[t["name"]] = (t["size"], [(m["name"], m["bits_offset"]) for m in t["members"]])

dwarf, cur, depth, member = {}, None, 0, None
for line in run(sys.argv[3], "--debug-info", sys.argv[1]).splitlines():
    m = re.match(r"0x[0-9a-f]+:( *)(DW_TAG_\w+|NULL)", line)
    if m:
        ind, tag = len(m[1]), m[2]
        member = None
        if cur is not None and ind <= depth:
            if cur["name"] in NAMES and cur["size"] is not None:
                dwarf[cur["name"]] = (cur["size"], [tuple(x) for x in cur["members"]])
            cur = None
        if tag == "DW_TAG_structure_type" and cur is None:
            cur, depth = {"name": None, "size": None, "members": []}, ind
            attrs = cur
        elif tag == "DW_TAG_member" and cur is not None and ind == depth + 2:
            member = ["(anon)", 0]
            bits = dict.fromkeys(("DW_AT_byte_size", "DW_AT_bit_size", "DW_AT_bit_offset"))
            cur["members"].append(member)
            attrs = None
        else:
            attrs = None
        continue
    a = re.match(r"\s+(DW_AT_\w+)\s+\((.*)\)$", line)
    if not a or cur is None:
        continue
    key, val = a[1], a[2]
    if member is not None:
        if key == "DW_AT_name":
            member[0] = val.strip('"')
        elif key == "DW_AT_data_member_location":
            member[1] += int(val, 0) * 8
        elif key == "DW_AT_data_bit_offset":
            member[1] = int(val, 0)
        elif key in bits:
            # DWARF 2 bitfields count from the top bit of their storage unit.
            bits[key] = int(val, 0)
            if None not in bits.values():
                member[1] += bits["DW_AT_byte_size"] * 8 - bits["DW_AT_bit_offset"] - bits["DW_AT_bit_size"]
                bits = dict.fromkeys(bits)
    elif attrs is cur:
        if key == "DW_AT_name":
            cur["name"] = val.strip('"')
        elif key == "DW_AT_byte_size":
            cur["size"] = int(val, 0)

bad = 0
for n in NAMES:
    if n not in dwarf or n not in btf:
        print(f"FAIL  {n}: missing in {'module' if n not in dwarf else 'kernel'}")
        bad += 1
        continue
    (ds, dm), (bs, bm) = dwarf[n], btf[n]
    same = ds == bs and dm == bm
    bad += not same
    print(f"{'ok  ' if same else 'FAIL'}  {n}: {ds} bytes, {len(dm)} members")
    if not same:
        print("   kernel size", bs, [x for x in zip(dm, bm) if x[0] != x[1]][:6])
sys.exit(bool(bad))
