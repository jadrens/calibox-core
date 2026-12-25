#!/usr/bin/env python3
"""Write Module.symvers from the CRCs in a GKI abi_gki_aarch64.xml."""
import re
import sys

xml = open(sys.argv[1], encoding="utf-8").read()
rows = {}
for tag in re.findall(r"<elf-symbol [^>]*>", xml):
    attr = dict(re.findall(r"([\w-]+)='([^']*)'", tag))
    if "crc" in attr:
        rows[attr["name"]] = int(attr["crc"], 16)
for name, crc in sorted(rows.items()):
    print(f"0x{crc:08x}\t{name}\tvmlinux\tEXPORT_SYMBOL_GPL\t")
