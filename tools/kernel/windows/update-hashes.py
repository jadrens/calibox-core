#!/usr/bin/env python3
"""Writes the hashes of the drivers in `*/build` to `drivers.sha256`, which is compiled into
calibox-core. It loads no other build of them.

These are Authenticode hashes: they leave out the signature, so signing does not change them.
"""

import hashlib
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
DRIVERS = ["adtp-ftcp/build/ftcp-win.sys", "tcp-cc/build/tcp-cc-win.sys"]


def authenticode(data: bytes) -> str:
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    optional = pe + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    checksum = optional + 64
    certificates = optional + (128 if magic == 0x10B else 144)
    start, size = struct.unpack_from("<II", data, certificates)
    body = data[: start if size else len(data)]
    body += b"\0" * (-len(body) % 8)
    parts = (body[:checksum], body[checksum + 4 : certificates], body[certificates + 8 :])
    return hashlib.sha256(b"".join(parts)).hexdigest()


lines = [f"{authenticode((HERE / p).read_bytes())}  {Path(p).name}\n" for p in DRIVERS]
(HERE / "drivers.sha256").write_text("".join(lines))
print("".join(lines), end="")
