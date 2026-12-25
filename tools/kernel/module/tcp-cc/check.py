#!/usr/bin/env python3
"""Static checks on tcp_bbr.ko: check.py MODULE Module.symvers [REFERENCE.ko]

REFERENCE.ko is any module the phone already loads; struct module size,
vermagic and module_layout CRC must match it."""
import struct
import sys


class Elf:
    def __init__(self, path):
        d = self.d = open(path, "rb").read()
        assert d[:6] == b"\x7fELF\x02\x01", "not a little-endian ELF64"
        self.machine = struct.unpack_from("<H", d, 18)[0]
        off = struct.unpack_from("<Q", d, 40)[0]
        size, num, stridx = struct.unpack_from("<HHH", d, 58)
        raw = [struct.unpack_from("<IIQQQQIIQQ", d, off + i * size) for i in range(num)]
        names = raw[stridx]
        self.sec = {}
        for s in raw:
            self.sec[self.cstr(names[4] + s[0])] = s
        self.raw = raw

    def cstr(self, off):
        return self.d[off : self.d.index(b"\0", off)].decode()

    def data(self, name):
        s = self.sec[name]
        return self.d[s[4] : s[4] + s[5]]

    def symbols(self):
        s = self.sec[".symtab"]
        strs = self.raw[s[6]][4]
        for o in range(s[4], s[4] + s[5], 24):
            name, info, _, shndx = struct.unpack_from("<IBBH", self.d, o)
            yield self.cstr(strs + name), info >> 4, shndx

    def modinfo(self):
        items = (x.decode() for x in self.data(".modinfo").split(b"\0") if x)
        return dict(x.split("=", 1) for x in items)

    def crcs(self):
        b = self.data("__versions")
        return {
            b[i + 8 : i + 64].split(b"\0")[0].decode(): struct.unpack_from("<Q", b, i)[0] & 0xFFFFFFFF
            for i in range(0, len(b), 64)
        }


THIS = ".gnu.linkonce.this_module"
ko = Elf(sys.argv[1])
kernel = {}
for line in open(sys.argv[2]):
    crc, name = line.split("\t")[:2]
    kernel[name] = int(crc, 16)
failed = 0


def check(ok, text):
    global failed
    failed += not ok
    print(("ok    " if ok else "FAIL  ") + text)


undef = {n for n, bind, shndx in ko.symbols() if shndx == 0 and n}
defined = {n for n, _, shndx in ko.symbols() if shndx}
crcs = ko.crcs()
check(ko.machine == 183, "arm64 object")
check(undef <= kernel.keys(), f"kernel exports all imports: {sorted(undef)}; missing {sorted(undef - kernel.keys())}")
check(undef <= crcs.keys() and "module_layout" in crcs, "every import has a CRC")
check(all(kernel.get(n) == c for n, c in crcs.items()), "CRCs match the kernel ABI")
check("__cfi_check" in defined, "CFI check function present")
print("info  vermagic", ko.modinfo()["vermagic"])
if len(sys.argv) > 3:
    ref = Elf(sys.argv[3])
    tail = lambda e: e.modinfo()["vermagic"].split(" ", 1)[1]
    check(tail(ko) == tail(ref), "vermagic flags match reference")
    check(ko.sec[THIS][5] == ref.sec[THIS][5], f"struct module size {ko.sec[THIS][5]:#x} matches reference")
    common = crcs.keys() & ref.crcs().keys()
    check("module_layout" in common and all(crcs[n] == ref.crcs()[n] for n in common), f"{len(common)} shared CRCs match reference")
sys.exit(bool(failed))
