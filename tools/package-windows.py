#!/usr/bin/env python3
"""Packs a Windows release: calibox-core.exe with the files it needs, in one directory. These are
wintun.dll for TUN, and on x86-64 WinDivert, which `adtp-ftcp` and `direct-lab` `syn-bait` need.

  tools/package-windows.py [--arch x86_64|arm64] [--with tsubasa] [--cronet-helper <exe>]
                           <calibox-core.exe> <output.zip>
  tools/package-windows.py --windivert <directory>    puts only the files of WinDivert there
"""

import argparse
import hashlib
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

WINDIVERT = "WinDivert-2.2.2-A"
WINDIVERT_URL = f"https://github.com/basil00/WinDivert/releases/download/v2.2.2/{WINDIVERT}.zip"
WINDIVERT_SHA256 = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15"
WINDIVERT_FILES = {
    f"{WINDIVERT}/x64/WinDivert.dll": "WinDivert.dll",
    f"{WINDIVERT}/x64/WinDivert64.sys": "WinDivert64.sys",
    f"{WINDIVERT}/LICENSE": "WinDivert-LICENSE.txt",
}
WINTUN_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
WINTUN_SHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
WINTUN_DIRECTORY = {"x86_64": "amd64", "arm64": "arm64"}


def download(url: str, sha256: str, files: dict[str, str]) -> dict[str, bytes]:
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != sha256:
        sys.exit(f"{url} is not the expected file")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {name: archive.read(path) for path, name in files.items()}


def windivert() -> dict[str, bytes]:
    return download(WINDIVERT_URL, WINDIVERT_SHA256, WINDIVERT_FILES)


def wintun(arch: str) -> dict[str, bytes]:
    files = {
        f"wintun/bin/{WINTUN_DIRECTORY[arch]}/wintun.dll": "wintun.dll",
        "wintun/LICENSE.txt": "Wintun-LICENSE.txt",
    }
    return download(WINTUN_URL, WINTUN_SHA256, files)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--arch", choices=WINTUN_DIRECTORY, default="x86_64")
    parser.add_argument("--with", dest="feature", choices=["tsubasa"], help="add its licence")
    parser.add_argument("--windivert", type=Path, metavar="DIRECTORY")
    parser.add_argument("--cronet-helper", type=Path, metavar="EXE")
    parser.add_argument("exe", type=Path, nargs="?")
    parser.add_argument("output", type=Path, nargs="?")
    args = parser.parse_args()
    if args.windivert:
        for name, data in windivert().items():
            (args.windivert / name).write_bytes(data)
        return
    if not args.exe or not args.output:
        parser.error("calibox-core.exe and the output are required")
    root = Path(__file__).resolve().parent.parent
    files = wintun(args.arch)
    if args.arch == "x86_64":
        files |= windivert()
    files["calibox-core.exe"] = args.exe.read_bytes()
    if args.cronet_helper:
        files["calibox-cronet-helper.exe"] = args.cronet_helper.read_bytes()
    for name in files:
        if name.startswith("calibox-") and b"vcruntime140" in files[name].lower():
            sys.exit(f"{name} needs the Visual C++ runtime, which Windows does not come with")
    files["windows.yaml"] = (root / "examples/windows.yaml").read_bytes()
    for name in ("LICENSE", "NOTICE"):
        files[f"{name}.txt"] = (root / name).read_bytes()
    if args.feature:
        tsubasa = [(root / "crates/tsubasa" / name).read_bytes() for name in ("NOTICE", "LICENSE")]
        files["LICENSE-tsubasa.txt"] = b"\n".join(tsubasa)
    with zipfile.ZipFile(args.output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(files.items()):
            archive.writestr(f"calibox-core/{name}", data)
            print(f"{len(data):>10} {name}")


if __name__ == "__main__":
    main()
