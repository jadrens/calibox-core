#!/usr/bin/env python3
"""Packs a Windows release: calibox-core.exe with the files of WinDivert, which `adtp-ftcp` and
`direct-lab` `syn-bait` need, in one directory.

  tools/package-windows.py <calibox-core.exe> <output.zip>
  tools/package-windows.py --windivert <directory>    puts only the files of WinDivert there
"""

import hashlib
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

NAME = "WinDivert-2.2.2-A"
URL = f"https://github.com/basil00/WinDivert/releases/download/v2.2.2/{NAME}.zip"
SHA256 = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15"
FILES = {
    "x64/WinDivert.dll": "WinDivert.dll",
    "x64/WinDivert64.sys": "WinDivert64.sys",
    "LICENSE": "WinDivert-LICENSE.txt",
}


def windivert() -> dict[str, bytes]:
    with urllib.request.urlopen(URL, timeout=60) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit(f"{URL} is not the expected file")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {name: archive.read(f"{NAME}/{path}") for path, name in FILES.items()}


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    if sys.argv[1] == "--windivert":
        for name, data in windivert().items():
            (Path(sys.argv[2]) / name).write_bytes(data)
        return
    root = Path(__file__).resolve().parent.parent
    files = windivert()
    files["calibox-core.exe"] = Path(sys.argv[1]).read_bytes()
    for name in ("LICENSE", "NOTICE"):
        files[f"{name}.txt"] = (root / name).read_bytes()
    with zipfile.ZipFile(sys.argv[2], "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(files.items()):
            archive.writestr(f"calibox-core/{name}", data)
            print(f"{len(data):>10} {name}")


if __name__ == "__main__":
    main()
