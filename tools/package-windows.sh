#!/usr/bin/env bash
# Packs a Windows release: calibox-core.exe with the files of WinDivert, which `adtp-ftcp` needs,
# in one directory.
#
#   tools/package-windows.sh <calibox-core.exe> <output.zip>
set -euo pipefail

if [ $# != 2 ]; then
    echo "usage: $0 <calibox-core.exe> <output.zip>" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
dir=$work/calibox-core
mkdir "$dir"

"$root/tools/windivert.sh" "$dir"
cp "$1" "$dir/calibox-core.exe"
cp "$root/LICENSE" "$dir/LICENSE.txt"
cp "$root/NOTICE" "$dir/NOTICE.txt"

(cd "$work" && zip -qrX package.zip calibox-core)
mv "$work/package.zip" "$2"
unzip -l "$2"
