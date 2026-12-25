#!/usr/bin/env bash
# Puts WinDivert.dll, WinDivert64.sys and their license into a directory.
#
#   tools/windivert.sh <directory>
set -euo pipefail

version=2.2.2
sha256=63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15
url=https://github.com/basil00/WinDivert/releases/download/v$version/WinDivert-$version-A.zip

if [ $# != 1 ]; then
    echo "usage: $0 <directory>" >&2
    exit 2
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/windivert.zip" "$url"
echo "$sha256  $work/windivert.zip" | sha256sum --check --quiet
unzip -qoj "$work/windivert.zip" "*/x64/WinDivert.dll" "*/x64/WinDivert64.sys" -d "$1"
unzip -p "$work/windivert.zip" "*/LICENSE" >"$1/WinDivert-LICENSE.txt"
