#!/bin/bash
# Boot the phone's exact GKI Image in QEMU and exercise tcp_bbr.ko.
#   IMAGE  uncompressed arm64 Image of the same build as the phone
#   CC     arm64 compiler able to link static binaries, e.g. the NDK's
#          aarch64-linux-android33-clang
set -euo pipefail
: "${IMAGE:?}" "${CC:?}"
HERE=$(cd "$(dirname "$0")" && pwd)
KO=${1:-$HERE/../build/tcp_bbr.ko}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir "$T/root" "$T/root/dev"
"$CC" -static -O2 -Wall -o "$T/root/init" "$HERE/init.c"
cp "$KO" "$T/root/tcp_bbr.ko"
(cd "$T/root" && find . | cpio -o -H newc --quiet) > "$T/initrd"
timeout "${LIMIT:-100}" "${QEMU:-qemu-system-aarch64}" -M virt,gic-version=3 \
	-cpu "${CPU:-max,pauth-impdef=on}" -smp 4 -m 1024 -nographic -no-reboot -nic none \
	-kernel "$IMAGE" -initrd "$T/initrd" \
	-append "console=ttyAMA0 panic=-1 loglevel=5 rdinit=/init" | tee "$T/log"
grep -q '^RESULT PASS' "$T/log" && ! grep -qE 'CFI failure|Oops|BUG:|WARNING:|Kernel panic' "$T/log"
