#!/bin/bash
# Boot the phone's exact GKI Image in QEMU and exercise the modules.
#   run.sh                 tcp_bbr.ko
#   run.sh cbcc [MODE...]  tcp_cbcc.ko: functional network paths release stress, in parallel
#   IMAGE  uncompressed arm64 Image of the same build as the phone
#   CC     arm64 compiler able to link static binaries, e.g. the NDK's
#          aarch64-linux-android33-clang
set -euo pipefail
: "${IMAGE:?}" "${CC:?}"
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
initrd() { # source module name-in-initrd
	mkdir -p "$T/root/dev"
	"$CC" -static -O2 -Wall -I"$HERE/.." -I"$HERE/../../../ebpf/tcp-cc" -o "$T/root/init" "$HERE/$1"
	"$CC" -static -O2 -Wall -o "$T/root/release" "$HERE/../release.c"
	cp "$HERE/../build/$2" "$T/root/$3"
	(cd "$T/root" && find . | cpio -o -H newc --quiet) > "$T/initrd"
}
boot() { # log args...
	local log=$1; shift
	timeout "${LIMIT:-100}" "${QEMU:-qemu-system-aarch64}" -M virt,gic-version=3 \
		-cpu "${CPU:-max,pauth-impdef=on}" -smp 4 -m 640 -nographic -no-reboot -nic none \
		-kernel "$IMAGE" -initrd "$T/initrd" \
		-append "console=ttyAMA0 panic=-1 loglevel=5 rdinit=/init -- $*" < /dev/null > "$log" 2>&1 || true
	grep -q '^RESULT PASS' "$log" && ! grep -qE 'CFI failure|Oops|BUG:|WARNING:|Kernel panic|KFENCE|UBSAN' "$log"
}
rc=0
if [ "${1:-}" != cbcc ]; then
	initrd init.c tcp_bbr.ko tcp_bbr.ko
	boot "$T/log" || rc=1
	cat "$T/log"
	exit $rc
fi
shift
[ $# -gt 0 ] || set -- functional network paths release stress
initrd cbcc_init.c tcp_cbcc.ko mod.ko
pids=()
for m; do boot "$T/$m" "$m" & pids[${#pids[@]}]=$!; done
i=0
for m; do
	wait "${pids[i++]}" && r=PASS || { r=FAIL; rc=1; }
	echo "=== $m: $r"
	cat "$T/$m"
done
exit $rc
