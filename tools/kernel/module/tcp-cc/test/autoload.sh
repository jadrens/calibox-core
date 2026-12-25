#!/bin/bash
# Boot the phone's exact GKI Image in QEMU and let calibox load its built-in module.
#   IMAGE    uncompressed arm64 Image of the same build as the phone
#   LOAD     static arm64 build of `cargo build -p calibox-kernel-module --example load`
#   OTHER    the same, but with the module named after another kernel
#   BUSYBOX  static arm64 busybox
set -euo pipefail
: "${IMAGE:?}" "${LOAD:?}" "${OTHER:?}" "${BUSYBOX:?}"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/root/"{bin,dev,proc,data}
cp "$BUSYBOX" "$T/root/bin/busybox"
cp "$LOAD" "$T/root/bin/load"
cp "$OTHER" "$T/root/bin/other"
cat > "$T/root/init" <<'EOF'
#!/bin/busybox sh
busybox mknod /dev/console c 5 1
exec < /dev/console > /dev/console 2>&1
busybox mount -t proc proc /proc
FAILED=0
F=/data/kernel-module
check() { # name expected actual
	case "$3" in
	*"$2"*) echo "ok    $1: $3" ;;
	*) echo "FAIL  $1: $3, expected $2"; FAILED=1 ;;
	esac
}
run() { CALIBOX_BOOT_REASON=$1 load /data; }
export PATH=/bin
available() { busybox cat /proc/sys/net/ipv4/tcp_available_congestion_control; }
last_boot() { busybox sed -i "s/^[^ ]*/earlier-boot/;s/[a-z]*\$/$1/" $F; }

check "another kernel" "the kernel module is for" "$(other /data)"
check "nothing written" "no" "$([ -e $F ] && echo yes || echo no)"
check "first load" "Loaded" "$(run)"
check "registered" "cb_bbr_insane" "$(available)"
check "record" " loaded" "$(busybox cat $F)"
check "second start" "Present" "$(run)"
busybox rmmod tcp_cbcc
check "unloaded by hand" "was unloaded" "$(run)"
last_boot loaded
check "after a normal restart" "Loaded" "$(run reboot,userrequested)"
busybox rmmod tcp_cbcc
last_boot loaded
check "after a crash" "restarted unexpectedly" "$(run kernel_panic)"
check "record" " crashed" "$(busybox cat $F)"
last_boot crashed
check "one restart later" "restarted unexpectedly" "$(run reboot,userrequested)"
check "not loaded" "no" "$(available | busybox grep -q cb_bbr && echo yes || echo no)"
busybox rm $F
check "allowed again" "Loaded" "$(run)"
busybox rmmod tcp_cbcc
last_boot loading
check "crash while loading" "restarted unexpectedly" "$(run reboot,userrequested)"
[ $FAILED = 0 ] && echo "RESULT PASS" || echo "RESULT FAIL"
busybox poweroff -f
EOF
chmod +x "$T/root/init" "$T/root/bin/"*
(cd "$T/root" && find . | cpio -o -H newc --quiet) > "$T/initrd"
timeout "${LIMIT:-100}" "${QEMU:-qemu-system-aarch64}" -M virt,gic-version=3 \
	-cpu "${CPU:-max,pauth-impdef=on}" -smp 2 -m 640 -nographic -no-reboot -nic none \
	-kernel "$IMAGE" -initrd "$T/initrd" \
	-append "console=ttyAMA0 panic=-1 loglevel=5 rdinit=/init" < /dev/null 2>&1 | tee "$T/log" || true
grep -q '^RESULT PASS' "$T/log" && ! grep -qE 'CFI failure|Oops|BUG:|WARNING:|Kernel panic|KFENCE|UBSAN' "$T/log"
