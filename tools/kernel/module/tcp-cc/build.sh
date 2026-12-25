#!/bin/bash
# Build tcp_bbr.ko and tcp_cbcc.ko for one exact Android GKI kernel. Runs on the PC only.
#   KSRC    kernel/common checkout at the commit shown by `uname -r` (g<commit>)
#   CLANG   directory of the clang that built that kernel (contains bin/)
#   KCONFIG uncompressed /proc/config.gz from the phone
#   REF_KO  optional, any module from the phone, for check.py
#   CC      optional, arm64 compiler for static programs, builds release
#   BTF     optional, copy of /sys/kernel/btf/vmlinux, for layout.py
set -euo pipefail
: "${KSRC:?}" "${CLANG:?}" "${KCONFIG:?}"
HERE=$(cd "$(dirname "$0")" && pwd)
BUILD=${BUILD:-$HERE/build}
KSRC=$(cd "$KSRC" && pwd)
CLANG=$(cd "$CLANG" && pwd)
OUT=$BUILD/kernel MOD=$BUILD/module
mkdir -p "$OUT" "$MOD" "$BUILD/bin"

want=$(sed -n 's/^CONFIG_CC_VERSION_TEXT="\(.*\)"$/\1/p' "$KCONFIG")
have=$("$CLANG/bin/clang" --version | head -1)
if [ "$want" != "$have" ]; then
	printf 'compiler mismatch, CFI and struct layout may differ\n want %s\n have %s\n' "$want" "$have" >&2
	exit 1
fi

# struct module depends on DEBUG_INFO_BTF_MODULES, which Kconfig enables only
# when pahole exists. Module BTF needs vmlinux and is skipped here, so report
# the phone's pahole version and refuse to do anything else.
ver=$(sed -n 's/^CONFIG_PAHOLE_VERSION=//p' "$KCONFIG")
cat > "$BUILD/bin/pahole" <<EOF
#!/bin/sh
[ "\$1" = --version ] && { echo "v1.${ver#1}"; exit 0; }
echo "pahole stub called with: \$*" >&2
exit 1
EOF
chmod +x "$BUILD/bin/pahole"

# OpenSSL 4 dropped ENGINE. Only extract-cert and sign-file refer to it; both
# are built by modules_prepare but never run here.
{
	for f in load_builtin_engines by_id init ctrl_cmd_string ctrl_cmd load_private_key finish free; do
		echo "__attribute__((weak)) void *ENGINE_$f(void) { return 0; }"
	done
} > "$BUILD/engine_stub.c"
"${HOSTCC:-gcc}" -c -o "$BUILD/engine_stub.o" "$BUILD/engine_stub.c"

export PATH="$CLANG/bin:$PATH"
mk() {
	make -C "$KSRC" O="$OUT" ARCH=arm64 LLVM=1 LLVM_IAS=1 \
		CROSS_COMPILE=aarch64-linux-gnu- PAHOLE="$BUILD/bin/pahole" \
		CRYPTO_LIBS="$BUILD/engine_stub.o -lcrypto" \
		HOSTCC="${HOSTCC:-gcc}" HOSTCXX="${HOSTCXX:-g++}" \
		HOSTLD="${HOSTLD:-ld}" HOSTAR="${HOSTAR:-ar}" "$@"
}
python3 -I "$HERE/symvers.py" "$KSRC/android/abi_gki_aarch64.xml" > "$OUT/Module.symvers"
cut -f2 "$OUT/Module.symvers" > "$BUILD/ksyms.raw"
# The original path points at the export list on Google's build host.
sed "s|^CONFIG_UNUSED_KSYMS_WHITELIST=.*|CONFIG_UNUSED_KSYMS_WHITELIST=\"$BUILD/ksyms.raw\"|" "$KCONFIG" > "$OUT/.config"
mk olddefconfig
# Linking arm64 userspace test programs on the build host, and the path above.
HOST_ONLY='CONFIG_(CC_CAN_LINK|CC_CAN_LINK_STATIC|UAPI_HEADER_TEST|UNUSED_KSYMS_WHITELIST)[ =]'
opts() { grep -E '^(# )?CONFIG_' "$1" | grep -vE "$HOST_ONLY" | sort; }
if ! diff <(opts "$KCONFIG") <(opts "$OUT/.config") > "$BUILD/config.diff"; then
	echo "kernel config changed, see $BUILD/config.diff" >&2
	cat "$BUILD/config.diff" >&2
	exit 1
fi
mk -j"${JOBS:-6}" modules_prepare
cp -r "$HERE/Kbuild" "$HERE"/*.c "$HERE"/*.h "$HERE/shim" "$MOD/"
cp "$HERE/../../ebpf/tcp-cc/"{cc.bpf.c,cbcc.h,tuning.bpf.h} "$MOD/"
mk M="$MOD" modules
for m in tcp_bbr tcp_cbcc; do
	echo "== $m"
	"$CLANG/bin/llvm-strip" --strip-debug -o "$BUILD/$m.ko" "$MOD/$m.ko"
	python3 -I "$HERE/check.py" "$BUILD/$m.ko" "$OUT/Module.symvers" ${REF_KO:+"$REF_KO"}
	if [ -n "${BTF:-}" ]; then
		python3 -I "$HERE/layout.py" "$MOD/$m.ko" "$BTF" "$CLANG/bin/llvm-dwarfdump"
	fi
done
[ -z "${CC:-}" ] || "$CC" -static -O2 -Wall -s -o "$BUILD/release" "$HERE/release.c"
