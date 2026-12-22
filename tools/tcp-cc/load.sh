#!/bin/sh
# Register cb_bbr, cb_bbr_cons, cb_bbr_aggr, cb_bbr_insane and cb_brutal.
# Attach the parameter hook to a cgroup (default: the whole host).
#   load.sh [CGROUP]      e.g. /sys/fs/cgroup/system.slice/calibox.service
#   unload.sh [CGROUP]    history maps stay pinned, add --purge to drop them
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
BUILD=${BUILD:-$HERE/build}
BPFTOOL=${BPFTOOL:-bpftool}
PIN=${PIN:-/sys/fs/bpf/calibox-tcp-cc}
CG=${1:-/sys/fs/cgroup}

grep -qs ' /sys/fs/bpf bpf ' /proc/mounts || mount -t bpf bpf /sys/fs/bpf
if [ -e "$PIN" ]; then
	echo "already loaded at $PIN, run unload.sh first" >&2
	exit 1
fi
# Pick the objects matching this kernel's tcp_congestion_ops.
OPS=$("$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c 2>/dev/null |
	sed -n '/^struct tcp_congestion_ops {/,/^};/p')
case "$OPS" in
*cwnd_event_tx_start*) OBJS=cc.bpf.o ;;
*"cong_control)(struct sock *, u32, int,"*) OBJS=cc-legacy.bpf.o ;;
# BTF does not tell whether sk_pacing_rate is writable (6.0+, or a backport).
*cong_control*) OBJS="cc-v60.bpf.o cc-v515.bpf.o" ;;
*)
	echo "no usable tcp_congestion_ops in /sys/kernel/btf/vmlinux" >&2
	exit 1
	;;
esac

CREATED_PIN=0
HOOK_ATTACHED=0
LOADED=0
# Objects before 6.4 register without a bpf_link, removing the pins is not enough.
unregister_unlinked() {
	for n in cbcc_std cbcc_cons cbcc_aggr cbcc_insane cbcc_brutal; do
		"$BPFTOOL" struct_ops unregister name "$n" >/dev/null 2>&1 || true
	done
}
cleanup() {
	if [ "$LOADED" -eq 1 ]; then
		return
	fi
	if [ "$HOOK_ATTACHED" -eq 1 ] && [ -e "$PIN/hook" ]; then
		"$BPFTOOL" cgroup detach "$CG" setsockopt pinned "$PIN/hook" 2>/dev/null || true
		HOOK_ATTACHED=0
	fi
	if [ "$CREATED_PIN" -eq 1 ]; then
		unregister_unlinked
		rm -rf "$PIN"
		CREATED_PIN=0
	fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

mkdir -p "$PIN"
CREATED_PIN=1
OBJ=
LOG=$(mktemp)
for o in $OBJS; do
	if "$BPFTOOL" struct_ops register "$BUILD/$o" "$PIN" >"$LOG" 2>&1; then
		OBJ=$o
		break
	fi
	unregister_unlinked
	rm -rf "$PIN"
	mkdir -p "$PIN"
done
if [ -z "$OBJ" ]; then
	echo "no object accepted by $(uname -r), last attempt ($o):" >&2
	tail -n 40 "$LOG" >&2
	rm -f "$LOG"
	exit 1
fi
rm -f "$LOG"

# Pin the profile table (.data) so ctl.py can tune it at runtime.
# The map is named after the object (cc.data, cc_legac.data, ...) and holds four
# 96-byte profiles. The newest one is ours.
DATA_ID=$("$BPFTOOL" map show | awk '
	/^[0-9]+:/ {
		id = ""
		if ($2 == "array" && $3 == "name" && $4 ~ /^cc(_[a-z0-9_]*)?\.data$/) {
			id = $1
			sub(/:$/, "", id)
		}
		next
	}
	id != "" && /value 384B/ { matched = id }
	END { print matched }
')
if [ -n "$DATA_ID" ]; then
	"$BPFTOOL" map pin id "$DATA_ID" "$PIN/profiles"
else
	echo "warning: .data map not found; skipping $PIN/profiles pin" >&2
fi

"$BPFTOOL" prog load "$BUILD/hook.bpf.o" "$PIN/hook" type cgroup/setsockopt
"$BPFTOOL" cgroup attach "$CG" setsockopt pinned "$PIN/hook"
HOOK_ATTACHED=1
LOADED=1
echo "loaded $OBJ, hook on $CG"
