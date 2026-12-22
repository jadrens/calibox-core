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
# 7.x kernels report TX_START through their own struct member.
if "$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux 2>/dev/null | grep -q "'cwnd_event_tx_start'"; then
	OBJ=cc.bpf.o
	DATA_MAP=cc_bpf.data
else
	OBJ=cc-legacy.bpf.o
	DATA_MAP=cc_legac.data
fi

CREATED_PIN=0
HOOK_ATTACHED=0
LOADED=0
cleanup() {
	if [ "$LOADED" -eq 1 ]; then
		return
	fi
	if [ "$HOOK_ATTACHED" -eq 1 ] && [ -e "$PIN/hook" ]; then
		"$BPFTOOL" cgroup detach "$CG" setsockopt pinned "$PIN/hook" 2>/dev/null || true
		HOOK_ATTACHED=0
	fi
	if [ "$CREATED_PIN" -eq 1 ]; then
		rm -rf "$PIN"
		CREATED_PIN=0
	fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

mkdir -p "$PIN"
CREATED_PIN=1
"$BPFTOOL" struct_ops register "$BUILD/$OBJ" "$PIN"

# Pin the profile table (.data) so ctl.py can tune it at runtime.
DATA_ID=$("$BPFTOOL" map show | awk -v target="$DATA_MAP" '
	/^[0-9]+:[[:space:]]+array[[:space:]]+name[[:space:]]+/ {
		id = $1
		sub(/:$/, "", id)
		if ($4 == target) matched = id
	}
	END { print matched }
')
if [ -n "$DATA_ID" ]; then
	"$BPFTOOL" map pin id "$DATA_ID" "$PIN/profiles"
else
	echo "warning: .data map ($DATA_MAP) not found; skipping $PIN/profiles pin" >&2
fi

"$BPFTOOL" prog load "$BUILD/hook.bpf.o" "$PIN/hook" type cgroup/setsockopt
"$BPFTOOL" cgroup attach "$CG" setsockopt pinned "$PIN/hook"
HOOK_ATTACHED=1
LOADED=1
echo "loaded $OBJ, hook on $CG"
