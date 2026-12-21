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
else
	OBJ=cc-legacy.bpf.o
fi
mkdir -p "$PIN"
if ! "$BPFTOOL" struct_ops register "$BUILD/$OBJ" "$PIN"; then
	rm -rf "$PIN"
	exit 1
fi
# Pin the profile table (.data) so ctl.py can tune it at runtime.
DATA_ID=$("$BPFTOOL" map show | sed -n 's/^\([0-9]*\): array  name \([a-z_]*\.data\) .*/\1 \2/p' | awk '$2 ~ /^cc/ {id=$1} END {print id}')
[ -n "$DATA_ID" ] && "$BPFTOOL" map pin id "$DATA_ID" "$PIN/profiles"
"$BPFTOOL" prog load "$BUILD/hook.bpf.o" "$PIN/hook" type cgroup/setsockopt
"$BPFTOOL" cgroup attach "$CG" setsockopt pinned "$PIN/hook"
echo "loaded $OBJ, hook on $CG"
