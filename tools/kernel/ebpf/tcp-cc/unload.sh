#!/bin/sh
# Detach the hook and unregister the congestion controls. Sockets already
# using them keep running until they close.
#   unload.sh [CGROUP] [--purge]   CGROUP must match the one given to load.sh
set -eu
BPFTOOL=${BPFTOOL:-bpftool}
PIN=${PIN:-/sys/fs/bpf/calibox-tcp-cc}
CG=
PURGE=
for a in "$@"; do
	case "$a" in
	--purge) PURGE=1 ;;
	*) CG=$a ;;
	esac
done
[ -n "$CG" ] || CG=/sys/fs/cgroup
[ -e "$PIN/hook" ] && "$BPFTOOL" cgroup detach "$CG" setsockopt pinned "$PIN/hook" || true
# Kernels before 6.4 register without a bpf_link.
for n in cbcc_std cbcc_cons cbcc_aggr cbcc_insane cbcc_brutal; do
	"$BPFTOOL" struct_ops unregister name "$n" >/dev/null 2>&1 || true
done
rm -rf "$PIN"
[ -z "$PURGE" ] || rm -f /sys/fs/bpf/cbcc_sock /sys/fs/bpf/cbcc_peak /sys/fs/bpf/cbcc_tune
echo unloaded
