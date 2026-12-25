#!/system/bin/sh
# Run on the phone as root: sh load.sh [MODULE.ko]
# Default tcp_cbcc.ko (cb_bbr*, cb_brutal); tcp_bbr.ko is the kernel's plain bbr.
# Loads the module into memory only. No partition is written and a reboot
# removes it. The system default congestion control is not changed.
set -eu
KO=${1:-$(dirname "$0")/tcp_cbcc.ko}
case "$KO" in *tcp_bbr.ko) CC=bbr ;; *) CC=cb_bbr ;; esac
KERNEL=5.15.189-android13-8-00012-g742fd6fce289-ab14327796
AVAIL=/proc/sys/net/ipv4/tcp_available_congestion_control

[ "$(id -u)" = 0 ] || { echo "root required" >&2; exit 1; }
[ -f "$KO" ] || { echo "$KO not found" >&2; exit 1; }
if [ "$(uname -r)" != "$KERNEL" ]; then
	echo "built for $KERNEL, running $(uname -r): rebuild first" >&2
	exit 1
fi
if grep -qw $CC "$AVAIL"; then
	echo "$CC is already available"
	exit 0
fi
sync
insmod "$KO"
grep -qw $CC "$AVAIL" || { echo "loaded, but $CC is not listed" >&2; exit 1; }
echo "available: $(cat "$AVAIL")"
echo "default:   $(cat /proc/sys/net/ipv4/tcp_congestion_control)"
