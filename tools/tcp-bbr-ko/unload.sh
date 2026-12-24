#!/system/bin/sh
# Run on the phone as root: sh unload.sh [tcp_cbcc|tcp_bbr]
# Open connections move to the system default and stay open. Do not use ss -K
# for this: on 5.15 it leaves closing connections stuck until the next reboot.
set -eu
MOD=${1:-tcp_cbcc}
DIR=$(cd "$(dirname "$0")" && pwd)
case "$(cat /proc/sys/net/ipv4/tcp_congestion_control)" in
bbr | cb_*)
	echo "still the system default, run: setcc.sh cubic" >&2
	exit 1
	;;
esac
case "$MOD" in tcp_bbr) PREFIX=bbr ;; *) PREFIX=cb_ ;; esac
i=0
while :; do
	[ ! -x "$DIR/release" ] || "$DIR/release" $PREFIX || :
	[ "$MOD" != tcp_cbcc ] || echo release > /proc/calibox_cc 2>/dev/null || :
	rmmod "$MOD" 2>/dev/null && break
	# A program that selects the algorithm itself may have opened a new one.
	i=$((i + 1))
	if [ $i -ge 20 ]; then
		echo "still in use: $(cat "/sys/module/$MOD/refcnt")" >&2
		exit 1
	fi
	sleep 0.1
done
echo "available: $(cat /proc/sys/net/ipv4/tcp_available_congestion_control)"
