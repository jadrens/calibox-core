#!/system/bin/sh
# Run on the phone as root: sh unload.sh [tcp_cbcc|tcp_bbr]
# Fails while a connection still uses the module.
set -eu
MOD=${1:-tcp_cbcc}
case "$(cat /proc/sys/net/ipv4/tcp_congestion_control)" in
bbr | cb_*)
	echo "still the system default, switch it back first" >&2
	exit 1
	;;
esac
rmmod "$MOD"
echo "available: $(cat /proc/sys/net/ipv4/tcp_available_congestion_control)"
