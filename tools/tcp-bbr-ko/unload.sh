#!/system/bin/sh
# Run on the phone as root. Fails while a connection still uses bbr.
set -eu
if [ "$(cat /proc/sys/net/ipv4/tcp_congestion_control)" = bbr ]; then
	echo "bbr is the system default, switch it back first" >&2
	exit 1
fi
rmmod tcp_bbr
echo "available: $(cat /proc/sys/net/ipv4/tcp_available_congestion_control)"
