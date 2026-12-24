#!/system/bin/sh
# Run on the phone as root.
#   setcc.sh             interactive menu
#   setcc.sh ALGORITHM   set the default and exit, e.g. setcc.sh cubic
#   setcc.sh status      show the current state and exit
#   setcc.sh unload      move open connections to cubic, unload the module and exit
# The default applies to new connections of every app until the next reboot.
P=${CC_PROC:-/proc/sys/net/ipv4}
MODULES=${CC_MODULES:-/proc/modules}
DIR=$(cd "$(dirname "$0")" && pwd)

current() { cat "$P/tcp_congestion_control"; }
available() { cat "$P/tcp_available_congestion_control"; }
loaded() { grep -q '^tcp_cbcc ' "$MODULES"; }

about() {
	case "$1" in
	cubic) echo "Android default" ;;
	reno) echo "classic, conservative" ;;
	bbr) echo "kernel BBRv1" ;;
	cb_bbr) echo "BBRv3, standard" ;;
	cb_bbr_cons) echo "BBRv3, conservative" ;;
	cb_bbr_aggr) echo "BBRv3, aggressive" ;;
	cb_bbr_insane) echo "BBRv3, very aggressive, may cause loss" ;;
	esac
}

# cb_brutal needs a rate per connection and would send at 1 Mbps as a default.
choices() {
	for c in $(available); do
		[ "$c" = cb_brutal ] || echo "$c"
	done
}

status() {
	echo "default:   $(current)"
	echo "available: $(available)"
	if loaded; then
		echo "module:    loaded, $(grep '^tcp_cbcc ' "$MODULES" | cut -d' ' -f3) in use"
	else
		echo "module:    not loaded"
	fi
}

set_default() {
	if [ "$1" = cb_brutal ]; then
		echo "cb_brutal needs a rate per connection, it cannot be the default" >&2
		return 1
	fi
	if ! choices | grep -qxF -e "$1"; then
		echo "$1 is not available, load the module first" >&2
		return 1
	fi
	echo "$1" > "$P/tcp_congestion_control" && [ "$(current)" = "$1" ] || {
		echo "could not set $1" >&2
		return 1
	}
	echo "default is now $1"
}

unload() {
	case "$(current)" in
	cb_*) set_default cubic || return 1 ;;
	esac
	sh "$DIR/rmmod.sh"
}

menu() {
	while :; do
		echo
		echo "=== TCP congestion control ==="
		status
		echo
		n=0
		for c in $(choices); do
			n=$((n + 1))
			mark=' '
			[ "$c" = "$(current)" ] && mark='*'
			printf ' %s %d) %-14s %s\n' "$mark" "$n" "$c" "$(about "$c")"
		done
		echo
		if loaded; then echo "   u) unload module"; else echo "   l) load module"; fi
		echo "   q) quit"
		printf 'choose: '
		read -r key || { echo; return 0; }
		echo
		case "$key" in
		q | Q) return 0 ;;
		l | L) sh "$DIR/ismod.sh" ;;
		u | U) unload ;;
		'') ;;
		*[!0-9]* | ????*) echo "unknown choice: $key" ;;
		*)
			pick=$(choices | sed -n "${key}p" 2>/dev/null)
			if [ -n "$pick" ]; then set_default "$pick"; else echo "unknown choice: $key"; fi
			;;
		esac
	done
}

if [ "${1:-}" = status ]; then
	status
	exit 0
fi
[ -w "$P/tcp_congestion_control" ] || { echo "root required" >&2; exit 1; }
case "${1:-}" in
unload) unload ;;
'') menu ;;
-*) sed -n '2,7s/^# \{0,1\}//p' "$0" ;;
*) set_default "$1" ;;
esac
