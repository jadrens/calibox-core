#!/bin/sh
# deb passes "upgrade", and rpm the number of versions that stay.
case "$1" in upgrade | 1) exit 0 ;; esac
[ -d /run/systemd/system ] || exit 0
systemctl disable --now calibox-panel.service calibox-core.service || true
