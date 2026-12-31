#!/bin/sh
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload || true
systemctl try-restart calibox-core.service calibox-panel.service || true
