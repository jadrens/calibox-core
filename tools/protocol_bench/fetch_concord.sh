#!/usr/bin/env bash
# Download and SHA-256-verify official Concord v0.1.1+3 (x86_64-unknown-linux-gnu).
# Checksums taken from https://github.com/concord-net/concord/releases/download/v0.1.1%2B3/SHA256SUMS
set -euo pipefail

BIN_DIR="${1:?usage: fetch_concord.sh <bin-dir>}"
mkdir -p "$BIN_DIR"
BIN_DIR="$(cd "$BIN_DIR" && pwd)"

CONCORD_TAG="v0.1.1%2B3"
CONCORD_TAR="concord-v0.1.1.3-x86_64-unknown-linux-gnu.tar.gz"
CONCORD_URL="https://github.com/concord-net/concord/releases/download/${CONCORD_TAG}/${CONCORD_TAR}"
CONCORD_TAR_SHA256="2715bc68651ac544b02f5d8c10c9fc4aeac22cd1a024a0367e26f8e483614811"
CONCORD_BIN_SHA256="99494c8e2e63b7ffae1751477dd5ea1575e3290777be8824089998cd4cac9369"

if [ -x "$BIN_DIR/concord" ] && echo "${CONCORD_BIN_SHA256}  $BIN_DIR/concord" | sha256sum -c --status - 2>/dev/null; then
  echo "concord v0.1.1+3 verified from cache: $BIN_DIR/concord" >&2
  exit 0
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

curl -fsSL --retry 4 --retry-delay 2 --connect-timeout 15 --max-time 180 "$CONCORD_URL" -o "$WORK/$CONCORD_TAR"
echo "${CONCORD_TAR_SHA256}  $WORK/$CONCORD_TAR" | sha256sum -c --status -
tar -xzf "$WORK/$CONCORD_TAR" -C "$WORK" concord libconcord_tsnet.so
echo "${CONCORD_BIN_SHA256}  $WORK/concord" | sha256sum -c --status -

install -m 0755 "$WORK/concord" "$BIN_DIR/concord"
install -m 0644 "$WORK/libconcord_tsnet.so" "$BIN_DIR/libconcord_tsnet.so"
echo "concord v0.1.1+3 installed and verified in $BIN_DIR" >&2
