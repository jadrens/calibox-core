#!/usr/bin/env bash
# Download and SHA-256-verify pinned official linux-amd64 binaries for bidirectional interop CI:
#   - XTLS/Xray-core          v26.12.22
#   - MetaCubeX/mihomo        v1.19.36 (amd64-compatible baseline)
#   - SagerNet/sing-box       v1.14.11
#   - HyNetworks/hysteria     app/v2.14.1 (baseline non-AVX)
#   - shadowsocks-rust        v1.25.0 (ssserver + sslocal)
#   - klzgrad/naiveproxy      v154.0.8037.49-5 (naive)
set -euo pipefail

BIN_DIR="${1:-${INTEROP_BIN_DIR:-${HOME:-/tmp}/.cache/calibox-interop/v1/bin}}"
mkdir -p "$BIN_DIR"
BIN_DIR="$(cd "$BIN_DIR" && pwd)"
MANIFEST="$BIN_DIR/.binaries.sha256"

XRAY_VER="v26.12.22"
XRAY_URL="https://github.com/XTLS/Xray-core/releases/download/${XRAY_VER}/Xray-linux-64.zip"
XRAY_SHA256="70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e"

MIHOMO_VER="v1.19.36"
MIHOMO_URL="https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VER}/mihomo-linux-amd64-compatible-${MIHOMO_VER}.gz"
MIHOMO_SHA256="fd5dffb1d8b3a9428fc63b42dc31c7620165cb46a76e0fe313eb1d41ef4d0f69"

SINGBOX_VER="1.14.11"
SINGBOX_URL="https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VER}/sing-box-${SINGBOX_VER}-linux-amd64.tar.gz"
SINGBOX_SHA256="4ee312005becc6cdb9315508f42238d2908eac62cde895d2000aa278ec7feeec"

HYSTERIA_VER="app/v2.14.1"
HYSTERIA_URL="https://github.com/HyNetworks/hysteria/releases/download/${HYSTERIA_VER}/hysteria-linux-amd64"
HYSTERIA_SHA256="365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115"

SSRUST_VER="v1.25.0"
SSRUST_URL="https://github.com/shadowsocks/shadowsocks-rust/releases/download/${SSRUST_VER}/shadowsocks-${SSRUST_VER}.x86_64-unknown-linux-gnu.tar.xz"
SSRUST_SHA256="874f817fcf3e6d7681ec715a1c13c686c6eaae936524d102639b38364f3966ae"

TSUDOKU_REPO="https://github.com/SUDOKU-ASCII/tsudoku.git"
TSUDOKU_COMMIT="853aaf6ea9e3bf03cf75402841efc94bb65f7e95"

NAIVE_VER="v154.0.8037.49-5"
NAIVE_URL="https://github.com/klzgrad/naiveproxy/releases/download/${NAIVE_VER}/naiveproxy-${NAIVE_VER}-linux-x64.tar.xz"
NAIVE_SHA256="80214dfea1767f6ecf63a3a79dc9f48b203460f51abc609357fff48dd5844c7d"

STAMP="xray=${XRAY_SHA256};mihomo=${MIHOMO_SHA256};singbox=${SINGBOX_SHA256};hysteria=${HYSTERIA_SHA256};ssrust=${SSRUST_SHA256};tsudoku=${TSUDOKU_COMMIT};naive=${NAIVE_SHA256}"

if [ -f "$MANIFEST" ] && [ -f "$BIN_DIR/.stamp" ] && [ "$(cat "$BIN_DIR/.stamp")" = "$STAMP" ]; then
  if (cd "$BIN_DIR" && sha256sum -c --status "$MANIFEST" 2>/dev/null); then
    echo "interop binaries verified from cache: $BIN_DIR" >&2
    exit 0
  fi
fi

# Invalidate cached binaries whenever pinned versions/checksums change.
if [ ! -f "$BIN_DIR/.stamp" ] || [ "$(cat "$BIN_DIR/.stamp")" != "$STAMP" ]; then
  rm -f "$BIN_DIR/xray" "$BIN_DIR/mihomo" "$BIN_DIR/sing-box" "$BIN_DIR/hysteria" "$BIN_DIR/ssserver" "$BIN_DIR/sslocal" "$BIN_DIR/tsudoku" "$BIN_DIR/naive" "$MANIFEST"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

download_and_verify() {
  local name="$1" url="$2" sha="$3" dest="$4"
  curl -fsSL --retry 4 --retry-delay 2 --connect-timeout 15 --max-time 180 "$url" -o "$dest"
  echo "${sha}  ${dest}" | sha256sum -c --status - || {
    echo "SHA-256 mismatch for ${name} (${url})" >&2
    return 1
  }
}

pids=()
if [ ! -x "$BIN_DIR/xray" ]; then
  (
    download_and_verify xray "$XRAY_URL" "$XRAY_SHA256" "$WORK/xray.zip"
    unzip -oq "$WORK/xray.zip" xray -d "$WORK/xray-out"
    install -m 0755 "$WORK/xray-out/xray" "$BIN_DIR/xray"
  ) &
  pids+=("$!")
fi

if [ ! -x "$BIN_DIR/mihomo" ]; then
  (
    download_and_verify mihomo "$MIHOMO_URL" "$MIHOMO_SHA256" "$WORK/mihomo.gz"
    gunzip -c "$WORK/mihomo.gz" > "$WORK/mihomo"
    install -m 0755 "$WORK/mihomo" "$BIN_DIR/mihomo"
  ) &
  pids+=("$!")
fi

if [ ! -x "$BIN_DIR/sing-box" ]; then
  (
    download_and_verify sing-box "$SINGBOX_URL" "$SINGBOX_SHA256" "$WORK/sing-box.tar.gz"
    tar -xzf "$WORK/sing-box.tar.gz" -C "$WORK" "sing-box-${SINGBOX_VER}-linux-amd64/sing-box"
    install -m 0755 "$WORK/sing-box-${SINGBOX_VER}-linux-amd64/sing-box" "$BIN_DIR/sing-box"
  ) &
  pids+=("$!")
fi

if [ ! -x "$BIN_DIR/hysteria" ] || ! echo "${HYSTERIA_SHA256}  $BIN_DIR/hysteria" | sha256sum -c --status - 2>/dev/null; then
  (
    download_and_verify hysteria "$HYSTERIA_URL" "$HYSTERIA_SHA256" "$WORK/hysteria"
    install -m 0755 "$WORK/hysteria" "$BIN_DIR/hysteria"
  ) &
  pids+=("$!")
fi

if [ ! -x "$BIN_DIR/ssserver" ] || [ ! -x "$BIN_DIR/sslocal" ]; then
  (
    download_and_verify shadowsocks-rust "$SSRUST_URL" "$SSRUST_SHA256" "$WORK/ssrust.tar.xz"
    tar -xJf "$WORK/ssrust.tar.xz" -C "$WORK" ssserver sslocal
    install -m 0755 "$WORK/ssserver" "$BIN_DIR/ssserver"
    install -m 0755 "$WORK/sslocal" "$BIN_DIR/sslocal"
  ) &
  pids+=("$!")
fi

if [ ! -x "$BIN_DIR/tsudoku" ]; then
  (
    mkdir -p "$WORK/tsudoku-src"
    git -C "$WORK/tsudoku-src" init -q
    git -C "$WORK/tsudoku-src" fetch --depth 1 "$TSUDOKU_REPO" "$TSUDOKU_COMMIT"
    git -C "$WORK/tsudoku-src" checkout -q --detach FETCH_HEAD
    [ "$(git -C "$WORK/tsudoku-src" rev-parse HEAD)" = "$TSUDOKU_COMMIT" ] || {
      echo "commit mismatch for tsudoku" >&2
      exit 1
    }
    (cd "$WORK/tsudoku-src" && GOTOOLCHAIN=auto CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$WORK/tsudoku" ./cmd/tsudoku)
    install -m 0755 "$WORK/tsudoku" "$BIN_DIR/tsudoku"
  ) &
  pids+=("$!")
fi

if [ ! -x "$BIN_DIR/naive" ]; then
  (
    download_and_verify naiveproxy "$NAIVE_URL" "$NAIVE_SHA256" "$WORK/naive.tar.xz"
    tar -xJf "$WORK/naive.tar.xz" -C "$WORK" "naiveproxy-${NAIVE_VER}-linux-x64/naive"
    install -m 0755 "$WORK/naiveproxy-${NAIVE_VER}-linux-x64/naive" "$BIN_DIR/naive"
  ) &
  pids+=("$!")
fi

for pid in "${pids[@]}"; do
  wait "$pid"
done

(
  cd "$BIN_DIR"
  sha256sum xray mihomo sing-box hysteria ssserver sslocal tsudoku naive > "$MANIFEST"
)
printf '%s\n' "$STAMP" > "$BIN_DIR/.stamp"
echo "interop binaries installed and verified in $BIN_DIR" >&2
