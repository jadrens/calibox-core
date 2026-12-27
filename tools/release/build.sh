#!/usr/bin/env bash
# Builds one target and puts its release files in dist/. They contain tsubasa, so they must not be
# used commercially. See NOTICE.
#   tools/release/build.sh <linux|windows|android>-<x86_64|arm64>
# Linux and Windows build on a machine of the same system and processor, Android on Linux x86-64.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

target=${1:?target, such as linux-x86_64}
system=${target%%-*} arch=${target#*-}
case $arch in
  x86_64) cpu=x86_64 deb=amd64 ;;
  arm64) cpu=aarch64 deb=arm64 ;;
  *) echo "unknown target $target" >&2; exit 1 ;;
esac
version=$(cat VERSION)
number=${version#*-}
channel=${version%"$number"} channel=${channel%-}
number=${number#v}
grep -qxF "version = \"$number\"" Cargo.toml || { echo "VERSION $version does not match Cargo.toml" >&2; exit 1; }
name=calibox-core-$version-$target
output=${CARGO_TARGET_DIR:-target}
mkdir -p dist

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cat crates/tsubasa/NOTICE <(echo) crates/tsubasa/LICENSE > "$stage/LICENSE-tsubasa"

pack() {
  mkdir "$stage/$name"
  install -m 755 "$1" "$stage/$name/calibox-core"
  install -m 644 LICENSE NOTICE "$stage/LICENSE-tsubasa" "${@:2}" "$stage/$name/"
  tar -C "$stage" --owner=0 --group=0 --numeric-owner -czf "dist/$name.tar.gz" "$name"
}

case $system in
  linux)
    triple=$cpu-unknown-linux-musl
    export "CC_${triple//-/_}=musl-gcc"
    export TARGET_LD="$(command -v musl-gcc) -static -Wl,--defsym=_dl_find_object=0"
    # LuaJIT needs __clear_cache of libgcc on arm64.
    if [ "$arch" = arm64 ]; then
      export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=$(gcc -print-libgcc-file-name)"
    fi
    cargo build --release --locked --target "$triple" --bin calibox-core --features tsubasa
    binary=$output/$triple/release/calibox-core
    if readelf -lW "$binary" | grep -q INTERP; then echo "$binary is not static" >&2; exit 1; fi
    pack "$binary" examples/linux.yaml tools/release/calibox-core.service
    install -m 755 "$binary" "$stage/calibox-core"
    for format in deb rpm; do
      STAGE=$stage ARCH=$deb NUMBER=$number CHANNEL=$channel \
        nfpm package -f tools/release/nfpm.yaml -p "$format" -t "dist/$name.$format"
    done
    ;;
  android)
    triple=$cpu-linux-android
    bin=${ANDROID_NDK_HOME:?}/toolchains/llvm/prebuilt/linux-x86_64/bin
    clang=$bin/${triple}26-clang
    upper=$(tr a-z- A-Z_ <<< "$triple")
    export "CC_${triple//-/_}=$clang" "AR_${triple//-/_}=$bin/llvm-ar" "CARGO_TARGET_${upper}_LINKER=$clang"
    export HOST_CC=gcc TARGET_AR="$bin/llvm-ar rcus"
    printf 'ifneq ($(findstring luajit-build/src,$(CURDIR)),)\n.DEFAULT_GOAL := libluajit.a\nendif\n' > "$stage/luajit.mk"
    export MAKEFILES=$stage/luajit.mk
    export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=$("$clang" --print-libgcc-file-name)"
    cargo build --release --locked --target "$triple" --bin calibox-core --features tsubasa
    "$bin/llvm-strip" -o "$stage/calibox-core" "$output/$triple/release/calibox-core"
    pack "$stage/calibox-core"
    ;;
  windows)
    triple=$cpu-pc-windows-msvc
    # The link of Git Bash hides the one of MSVC.
    if cl=$(command -v cl.exe); then PATH=$(dirname "$cl"):$PATH; fi
    # Windows does not come with the runtime library of Visual C++, so it goes into the program.
    export RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static"
    cargo build --release --locked --target "$triple" --bin calibox-core --features tsubasa
    python tools/package-windows.py --arch "$arch" "$output/$triple/release/calibox-core.exe" "dist/$name.zip"
    ;;
  *) echo "unknown target $target" >&2; exit 1 ;;
esac
ls -l dist
