#!/usr/bin/env bash
# Builds one target and puts its release files in dist/, in two editions: the normal one, and one
# with tsubasa, which must not be used commercially and has -noncommercial in its name. See NOTICE.
#   tools/release/build.sh <linux|macos|windows|android>-<x86_64|arm64> [standard|noncommercial]
# Without an edition it builds both.
# Linux, macOS and Windows build on a machine of the same system and processor, Android on Linux x86-64.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

target=${1:?target, such as linux-x86_64}
system=${target%%-*} arch=${target#*-}
editions=(standard noncommercial)
case ${2:-} in
  '') ;;
  standard | noncommercial) editions=("$2") ;;
  *) echo "unknown edition $2" >&2; exit 1 ;;
esac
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
output=${CARGO_TARGET_DIR:-target}
mkdir -p dist

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

# Sets the name, the licence files and the cargo features of an edition.
edition() {
  name=calibox-core-$version-$target features=() licenses=(LICENSE NOTICE)
  if [ "$1" = noncommercial ]; then
    name+=-noncommercial features=(--features tsubasa)
    cat crates/tsubasa/NOTICE <(echo) crates/tsubasa/LICENSE > "$stage/LICENSE-tsubasa"
    licenses+=("$stage/LICENSE-tsubasa")
  fi
}

build() {
  cargo build --release --locked --target "$triple" --bin calibox-core ${features[@]+"${features[@]}"}
}

pack() {
  mkdir "$stage/$name"
  install -m 755 "$1" "$stage/$name/calibox-core"
  if [ "$system" = linux ] || [ "$system" = macos ]; then
    install -m 755 "$helper" "$stage/$name/"
  fi
  install -m 644 "${licenses[@]}" "$stage/$name/"
  if [ "$#" -gt 1 ]; then install -m 644 "${@:2}" "$stage/$name/"; fi
  local tar_owner
  if [[ "$(tar --version 2>/dev/null || true)" == *bsdtar* ]]; then
    tar_owner=(--uid 0 --gid 0 --uname "" --gname "" --numeric-owner)
  else
    tar_owner=(--owner=0 --group=0 --numeric-owner)
  fi
  COPYFILE_DISABLE=1 tar -C "$stage" "${tar_owner[@]}" -czf "dist/$name.tar.gz" "$name"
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
    binary=$output/$triple/release/calibox-core
    # It loads a shared library, which a static program cannot do.
    cargo build --release --locked --target "$cpu-unknown-linux-gnu" -p calibox-cronet-helper
    helper=$output/$cpu-unknown-linux-gnu/release/calibox-cronet-helper
    install -m 755 "$helper" "$stage/"
    for edition in "${editions[@]}"; do
      edition "$edition"
      build
      if readelf -lW "$binary" | grep -q INTERP; then echo "$binary is not static" >&2; exit 1; fi
      pack "$binary" examples/linux.yaml tools/release/calibox-core.service
      install -m 755 "$binary" "$stage/calibox-core"
      config=tools/release/nfpm.yaml
      if [ "$edition" = noncommercial ]; then
        config=$stage/nfpm.yaml
        python3 - "$config" <<'PY'
import sys
text = open("tools/release/nfpm.yaml").read()
for old, new in (
    ("license: GPL-3.0-or-later\n", "license: GPL-3.0-or-later AND PolyForm-Noncommercial-1.0.0\n"),
    ("rule-based proxy core\n", "rule-based proxy core, with tsubasa, not for commercial use\n"),
    ("scripts:\n", """  - src: ${STAGE}/LICENSE-tsubasa
    dst: /usr/share/doc/calibox-core/LICENSE-tsubasa
    expand: true
    file_info: { mode: 0644 }
scripts:
"""),
):
    assert text.count(old) == 1, old
    text = text.replace(old, new)
open(sys.argv[1], "w").write(text)
PY
      fi
      for format in deb rpm; do
        STAGE=$stage ARCH=$deb NUMBER=$number CHANNEL=$channel \
          nfpm package -f "$config" -p "$format" -t "dist/$name.$format"
      done
    done
    ;;
  macos)
    triple=$cpu-apple-darwin
    binary=$output/$triple/release/calibox-core
    cargo build --release --locked --target "$triple" -p calibox-cronet-helper
    helper=$output/$triple/release/calibox-cronet-helper
    for edition in "${editions[@]}"; do
      edition "$edition"
      build
      pack "$binary" examples/macos.yaml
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
    for edition in "${editions[@]}"; do
      edition "$edition"
      build
      "$bin/llvm-strip" -o "$stage/calibox-core" "$output/$triple/release/calibox-core"
      pack "$stage/calibox-core"
    done
    ;;
  windows)
    triple=$cpu-pc-windows-msvc
    # The link of Git Bash hides the one of MSVC.
    if cl=$(command -v cl.exe); then PATH=$(dirname "$cl"):$PATH; fi
    # Windows does not come with the runtime library of Visual C++, so it goes into the program.
    export RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static"
    cargo build --release --locked --target "$triple" -p calibox-cronet-helper
    for edition in "${editions[@]}"; do
      edition "$edition"
      build
      python tools/package-windows.py --arch "$arch" "${features[@]/--features/--with}" \
        --cronet-helper "$output/$triple/release/calibox-cronet-helper.exe" \
        "$output/$triple/release/calibox-core.exe" "dist/$name.zip"
    done
    ;;
  *) echo "unknown target $target" >&2; exit 1 ;;
esac
ls -l dist
