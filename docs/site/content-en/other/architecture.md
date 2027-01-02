---
title: Architecture & Build
sidebar_position: 5
---

# Architecture & Build

`calibox-core` is written in Rust 2024 Edition. It consists of 34 crates in `crates/` and the root crate in `src/`. The types that all crates share (`Flow`, `Target`, `Stream`, `Handler`, `Upstream`) are defined in `crates/core`.

For the steps of startup, and what connections and DNS queries go through, see [Startup and Traffic Order](/docs/other/flow/).

## Crate Layering

| Layer | Crates | Role |
| --- | --- | --- |
| L0 Contracts & Engines | `calibox-transport` (`crates/core`), `calibox-reality`, `calibox-group`, `calibox-sniffer`, `calibox-route`, `calibox-qos`, `calibox-mitm`, `calibox-webapi`, `calibox-convert` | Shared types, REALITY, groups, sniffing, rules and LuaJIT, bandwidth and priority, MITM and capture, WebAPI, conversion of Clash, Xray and sing-box files |
| L1 Platform & Transport | `calibox-linux`, `calibox-windows`, `calibox-tun`, `calibox-proxy`, `calibox-dns`, `calibox-chrome-quic`, `calibox-hy2`, `calibox-tuic`, `calibox-anytls`, `calibox-adtp`, `calibox-tsubasa`, `calibox-wireguard`, `calibox-tailscale`, `calibox-bpf`, `calibox-tcp-cc`, `calibox-kernel-module`, `calibox-sock-owner`, `calibox-direct-lab` | Linux/Windows sockets, process lookup and system proxy, TUN, HTTP and SOCKS5, DNS, the QUIC handshake of Chrome, HY2, TUIC, AnyTLS, ADTP, optional `tsubasa` protocol, WireGuard, Tailscale, eBPF loader, congestion control, Android kernel congestion-control module loader and process lookup, `direct-lab` |
| L2 Config & Protocols | `calibox-config`, `calibox-link`, `calibox-dirtls`, `calibox-ss`, `calibox-lfp` | 15-block YAML schema, the shared transports (TLS, WebSocket, XHTTP, `adtp-*`), VLESS/DirTLS, SS/SS2022, LFP |
| L3 Assembly | `calibox-inbound`, `calibox-outbound` | Inbound listener factory (`tproxy`), outbound builder & chaining |
| L4 Runtime | `calibox-core` (`src/`) | Engine, reload, dialer graph, metering, SQLite, CLI, Android ABI |

The runtime follows these rules:

- A failed proxy dial never falls back to `DIRECT`.
- `dialer-proxy` chains have at most `16` nodes. They are read from snapshots, without a lock. A reload only reuses nodes whose chain did not change.
- On Unix, `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM` (`WSAEMFILE`/`WSAENOBUFS` on Windows) pause new inbound and outbound connections for 250 ms. Existing connections keep running.
- On Linux, plain `DIRECT` TCP and suitable DirTLS connections are forwarded with `splice(2)`, without copying the data.
- With TUN `auto-route` or `linux.auto-redirect`, Linux/Android sockets carry mark `2026` (`routing-mark`), and Windows sockets bind to the physical default egress interface (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`), so core traffic does not enter the TUN again.

## Adding a Protocol

| Where | What |
| --- | --- |
| `crates/<protocol>` | The protocol itself. Outbounds and inbounds use `Handler`, `Flow` and `Target`. An outbound connects to its server with `Upstream` |
| `crates/config/src/protocol.rs` | A row in `PROTOCOLS`: the name, whether it occupies TCP or UDP ports, whether it can carry UDP, the user credentials, and the file paths in its settings |
| `crates/outbound/src/lib.rs`, `crates/inbound/src/lib.rs` | A build function in each, and a line in the `match` |

The checks for port conflicts and `dialer-proxy`, the fallback without privileges, the dashboard and `users` read this from `PROTOCOLS` and need no change.

A new `adtp-*` transport needs a row in `ADTP` in the same file and one in `CARRIERS` in `crates/link/src/config.rs`. VLESS, LFP and Shadowsocks can then all use it.

## Linux Capabilities

| Feature | Capability |
| --- | --- |
| High-port inbounds, `adtp-udp`, `adtp-udp-obfs`, `adtp-udp-quic`, `proxy.tun.file-descriptor` | Unprivileged |
| Ports `< 1024` | `CAP_NET_BIND_SERVICE` |
| `interface-name` (`SO_BINDTODEVICE`) | `CAP_NET_RAW` |
| `routing-mark` (`SO_MARK`) | `CAP_NET_ADMIN` or `CAP_NET_RAW` |
| `proxy.tun` device / `auto-route` / `linux.auto-redirect` / `tproxy` / `adtp-ftcp` in `tun` mode | `CAP_NET_ADMIN` |
| `adtp-ftcp` in `driver` mode (eBPF `TCX`/`XDP`) | `CAP_BPF` + `CAP_NET_ADMIN` (+ `CAP_NET_RAW`) |
| `adtp-ftcp` in `raw` mode (raw sockets + `nf_tables`) | `CAP_NET_RAW` + `CAP_NET_ADMIN` |
| `cb_bbr*` / `cb_brutal` (eBPF `struct_ops`) | `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN` |
| eBPF process lookup ([`perf.route`](/docs/config/perf/#perf-route)) | `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN` |
| Process names of other users | `CAP_SYS_PTRACE` (+ `CAP_DAC_READ_SEARCH` without eBPF) |

## systemd Unit

```ini
[Unit]
Description=calibox-core
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStartPre=/usr/local/bin/calibox-core --check -c /etc/calibox/config.yaml
ExecStart=/usr/local/bin/calibox-core -c /etc/calibox/config.yaml
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_BPF CAP_PERFMON
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_BPF CAP_PERFMON
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
```

- With `Type=notify`, the core tells systemd when it is ready, reloading or stopping.
- `systemctl reload` reads the configuration file again. The process ID stays the same after a reload and after [`POST /restart`](/docs/other/webapi/system/#post-restart).
- For rules or statistics with process names of other users, add `CAP_SYS_PTRACE` to both capability lines.

## Windows Privileges & Boundaries

| Feature | Windows Behavior |
| --- | --- |
| Normal inbounds (including ports `< 1024`), `interface-name` (friendly aliases like `"WLAN"`), pings through a `direct` outbound, `IN-INTERFACE` (matched by local address), `direct-lab` `tcp-oob`, `proxy.system-proxy`, `PROCESS-NAME`/`PROCESS-PATH` (own processes), HY2 and ADTP userspace UDP BBR/Brutal, [`perf.win`](/docs/config/perf/#perf-win) | Unprivileged |
| `proxy.tun` (Wintun + `smoltcp`/`mixed`/`system` + `iphlpapi` + dynamic WFP isolation and port-53 guard), processes of other users/system | Administrator (TUN also needs official `wintun.dll` 0.14.1 in the directory of `calibox-core.exe`) |
| [`adtp-ftcp`](/docs/protocols/adtp/#windows-driver) | Administrator, plus WinDivert or `ftcp-win.sys` in the directory of `calibox-core.exe` |
| [`syn-bait`](/docs/config/outbounds/direct-lab/#syn-bait) of `direct-lab` | Administrator, plus WinDivert in the directory of `calibox-core.exe` |
| [`tcp-congestion`](/docs/config/outbounds/direct/#tcp-congestion) of outbounds | Administrator, plus `tcp-cc-win.sys` in the directory of `calibox-core.exe` |
| `tcp-congestion` of inbounds, `tproxy`, `linux.auto-redirect`, `routing-mark`/`FWMARK`, `UID`/`GID` | Linux/Android only; controlled via `config.on-unprivileged` |

Windows Service (SCM) example:

```powershell
sc.exe create calibox-core binPath= "\"C:\calibox\calibox-core.exe\" --service -d C:\ProgramData\calibox -c C:\ProgramData\calibox\config.yaml" start= auto
sc.exe start calibox-core
sc.exe control calibox-core paramchange   # Hot-reload config (equivalent to SIGHUP)
```

## macOS Privileges & Boundaries

| Feature | macOS Behavior |
| --- | --- |
| Normal inbounds (ports `>= 1024`), `interface-name` (`IP_BOUND_IF`/`IPV6_BOUND_IF`), `proxy.system-proxy` (`networksetup`), `PF_ROUTE` network change & sleep-wake watch, `PROCESS-NAME`/`PROCESS-PATH`/`UID`/`GID` (own processes via `libproc`), pings through a `direct` outbound, HY2 and ADTP userspace UDP BBR/Brutal | Unprivileged |
| Privileged ports (`< 1024`), `proxy.tun` (`utun`, `stack: smoltcp`, `NET_RT_DUMP2`/`route`, `auto-route-lan`, `networksetup` DNS takeover), processes of other users | `root` (`sudo`) |
| `lfp` inbound, `adtp-ftcp`/`adtp-ftcp-tls`, `tsubasa` `faketcp`, `tcp-congestion`, `tproxy`, `linux.auto-redirect`, `routing-mark`/`FWMARK` | Unsupported on macOS (`tsubasa` `auto` pins to UDP; others controlled via `config.on-unprivileged`) |

## Build

The release profile sets `lto = "thin"`, `codegen-units = 1` and `strip = "symbols"`. For local tests, `--profile release-fast` builds faster, without LTO.

Every release is built with `tools/release/build.sh <target>`, where the target is `linux`, `macos`, `windows` or `android` with `-x86_64` or `-arm64`. A tag that matches `VERSION`, such as `alpha-v0.1.7`, builds, tests and publishes all of them. Every target comes in two editions: packages without a suffix do not contain `tsubasa` and may be used commercially, those with `-noncommercial` contain it and may not. The commands below do the same by hand.

```sh
# Static Linux x86-64 musl, needs no glibc
rustup target add x86_64-unknown-linux-musl
systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% \
  env REALGCC=/usr/bin/gcc CC_x86_64_unknown_linux_musl=musl-gcc \
  TARGET_LD="/usr/bin/musl-gcc -static -Wl,--defsym=_dl_find_object=0" \
  cargo build --release --locked --target x86_64-unknown-linux-musl --bin calibox-core -j 12
```

```sh
# macOS Apple Silicon / Intel (see examples/macos.yaml)
tools/release/build.sh macos-arm64 standard
tools/release/build.sh macos-x86_64 standard
```

```sh
# Windows x86-64 (native MSVC, requires NASM and CMake; see examples/windows.yaml)
cargo build --release --locked --bin calibox-core

# Cross-compile Windows x86-64 GNU from Linux (zero external MinGW DLL dependencies)
rustup target add x86_64-pc-windows-gnu
systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% \
  cargo build --release --locked --target x86_64-pc-windows-gnu --bin calibox-core -j 12

# Package it, with the WinDivert files that adtp-ftcp and syn-bait need
tools/package-windows.py target/x86_64-pc-windows-gnu/release/calibox-core.exe calibox-core-windows-x86_64.zip
```

```sh
# Android ARM64 (API 29+)
rustup target add aarch64-linux-android
ndk="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CC_aarch64_linux_android="$ndk/aarch64-linux-android29-clang"
export AR_aarch64_linux_android="$ndk/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
mkdir -p target
printf 'ifneq ($(findstring luajit-build/src,$(CURDIR)),)\n.DEFAULT_GOAL := libluajit.a\nendif\n' > target/luajit-library.mk
export MAKEFILES="$PWD/target/luajit-library.mk"
export TARGET_AR="$ndk/llvm-ar rcus"

cargo rustc --locked --release --lib --crate-type cdylib --target aarch64-linux-android -- \
  -C link-arg="$("$CC_aarch64_linux_android" --print-libgcc-file-name)"
"$ndk/llvm-strip" -o target/libcalibox.so target/aarch64-linux-android/release/libcalibox.so
```

The checks are `cargo test --workspace`, `cargo fmt --all -- --check`, and `cargo clippy --workspace --all-targets -- -D warnings`.
