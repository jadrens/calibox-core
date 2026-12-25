---
title: Architecture & Build
sidebar_position: 4
---

# Architecture & Build

`calibox-core` is written in Rust 2024 Edition. It consists of 28 crates in `crates/` and the root crate in `src/`. The types that all crates share (`Flow`, `Target`, `Stream`, `Handler`, `Upstream`) are defined in `crates/core`.

## Data Flow

```text
Client / Kernel
  ├─ TCP/UDP 53 (enable-dns-hijack) ─► calibox-dns (Fake-IP 198.18.0.0/15, 2001:2::/64)
  └─ Inbounds / proxy.tun
       ▼
     Engine
       1. Fake-IP or redir-host restore
       2. Sniffer: domain (HTTP / TLS / QUIC)
       3. Route rules / LuaJIT, first match, with lookups on demand
       4. Group resolve (select)
       5. MITM / capture, if turned on
       6. Dial, through the dialer-proxy chain; QoS, quota and traffic counters
       ▼
     DIRECT | REJECT | Outbounds (http(s) / socks5 / ss / ss2022 / hy2 / vless / adtp / wireguard / tailscale / direct-lab)
```

In step 3, the engine looks something up only when a connection reaches a rule that needs it:

| Rule needs | What happens |
| --- | --- |
| Process, UID, GID or mark | Lookup with eBPF, or in `/proc` |
| GeoIP, GeoSite or ASN data | Loaded from the file, once |
| Protocol, or a domain from the sniffer | Detected from the first data of the client |
| IP of a domain | DNS query, up to 5 s |

[`perf.route`](/docs/config/perf/#perf-route) changes this. The sniffer reads a domain that replaces the destination before step 3. The modes `global` and `direct` skip the rules.

## Crate Layering

| Layer | Crates | Role |
| --- | --- | --- |
| L0 Contracts & Engines | `calibox-transport` (`crates/core`), `calibox-reality`, `calibox-group`, `calibox-sniffer`, `calibox-route`, `calibox-qos`, `calibox-mitm`, `calibox-webapi`, `calibox-convert` | Shared types, REALITY, groups, sniffing, rules and LuaJIT, bandwidth and priority, MITM and capture, WebAPI, conversion of Clash, Xray and sing-box files |
| L1 Platform & Transport | `calibox-linux`, `calibox-tun`, `calibox-proxy`, `calibox-dns`, `calibox-chrome-quic`, `calibox-hy2`, `calibox-adtp`, `calibox-wireguard`, `calibox-tailscale`, `calibox-bpf`, `calibox-tcp-cc`, `calibox-sock-owner`, `calibox-direct-lab` | Linux sockets and capabilities, TUN, HTTP and SOCKS5, DNS, HY2, ADTP, WireGuard, Tailscale, eBPF loader, congestion control and process lookup, `direct-lab`, the QUIC handshake of Chrome |
| L2 Config & Protocols | `calibox-config`, `calibox-link`, `calibox-dirtls`, `calibox-ss` | 15-block YAML schema, the shared transports (TLS, WebSocket, XHTTP, `adtp-*`), VLESS/DirTLS, SS/SS2022 |
| L3 Assembly | `calibox-inbound`, `calibox-outbound` | Inbound listener factory (`tproxy`), outbound builder & chaining |
| L4 Runtime | `calibox-core` (`src/`) | Engine, reload, dialer graph, metering, SQLite, CLI, Android ABI |

The runtime follows these rules:

- A failed proxy dial never falls back to `DIRECT`.
- `dialer-proxy` chains have at most `16` nodes. They are read from snapshots, without a lock. A reload only reuses nodes whose chain did not change.
- On Unix, `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM` pause new inbound and outbound connections for 250 ms. Existing connections keep running.
- On Linux, plain `DIRECT` TCP and suitable DirTLS connections are forwarded with `splice(2)`, without copying the data.
- With TUN `auto-route` or `auto-redirect`, all sockets of the core carry the mark `2026` (`routing-mark`), so that its own traffic does not enter the TUN again.

## Adding a Protocol

| Where | What |
| --- | --- |
| `crates/<protocol>` | The protocol itself. Outbounds and inbounds use `Handler`, `Flow` and `Target`. An outbound connects to its server with `Upstream` |
| `crates/config/src/protocol.rs` | A row in `PROTOCOLS`: the name, whether it occupies TCP or UDP ports, whether it can carry UDP, the user credentials, and the file paths in its settings |
| `crates/outbound/src/lib.rs`, `crates/inbound/src/lib.rs` | A build function in each, and a line in the `match` |

The checks for port conflicts and `dialer-proxy`, the fallback without privileges, the dashboard and `users` read this from `PROTOCOLS` and need no change.

A new `adtp-*` transport needs a row in `ADTP` in the same file and one in `CARRIERS` in `crates/link/src/config.rs`. VLESS and Shadowsocks can then both use it.

## Linux Capabilities

| Feature | Capability |
| --- | --- |
| High-port inbounds, `adtp-udp`, `adtp-udp-obfs`, `adtp-udp-quic`, `proxy.tun.file-descriptor` | Unprivileged |
| Ports `< 1024` | `CAP_NET_BIND_SERVICE` |
| `interface-name` (`SO_BINDTODEVICE`) | `CAP_NET_RAW` |
| `routing-mark` (`SO_MARK`) | `CAP_NET_ADMIN` or `CAP_NET_RAW` |
| `proxy.tun` device / `auto-route` / `auto-redirect` / `tproxy` / `adtp-ftcp-tun` | `CAP_NET_ADMIN` |
| `adtp-ftcp-driver` (eBPF `TCX`/`XDP`) | `CAP_BPF` + `CAP_NET_ADMIN` (+ `CAP_NET_RAW`) |
| `adtp-ftcp-raw` (raw sockets + `nf_tables`) | `CAP_NET_RAW` + `CAP_NET_ADMIN` |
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

## Build

The release profile sets `lto = "thin"`, `codegen-units = 1` and `strip = "symbols"`. For local tests, `--profile release-fast` builds faster, without LTO.

```sh
# Static Linux x86-64 musl, needs no glibc
rustup target add x86_64-unknown-linux-musl
systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% \
  env REALGCC=/usr/bin/gcc CC_x86_64_unknown_linux_musl=musl-gcc \
  TARGET_LD="/usr/bin/musl-gcc -static -Wl,--defsym=_dl_find_object=0" \
  cargo build --release --locked --target x86_64-unknown-linux-musl --bin calibox-core -j 12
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
