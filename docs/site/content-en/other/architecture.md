---
title: Architecture & Build
sidebar_position: 4
---

# Architecture & Build

`calibox-core` is written in Rust 2024 Edition. It consists of 24 workspace crates (`crates/*`) and 1 root runtime crate (`src/`). The shared ABI (`Flow`, `Stream`, `Handler`) is defined in `crates/core/src/lib.rs`.

## Data Flow

```text
Client / Kernel
  ├─ TCP/UDP 53 (enable-dns-hijack) ─► calibox-dns (Fake-IP 198.18.0.0/15, 2001:2::/64)
  └─ Inbounds / proxy.tun
       ▼
     Engine
       1. Fake-IP or redir-host restore
       2. Sniffer (HTTP / TLS / QUIC)
       3. UID / process lookup (strict / always)
       4. Route / LuaJIT (first-match)
       5. Group resolve (select / dialer)
       6. MITM (matched hosts only)
       ▼
     DIRECT (SO_MARK=2026) | REJECT | Proxy Outbounds (ss/ss2022/hy2/vless/wireguard/tailscale)
```

## Crate Layering

| Layer | Crates | Role |
| --- | --- | --- |
| L0 Contracts & Engines | `calibox-transport` (`crates/core`), `calibox-reality`, `calibox-group`, `calibox-sniffer`, `calibox-route`, `calibox-qos`, `calibox-mitm`, `calibox-webapi` | ABI, REALITY, groups, sniffing, rules/LuaJIT, MITM, controller |
| L1 Platform & Transport | `calibox-linux`, `calibox-tun`, `calibox-proxy`, `calibox-dns`, `calibox-hy2`, `calibox-adtp`, `calibox-wireguard`, `calibox-tailscale`, `calibox-bpf`, `calibox-tcp-cc`, `calibox-sock-owner` | Linux capabilities, TUN/Netlink, local proxy, DNS, HY2, ADTP, WireGuard, Tailscale, eBPF |
| L2 Config & Protocols | `calibox-config`, `calibox-dirtls`, `calibox-ss` | 15-block YAML schema, VLESS/DirTLS/XHTTP, SS/SS2022 |
| L3 Assembly | `calibox-inbound`, `calibox-outbound` | Inbound listener factory (`tproxy`), outbound builder & chaining |
| L4 Runtime | `calibox-core` (`src/`) | Engine, reload, dialer graph, metering, SQLite, CLI, Android ABI |

The runtime follows these rules:

- A failed proxy dial never falls back to `DIRECT`.
- `dialer-proxy` chains have a maximum depth of `16`. They are resolved from lock-free snapshots.
- On Unix, `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM` trigger a 250 ms backoff window. Existing connections keep running.

## Linux Capabilities

| Feature | Capability |
| --- | --- |
| High-port inbounds, `adtp-udp`, `proxy.tun.file-descriptor` | Unprivileged |
| Ports `< 1024` | `CAP_NET_BIND_SERVICE` |
| `interface-name` (`SO_BINDTODEVICE`) | `CAP_NET_RAW` |
| `routing-mark` (`SO_MARK`) | `CAP_NET_ADMIN` or `CAP_NET_RAW` |
| `proxy.tun` device / `auto-route` / `auto-redirect` / `tproxy` / `adtp-ftcp-tun` | `CAP_NET_ADMIN` |
| `adtp-ftcp-mimic` (eBPF `TCX`/`XDP`) | `CAP_BPF` + `CAP_NET_ADMIN` (+ `CAP_NET_RAW`) |
| `cb_bbr*` / `cb_brutal` (eBPF `struct_ops`) | root, `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN` |
| eBPF process lookup ([`perf.route`](/docs/config/perf/#perf-route)) | `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN` |
| Process names of other users | `CAP_SYS_PTRACE` (+ `CAP_DAC_READ_SEARCH` without eBPF) |

## systemd Unit

```ini
[Unit]
Description=calibox-core
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/usr/local/bin/calibox-core --check -c /etc/calibox/config.yaml
ExecStart=/usr/local/bin/calibox-core -c /etc/calibox/config.yaml
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_BPF CAP_PERFMON
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_BPF CAP_PERFMON
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
```

## Build

The release profile sets `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`.

```sh
# Static Linux x86-64 musl
rustup target add x86_64-unknown-linux-musl
systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% \
  env REALGCC=/usr/bin/gcc CC_x86_64_unknown_linux_musl=musl-gcc \
  TARGET_LD="/usr/bin/musl-gcc -static -Wl,--defsym=_dl_find_object=0" \
  cargo build --release --locked --target x86_64-unknown-linux-musl --bin calibox-core -j 12
```

The checks are `cargo test --workspace`, `cargo fmt --all -- --check`, and `cargo clippy --workspace --all-targets -- -D warnings`.
