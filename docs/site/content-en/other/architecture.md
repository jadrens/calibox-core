---
title: Architecture & Build
sidebar_position: 3
---

# Architecture & Build

`calibox-core` uses Rust 2024 Edition across **18 workspace crates** (`crates/*`) and **1 root runtime crate** (`src/`). Shared ABI lives in `crates/core/src/lib.rs` (`Flow`, `Stream`, `Handler`).

## Data Flow

```text
Client / Kernel
  ├─ TCP/UDP 53 (enable-dns-hijack) ─► calibox-dns (Fake-IP 198.18.0.0/15, 2001:2::/64)
  └─ Inbounds / proxy.tun
       ▼
     Engine
       1. Fake-IP restore
       2. UID / process lookup (strict / always)
       3. Sniffer (HTTP / TLS / QUIC)
       4. MITM (matched hosts only)
       5. Route / LuaJIT (first-match, offline)
       6. Group resolve (select / dialer)
       ▼
     DIRECT (SO_MARK=2026) | REJECT | Proxy Outbounds (ss/ss2022/hy2/vless)
```

## 18-Crate Layering

| Layer | Crates | Role |
| --- | --- | --- |
| L0 Contracts & Engines | `calibox-transport` (`crates/core`), `calibox-reality`, `calibox-group`, `calibox-sniffer`, `calibox-route`, `calibox-qos`, `calibox-mitm`, `calibox-webapi` | ABI, REALITY, groups, sniffing, rules/LuaJIT, MITM, controller |
| L1 Platform & Transport | `calibox-linux`, `calibox-tun`, `calibox-proxy`, `calibox-dns`, `calibox-hy2`, `calibox-adtp` | Linux capabilities, TUN/Netlink, local proxy, DNS, HY2, ADTP |
| L2 Config & Protocols | `calibox-config`, `calibox-dirtls`, `calibox-ss` | 14-block YAML schema, VLESS/DirTLS/XHTTP, SS/SS2022 |
| L3 Assembly | `calibox-inbound`, `calibox-outbound` | Inbound listener factory (`tproxy`), outbound builder & chaining |
| L4 Runtime | `calibox-core` (`src/`) | Engine, reload, dialer graph, metering, SQLite, CLI, Android ABI |

Key invariants:

- Failed proxy dials **never fall back to `DIRECT`**.
- `dialer-proxy` chains are capped at depth `16` and resolved via lock-free snapshots.
- Unix `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM` trigger a **250 ms** backoff window while existing connections keep running.

## Linux Capabilities

| Feature | Capability |
| --- | --- |
| High-port inbounds, `adtp-udp`, `proxy.tun.file-descriptor` | Unprivileged |
| Ports `< 1024` | `CAP_NET_BIND_SERVICE` |
| `interface-name` (`SO_BINDTODEVICE`) | `CAP_NET_RAW` |
| `routing-mark` (`SO_MARK`) | `CAP_NET_ADMIN` or `CAP_NET_RAW` |
| `proxy.tun` device / `auto-route` / `auto-redirect` / `tproxy` / `adtp-ftcp-tun` | `CAP_NET_ADMIN` |
| `adtp-ftcp-mimic` (eBPF `TCX`/`XDP`) | `CAP_BPF` + `CAP_NET_ADMIN` (+ `CAP_NET_RAW`) |
| Cross-UID `find-process-mode` under `hidepid` | `CAP_SYS_PTRACE` |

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
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_BPF
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_BPF
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
```

## Build

Release profile: `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`.

```sh
# Static Linux x86-64 musl
rustup target add x86_64-unknown-linux-musl
systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% \
  env REALGCC=/usr/bin/gcc CC_x86_64_unknown_linux_musl=musl-gcc \
  TARGET_LD="/usr/bin/musl-gcc -static -Wl,--defsym=_dl_find_object=0" \
  cargo build --release --locked --target x86_64-unknown-linux-musl --bin calibox-core -j 12
```

Checks: `cargo test --workspace`, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`.
