---
title: 架构与构建
sidebar_position: 4
---

# 架构与构建

`calibox-core` 使用 Rust 2024 Edition 编写，由 24 个独立 crate（`crates/*`）与 1 个根装配包（`src/`）组成．各 crate 共用的 ABI 定义在 `crates/core/src/lib.rs` 中，包括 `Flow`、`Stream` 和 `Handler`．

## 数据流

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

## Crate 分层

| 层级 | Crates | 说明 |
| --- | --- | --- |
| L0 契约与独立内核 | `calibox-transport` (`crates/core`), `calibox-reality`, `calibox-group`, `calibox-sniffer`, `calibox-route`, `calibox-qos`, `calibox-mitm`, `calibox-webapi` | 共享 ABI、REALITY、策略组、嗅探、规则/LuaJIT、MITM、控制器 |
| L1 平台与基础传输 | `calibox-linux`, `calibox-tun`, `calibox-proxy`, `calibox-dns`, `calibox-hy2`, `calibox-adtp`, `calibox-wireguard`, `calibox-tailscale`, `calibox-bpf`, `calibox-tcp-cc`, `calibox-sock-owner` | Linux 能力、TUN/Netlink、本地代理、DNS、HY2、ADTP、WireGuard、Tailscale、eBPF |
| L2 配置与复合协议 | `calibox-config`, `calibox-dirtls`, `calibox-ss` | 15 块 YAML 模型、VLESS/DirTLS/XHTTP、SS/SS2022 |
| L3 协议装配 | `calibox-inbound`, `calibox-outbound` | 入站监听工厂（含 `tproxy`）、出站构造与拨号链注入 |
| L4 根运行时 | `calibox-core` (`src/`) | 引擎、热重载、拨号调度、计量、SQLite 状态、CLI、Android C ABI |

运行时遵循以下规则：

- 代理拨号失败时不会回退到 `DIRECT`．
- `dialer-proxy` 链路的最大长度为 `16`．转发时读取快照，不加锁．重载时只复用路径未变的节点．
- 在 Unix 上遇到 `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM` 时，进入 250 ms 的退避窗口．已有连接不受影响．
- 在 Linux 上，裸 `DIRECT` TCP 与符合条件的 DirTLS 流使用 `splice(2)` 零拷贝转发．

## Linux Capabilities 矩阵

| 功能 | 权限 |
| --- | --- |
| 高位端口普通入站、`adtp-udp`、`proxy.tun.file-descriptor` | 无需特权 |
| 低位端口（`< 1024`） | `CAP_NET_BIND_SERVICE` |
| `interface-name`（`SO_BINDTODEVICE`） | `CAP_NET_RAW` |
| `routing-mark`（`SO_MARK`） | `CAP_NET_ADMIN` 或 `CAP_NET_RAW` |
| `proxy.tun` 自建设备 / `auto-route` / `auto-redirect` / `tproxy` / `adtp-ftcp-tun` | `CAP_NET_ADMIN` |
| `adtp-ftcp-mimic`（eBPF `TCX`/`XDP`） | `CAP_BPF` + `CAP_NET_ADMIN`（+ `CAP_NET_RAW`） |
| `cb_bbr*` / `cb_brutal` (eBPF `struct_ops`) | root, `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN` |
| eBPF 进程查找（[`perf.route`](/docs/config/perf/#perf-route)） | `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN` |
| 其他用户的进程名 | `CAP_SYS_PTRACE`（无 eBPF 时另需 `CAP_DAC_READ_SEARCH`） |

## systemd 服务模板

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

## 构建

根 `Cargo.toml` 的 release profile 设置了 `lto = "thin"`、`codegen-units = 1` 和 `strip = "symbols"`．

```sh
# 静态 Linux x86-64 musl（无 glibc 版本依赖）
rustup target add x86_64-unknown-linux-musl
systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% \
  env REALGCC=/usr/bin/gcc CC_x86_64_unknown_linux_musl=musl-gcc \
  TARGET_LD="/usr/bin/musl-gcc -static -Wl,--defsym=_dl_find_object=0" \
  cargo build --release --locked --target x86_64-unknown-linux-musl --bin calibox-core -j 12
```

```sh
# Android ARM64（API 29+）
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

验证时运行 `cargo test --workspace`、`cargo fmt --all -- --check` 和 `cargo clippy --workspace --all-targets -- -D warnings`．
