---
title: "项目总览与快速开始"
sidebar_position: 1
---

# calibox-core

**面向 Linux 与 Android 的高性能 Rust 原生代理内核。**

`calibox-core` 是一个进程内完成协议处理、DNS 租约、流量嗅探、规则路由与控制面的 Rust 2024 代理内核，覆盖 Linux 桌面/服务端以及 Android ARM64 原生 CLI 与 `VpnService` 宿主接入。客户端通过内置 DNS 获取 Fake-IP，连接到达内核后还原域名、按序匹配规则与策略组，并在单条 TCP 连接或 UDP 会话生命周期内锁定选中的出站；DNS 缓存仅存储地址与域名的映射关系。

## 核心特性

- **ADTP 自适应传输**：10 字节统一基础头 + 按需 TLV 扩展，提供 `adtp-udp`、`adtp-ftcp-mimic`（Linux eBPF TCX/XDP 20B Fake-TCP）与 `adtp-ftcp-tun`（用户态点对点 TUN + Netlink `nf_tables` NAT Fake-TCP）三种封装；通过 `cid & 1` 硬隔离默认纠错模式（`mode: fec`）与显式重传模式（`mode: retransmit`），默认零加密数据面 `cipher: none` 并支持可选 BLAKE3 PSK 握手认证及显式 AEAD。详见 [ADTP v1 协议规范](/docs/protocols/adtp) 与 [优化器设计](/docs/protocols/adtp-optimizer)。
- **VLESS + DirTLS / REALITY / Vision / PQ 与 XHTTP**：统一通过 `transport.type` 切换 `dirtls-reality-vision`、`reality-vision`、`tls`、`ws`、`wss`、`xhttp`、`adtp-*` 与 `tcp`；支持 TLS 1.3 直通与 REALITY/Vision 自动回落、X25519MLKEM768 混合密钥交换、ML-DSA-65 证书扩展、原地升级与后量子加密。详见 [DirTLS 与 REALITY](/docs/protocols/dirtls-reality)。
- **Hysteria 2**：支持早期 TCP 数据、端口跳跃、Brutal / Force-Brutal 拥塞控制协商、Salamander 混淆与入站 MASQUE 伪装。详见 [Hysteria 2](/docs/protocols/hysteria2)。
- **Shadowsocks / SS2022**：完整支持标准 SIP004/SIP022 及面向弱 CPU 设备的轻量高速扩展套件（`chacha8-lite`、`chacha8-ietf-poly1305`、`chacha12-ietf-poly1305` 等，仅 Calibox 互通），统一接入 `simple-obfs`、`v2ray-plugin`、外部 SIP003 插件与 ADTP 传输，出站支持 UoT v1/v2。详见 [Shadowsocks 与 SS2022](/docs/protocols/shadowsocks)。
- **Linux TUN 与系统路由**：支持 `smoltcp`（默认）、`mixed` 与 `system` 协议栈；纯内核 `NETLINK_ROUTE` 自动策略路由、`nf_tables` 透明 TCP 重定向、接口与 UID 排除、`systemd-resolved` D-Bus 自动接管与重启自愈，以及本机套接字归属查询与 GNOME 系统代理管理。详见 [TUN、Linux 与基础代理](/docs/modules/tun-linux-proxy)。
- **双栈 DNS 与 Fake-IP**：上游支持 UDP、TCP、DoT、DoH、DoQ 与 `system`；SQLite 持久化 A/AAAA 双栈 Fake-IP 租约池，支持满池淘汰策略、静态 Hosts 与 `enable-dns-hijack` 透明接管。详见 [DNS 模块](/docs/modules/dns)。
- **嗅探与 LuaJIT 可编程路由**：支持 TLS / HTTP / QUIC 首包域名嗅探、离线有序规则解析、内嵌 LuaJIT 脚本选路、嵌套 `select` 策略组持久化及全局共享 `users` 字节额度。详见 [路由与协议嗅探](/docs/modules/route-sniffer)。
- **MITM 抓包与改写**：内置 CA 管理、规则匹配器、流量抓包存储与重写引擎。详见 [配置手册](/docs/getting-started/configuration)。
- **WebAPI 控制器**：基于 axum 的 Clash 兼容 HTTP / WebSocket 控制面，提供连接管理、策略组持久化切换、DNS 调试、延迟历史、实时日志与内存曲线。详见 [WebAPI 与控制器接口](/docs/modules/webapi)。
- **Android 原生接入**：支持 ARM64 原生 CLI 与 `include/calibox.h` C 接口（供 APK `VpnService` 传入 `tun_fd` 并注册出站保护与 UID/包名回调）。

## 18-Crate 架构总览

工作区共包含 18 个 crate（位于 `crates/*`），由根程序 `calibox-core`（`src/engine.rs`）统一编排：

| 目录 | Crate 名称 | 职责说明 |
| --- | --- | --- |
| `crates/core` | `calibox-transport` | 传输抽象：`Flow`、`Handler`、异步流、拨号器、Happy Eyeballs、ICMP/UDP/splice 辅助 |
| `crates/config` | `calibox-config` | YAML 配置模型、严格校验、全局 `users` 与分级 `perf` 参数解析 |
| `crates/inbound` | `calibox-inbound` | 入站协议注册、监听生命周期调度与 Linux `tproxy` 入站 |
| `crates/outbound` | `calibox-outbound` | 出站协议注册与内置 `direct` / `reject` 出口 |
| `crates/group` | `calibox-group` | 嵌套 `select` 策略组、切换行为与 SQLite 持久化 |
| `crates/adtp` | `calibox-adtp` | ADTP v1 协议栈：10B 基础头、`UtilityOptimizer`、FEC/重传双模式、eBPF/TUN/UDP 封装 |
| `crates/dirtls` | `calibox-dirtls` | VLESS 协议与统一 `transport`（DirTLS、REALITY/Vision、TLS、WS/WSS、XHTTP、ADTP） |
| `crates/reality` | `calibox-reality` | REALITY TLS 1.3 记录层与握手、X25519MLKEM768、ML-DSA-65、Chrome 155 指纹与原地升级 |
| `crates/hy2` | `calibox-hy2` | Hysteria 2 入/出站、Brutal/Force-Brutal、端口跳跃、Salamander 与 MASQUE 伪装 |
| `crates/ss` | `calibox-ss` | Shadowsocks / SS2022 入/出站、低 CPU 扩展套件、`transport` 插件与 UoT v1/v2 |
| `crates/proxy` | `calibox-proxy` | HTTP/1、HTTPS、SOCKS5 与单端口 `mixed` 入/出站协议实现 |
| `crates/dns` | `calibox-dns` | SQLite Fake-IP 双栈租约池、UDP/TCP/DoT/DoH/DoQ 上游解析与透明劫持 |
| `crates/route` | `calibox-route` | 离线有序规则解析与内嵌 LuaJIT 可编程选路引擎 |
| `crates/sniffer` | `calibox-sniffer` | TCP / UDP 首包 TLS、HTTP、QUIC 协议嗅探与域名提取 |
| `crates/mitm` | `calibox-mitm` | 本地 MITM CA、规则匹配、流量抓包、重写与存储 |
| `crates/tun` | `calibox-tun` | 跨平台三层 TUN（`smoltcp`/`mixed`/`system`）、Netlink 自动路由、`nf_tables` 与 `systemd-resolved` 集成 |
| `crates/linux` | `calibox-linux` | Linux/Android 本机套接字归属查询与 GNOME 系统代理管理 |
| `crates/webapi` | `calibox-webapi` | 基于 axum 的 Clash 兼容 HTTP/WebSocket 控制面与可观测性接口 |

## 快速开始

### Linux 回环运行

在工作区根目录使用 Rust 2024 工具链（构建依赖包含 AWS-LC 与 SQLite 原生代码）：

```sh
cargo build --locked
target/debug/calibox-core --check -c examples/linux.yaml
target/debug/calibox-core -c examples/linux.yaml
```

`examples/linux.yaml` 默认仅监听回环地址且策略组选择 `DIRECT`：

- HTTP 代理：`127.0.0.1:17890`
- SOCKS5 代理：`127.0.0.1:17891`
- Mixed 代理：`127.0.0.1:17897`
- DNS（UDP/TCP）：`127.0.0.1:11053`
- 控制 API：`127.0.0.1:19090`

在另一个终端验证 DNS 应答和控制器状态：

```sh
dig @127.0.0.1 -p 11053 example.org A +short
dig @127.0.0.1 -p 11053 example.org A +tcp +short
curl -fsS http://127.0.0.1:19090/proxies/default
```

发送 `Ctrl+C` 或 `SIGTERM` 可正常退出。排查选路行为时可使用 `RUST_LOG=calibox=debug` 启动。

### Android CLI 与 VpnService 接入

- **原生 CLI**：参考 `examples/android.yaml` 启动，手动设置客户端使用回环 SOCKS5，内核按连接所属 UID、进程名或可执行路径匹配规则。
- **VpnService 宿主**：APK 可通过 `include/calibox.h` C 接口传入 `tun_fd`，并注册出站保护、连接 UID 与包名回调。构建命令、权限要求和平台限制详见 [配置手册（Android 接入）](/docs/getting-started/configuration#android)。

## 构建与测试

```sh
cargo fmt --all --check
cargo check --workspace --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

## 文档导航

- [配置手册与运维指南](/docs/getting-started/configuration)
- [ADTP v1 协议规范](/docs/protocols/adtp) · [优化器设计](/docs/protocols/adtp-optimizer)
- [DirTLS / REALITY](/docs/protocols/dirtls-reality) · [Hysteria 2](/docs/protocols/hysteria2) · [Shadowsocks / SS2022](/docs/protocols/shadowsocks)
- [DNS](/docs/modules/dns) · [路由与嗅探](/docs/modules/route-sniffer) · [TUN 与 Linux 代理](/docs/modules/tun-linux-proxy) · [WebAPI](/docs/modules/webapi)
- [模块契约](/docs/architecture/contracts)
