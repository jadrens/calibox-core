<p align="center">
  <img src="docs/assets/calibox-icon.svg" width="112" height="112" alt="calibox-core icon">
</p>
<h1 align="center">calibox-core</h1>
<p align="center"><strong>面向 Linux 与 Android 的高性能 Rust 原生代理内核</strong></p>
<p align="center">
  <a href="https://jadrens.github.io/calibox-core/"><img src="https://img.shields.io/badge/Docs-Online-0A66C2" alt="Online Docs"></a>
  <a href="https://github.com/jadrens/calibox-core/actions/workflows/deploy-docs.yml"><img src="https://github.com/jadrens/calibox-core/actions/workflows/deploy-docs.yml/badge.svg?branch=main" alt="Deploy Docs"></a>
  <img src="https://img.shields.io/badge/Rust-2024%20Edition-DEA584?logo=rust&logoColor=white" alt="Rust 2024">
  <img src="https://img.shields.io/badge/Platforms-Linux%20%7C%20Android%20arm64-3DDC84" alt="Linux | Android arm64">
</p>
<p align="center">
  <a href="https://jadrens.github.io/calibox-core/">在线文档</a> ·
  <a href="docs/configuration.md">配置手册</a> ·
  <a href="docs/adtp.md">ADTP 规范</a> ·
  <a href="docs/contracts.md">模块契约</a>
</p>

`calibox-core` 是一个进程内完成协议处理、DNS 租约、流量嗅探、规则路由与控制面的 Rust 2024 代理内核，覆盖 Linux 桌面/服务端以及 Android ARM64 原生 CLI 与 `VpnService` 宿主接入。客户端通过内置 DNS 获取 Fake-IP，连接到达内核后还原域名、按序匹配规则与策略组，并在单条 TCP 连接或 UDP 会话生命周期内锁定选中的出站；DNS 缓存仅存储地址与域名的映射关系。

## 核心特性

- **ADTP 自适应传输（`calibox-adtp`）**：10 字节统一基础头 + 按需 TLV 扩展，支持 `adtp-udp`（标准 UDP）、`adtp-ftcp-mimic`（Linux eBPF TCX/XDP 20B Fake-TCP）与 `adtp-ftcp-tun`（用户态点对点 TUN + Netlink `nf_tables` NAT Fake-TCP）三种封装；`cid & 1` 硬隔离默认纠错模式（`mode: fec`，二维 `UtilityOptimizer` + `dial ∈ [-100, 100]` 连续调控与零丢包抑制）与显式重传模式（`mode: retransmit`，零 FEC 分配 + RACK-TLP + `BBRv3`/`Copa`）。默认零加密数据面 `cipher: none` 并支持可选 BLAKE3 PSK 握手认证及显式 AEAD。
- **VLESS + DirTLS / REALITY / Vision / PQ 加密与 XHTTP**：统一通过 `transport.type` 切换 `dirtls-reality-vision`、`reality-vision`、`tls`、`ws`、`wss`、`xhttp`、`adtp-*` 与 `tcp`；支持 TLS 1.3 直通与 REALITY/Vision 自动回落、X25519MLKEM768 混合密钥交换、ML-DSA-65 证书扩展、原地升级（`UpgradeTag`）及后量子加密。
- **Hysteria 2（`calibox-hy2`）**：基于 Quinn / rustls / h3，支持早期 TCP 数据、端口跳跃、Brutal / Force-Brutal 拥塞控制协商、`security.type: obfs`（Salamander）混淆及入站 `security.type: masque`（`404` / `string` / `file` / `proxy`）伪装。
- **Shadowsocks / SS2022（`calibox-ss`）**：完整支持标准 SIP004 与 SIP022，并提供面向弱 CPU 设备的轻量高速扩展套件（`chacha8-lite`、`chacha8-ietf-poly1305`、`chacha12-ietf-poly1305` 及对应 `2022-blake3-*` 变体，仅 Calibox 互通）；统一通过 `transport` 接入 `simple-obfs`、`v2ray-plugin`、外部 SIP003 插件与 ADTP 传输，出站支持 UoT v1/v2。
- **Linux TUN 与系统路由（`calibox-tun` / `calibox-linux`）**：支持 `smoltcp`（默认）、`mixed` 与 `system` 三层协议栈；纯内核 `NETLINK_ROUTE` 自动策略路由（`enable-auto-route`）、`NETLINK_NETFILTER` `nf_tables` 透明 TCP 重定向（`enable-auto-redirect`）、接口与 UID 排除、`systemd-resolved` D-Bus 自动接管与重启自愈，以及本机套接字归属查询和 GNOME 系统代理管理。
- **双栈 DNS 与 Fake-IP（`calibox-dns`）**：上游支持 UDP、TCP、DoT（`tls://`）、DoH（`https://` / `http://`）、DoQ（`quic://`）与 `system`；SQLite 持久化双栈（A/AAAA）Fake-IP 租约池，支持满池淘汰策略（`reject`/`fifo`/`lru`/`lfu`）、静态 Hosts 及 `enable-dns-hijack` 透明 53 端口接管。
- **协议嗅探（`calibox-sniffer`）**：从新建 TCP 连接与 UDP 会话首包负载中提取 TLS / HTTP / QUIC 真实域名，用于规则匹配与可选目标覆盖。
- **LuaJIT 可编程路由与策略组（`calibox-route` / `calibox-group`）**：离线解析 Clash/Mihomo 风格有序规则与内嵌 LuaJIT（`mlua`）脚本选路，匹配期零网络与零磁盘访问；配合嵌套 `select` 策略组持久化与全局共享 `users` 字节额度。
- **本地 MITM 抓包与改写（`calibox-mitm`）**：内置 CA 管理、请求/响应匹配器、流量抓包存储与重写引擎。
- **WebAPI 控制器（`calibox-webapi`）**：基于 axum 的 Clash 兼容 HTTP / WebSocket 控制面，提供连接管理、策略组持久化切换、DNS 调试、延迟历史、实时日志与内存曲线。
- **Android 原生接入**：支持 ARM64 原生 CLI 按 UID / 进程名 / 可执行路径选路，并提供 [`include/calibox.h`](include/calibox.h) C 接口供 APK `VpnService` 传入 `tun_fd` 并注册出站保护与 UID/包名回调。

## 18-Crate 架构总览

工作区共包含 18 个 crate（位于 `crates/*`），与根程序 `calibox-core`（`src/engine.rs` 统一调度）协作：

| 目录 | Crate 名称 | 职责说明 | 文档 |
| --- | --- | --- | --- |
| `crates/core` | `calibox-transport` | 传输抽象：`Flow`、`Handler`、异步流、拨号器、Happy Eyeballs、ICMP/UDP/splice 辅助 | — |
| `crates/config` | `calibox-config` | YAML 配置模型、严格校验、全局 `users` 与分级 `perf` 参数解析 | — |
| `crates/inbound` | `calibox-inbound` | 入站协议注册、监听生命周期调度与 Linux `tproxy` 入站 | — |
| `crates/outbound` | `calibox-outbound` | 出站协议注册与内置 `direct` / `reject` 出口 | — |
| `crates/group` | `calibox-group` | 嵌套 `select` 策略组、切换行为与 SQLite 持久化 | — |
| `crates/adtp` | `calibox-adtp` | ADTP v1 协议栈：10B 基础头、`UtilityOptimizer`、FEC/重传双模式、eBPF/TUN/UDP 封装 | — |
| `crates/dirtls` | `calibox-dirtls` | VLESS 协议与统一 `transport`（DirTLS、REALITY/Vision、TLS、WS/WSS、XHTTP、ADTP） | [README](crates/dirtls/README.md) |
| `crates/reality` | `calibox-reality` | REALITY TLS 1.3 记录层与握手、X25519MLKEM768、ML-DSA-65、Chrome 155 指纹与原地升级 | [README](crates/reality/README.md) |
| `crates/hy2` | `calibox-hy2` | Hysteria 2 入/出站、Brutal/Force-Brutal、端口跳跃、Salamander 与 MASQUE 伪装 | [README](crates/hy2/README.md) |
| `crates/ss` | `calibox-ss` | Shadowsocks / SS2022 入/出站、低 CPU 扩展套件、`transport` 插件与 UoT v1/v2 | [README](crates/ss/README.md) |
| `crates/proxy` | `calibox-proxy` | HTTP/1、HTTPS、SOCKS5 与单端口 `mixed` 入/出站协议实现 | [README](crates/proxy/README.md) |
| `crates/dns` | `calibox-dns` | SQLite Fake-IP 双栈租约池、UDP/TCP/DoT/DoH/DoQ 上游解析与透明劫持 | [README](crates/dns/README.md) |
| `crates/route` | `calibox-route` | 离线有序规则解析与内嵌 LuaJIT 可编程选路引擎 | [README](crates/route/README.md) |
| `crates/sniffer` | `calibox-sniffer` | TCP / UDP 首包 TLS、HTTP、QUIC 协议嗅探与域名提取 | [README](crates/sniffer/README.md) |
| `crates/mitm` | `calibox-mitm` | 本地 MITM CA、规则匹配、流量抓包、重写与存储 | — |
| `crates/tun` | `calibox-tun` | 跨平台三层 TUN（`smoltcp`/`mixed`/`system`）、Netlink 自动路由、`nf_tables` 与 `systemd-resolved` 集成 | [README](crates/tun/README.md) |
| `crates/linux` | `calibox-linux` | Linux/Android 本机套接字归属（UID/进程/路径）查询与 GNOME 系统代理管理 | [README](crates/linux/README.md) |
| `crates/webapi` | `calibox-webapi` | 基于 axum 的 Clash 兼容 HTTP/WebSocket 控制面与可观测性接口 | [README](crates/webapi/README.md) |

## 快速开始

### Linux 回环运行

在仓库根目录使用 Rust 2024 工具链（构建依赖包含 AWS-LC 与 SQLite 原生代码）：

```sh
cargo build --locked
target/debug/calibox-core --check -c examples/linux.yaml
target/debug/calibox-core -c examples/linux.yaml
```

[`examples/linux.yaml`](examples/linux.yaml) 默认仅监听回环地址且策略组选择 `DIRECT`：

- HTTP 代理：`127.0.0.1:17890`
- SOCKS5 代理：`127.0.0.1:17891`
- Mixed 代理：`127.0.0.1:17897`
- DNS（UDP/TCP）：`127.0.0.1:11053`
- 控制 API：`127.0.0.1:19090`

在另一个终端验证 DNS 解析与控制器状态：

```sh
dig @127.0.0.1 -p 11053 example.org A +short
dig @127.0.0.1 -p 11053 example.org A +tcp +short
curl -fsS http://127.0.0.1:19090/proxies/default
```

发送 `Ctrl+C` 或 `SIGTERM` 可正常退出。排查选路行为时可使用 `RUST_LOG=calibox=debug` 启动。

### Android CLI 与 VpnService 接入

- **原生 CLI**：参考 [`examples/android.yaml`](examples/android.yaml) 启动，客户端通过回环 SOCKS5 接入，内核按源连接 UID、进程名或可执行路径匹配规则。
- **VpnService 宿主**：通过 [`include/calibox.h`](include/calibox.h) 提供的 C 接口传入 `tun_fd`，并注册出站套接字保护（`protect`）及 UID / 包名回调。构建方式、权限与协议栈约束详见 [Android 接入](docs/configuration.md#android)。

## 构建与测试

```sh
cargo fmt --all --check
cargo check --workspace --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

> 在资源受限或共享构建机上编译时，建议配合系统 cgroup 资源限制并行度，避免原生依赖（如 AWS-LC、SQLite、LuaJIT）编译占满 CPU 与内存。

## 在线文档站与相关文档

- [在线文档站（GitHub Pages）](https://jadrens.github.io/calibox-core/)
- [文档站源码说明（docs/site/README.md）](docs/site/README.md)
- [配置手册与运维指南（docs/configuration.md）](docs/configuration.md)
- [ADTP v1 协议规范与部署手册（docs/adtp.md）](docs/adtp.md)
- [ADTP 优化器与设计文档（docs/adtp_optimizer_and_ml_design.md）](docs/adtp_optimizer_and_ml_design.md)
- [模块契约（docs/contracts.md）](docs/contracts.md)
