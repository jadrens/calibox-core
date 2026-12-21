<p align="center">
  <img src="docs/assets/calibox-icon.svg" width="96" height="96" alt="calibox-core">
</p>
<h1 align="center">calibox-core</h1>
<p align="center">用 Rust 写的代理内核，跑在 Linux 和 Android arm64 上</p>
<p align="center">
  <a href="https://jadrens.github.io/calibox-core/"><img src="https://img.shields.io/badge/Docs-Online-0A66C2" alt="Online Docs"></a>
  <a href="https://github.com/jadrens/calibox-core/actions/workflows/deploy-docs.yml"><img src="https://github.com/jadrens/calibox-core/actions/workflows/deploy-docs.yml/badge.svg?branch=main" alt="Deploy Docs"></a>
  <img src="https://img.shields.io/badge/Rust-2024%20Edition-DEA584?logo=rust&logoColor=white" alt="Rust 2024">
  <img src="https://img.shields.io/badge/Platforms-Linux%20%7C%20Android%20arm64-3DDC84" alt="Linux | Android arm64">
</p>

calibox-core 是 [Calibox](https://github.com/jadrens/calibox) 的内核，用 Rust 从头实现，不调用 Xray 或 Mihomo。

它主要解决两件事：

1. **在差网络下跑得动**：高丢包、抖动大、UDP 被限速、长距离高延迟的线路。为此做了自己的传输协议 ADTP。
2. **少做无用功**：减少重复加密、多余的握手往返和用户态拷贝，同时保持和 Xray 等现有实现互通。

只支持 Linux 和 Android arm64，所以可以直接用 eBPF、Netlink、nftables、`splice(2)` 这些内核能力，不考虑跨平台的折中。

文档：<https://jadrens.github.io/calibox-core/>（仓库内：[中文](docs/zh/config/overview.md) / [English](docs/en/config/overview.md)）

## 主要特点

### ADTP：针对弱网的传输层

ADTP 是 calibox-core 自己设计的 UDP 传输协议，可以放在 VLESS、SS2022 等协议下面使用。

- 两种模式：**FEC 模式**用前向纠错补丢包，不等重传，适合实时性要求高或丢包重的线路；**重传模式**不做纠错，配 BBRv3 / Copa / Brutal 等拥塞控制。两种模式完全分开实现，互不影响。
- FEC 冗余量根据实际丢包自动调整，链路干净时冗余会降到接近 0。`dial` 参数（-100 到 100）用来在"省流量"和"低延迟"之间取舍。
- 上层协议已经加密时，ADTP 默认不再加一层加密，省掉重复的开销。
- 三种载体：普通 UDP；伪装成 TCP 的 `adtp-ftcp-mimic`（用 eBPF 在网卡上直接把 UDP 改写成 TCP，绕开 UDP 限速）；以及不需要 eBPF 的 `adtp-ftcp-tun`。
- 纠错编码用了 SIMD（AVX2 / SSE2 / NEON）加速。

详细设计见 [ADTP](docs/zh/protocols/adtp.md)，测试数据见 [性能基准](docs/zh/other/benchmarks.md)。

### DirTLS：更省的 VLESS + REALITY

在兼容 Xray 的 REALITY / Vision / XHTTP / 后量子加密的基础上，新增了 `dirtls-reality-vision` 传输：

- 目标网站本身是 TLS 1.3 时，直接复用已有连接转发，避免 TLS 套 TLS 和额外的往返。
- 目标只支持 TLS 1.2 时，在原连接上原地升级成 REALITY，不需要重新建连。
- 非法探测会原样回落到伪装站点。
- Linux 下符合条件的连接会切到 `splice(2)` 零拷贝转发。

见 [VLESS / DirTLS](docs/zh/protocols/dirtls.md)。

### 其他协议上的改动

- **Hysteria 2**：多种拥塞控制（BBR 多档、Brutal 等）、端口跳跃、Salamander 混淆、MASQUE 伪装。
- **Shadowsocks / SS2022**：除了标准加密套件，还加了一些更轻量的 ChaCha8/12 套件（只能 Calibox 两端互通），支持 UoT 和插件。

### 一个进程里的完整功能

- 入站：HTTP、SOCKS5、mixed、透明代理（tproxy）、TUN
- DNS：Fake-IP（IPv4/IPv6），上游支持 UDP / TCP / DoT / DoH / DoQ
- 路由：按顺序匹配规则，也可以用 LuaJIT 脚本选路；首包嗅探 HTTP / TLS / QUIC 域名
- TUN：`smoltcp` / `mixed` / `system` 三种栈，Linux 下自动配好策略路由和 nftables，退出时自动清理
- MITM：本地 CA、HTTPS 解密、抓包和重写
- 控制 API：兼容 Clash，可以接 Yacd 之类的面板
- Android：编译成动态库，由 App 通过 C 接口传入 TUN fd

## 配置

配置文件是 YAML，顶层一共 14 个字段，写错字段名会直接报错：

```
config  perf  stats  api  users  inbounds  outbounds
groups  dns  sniffer  mitm  capture  proxy  route
```

其中 `inbounds` 和 `route` 必填。每个字段的说明见 [配置概览](docs/zh/config/overview.md)。

## 构建和运行

需要 Rust 2024 工具链。构建会编译 AWS-LC、SQLite 和 LuaJIT，比较吃 CPU 和内存。

```sh
cargo build --locked

# 只检查配置
target/debug/calibox-core --check -c examples/linux.yaml

# 运行
target/debug/calibox-core -c examples/linux.yaml
```

[`examples/linux.yaml`](examples/linux.yaml) 只监听本机，默认全部直连：

| 服务 | 地址 |
| :--- | :--- |
| HTTP | `127.0.0.1:17890` |
| SOCKS5 | `127.0.0.1:17891` |
| Mixed | `127.0.0.1:17897` |
| DNS | `127.0.0.1:11053` |
| Web API | `127.0.0.1:19090` |

跑起来以后可以这样试一下：

```sh
dig @127.0.0.1 -p 11053 example.org A +short
curl -fsS http://127.0.0.1:19090/proxies/default
```

测试和检查：

```sh
cargo test --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Android 上由宿主 App 通过 [`include/calibox.h`](include/calibox.h) 传入 `tun_fd`，并注册 `protect` 和 UID/包名查询回调。

## 目录结构

| 目录 | 内容 |
| :--- | :--- |
| `crates/core` | 基础类型、拨号器、流处理 |
| `crates/config` | 配置解析和校验 |
| `crates/inbound` / `crates/outbound` | 入站、出站注册和生命周期 |
| `crates/group` | 策略组 |
| `crates/adtp` | ADTP 协议 |
| `crates/dirtls` / `crates/reality` | VLESS、REALITY、各种传输层 |
| `crates/hy2` | Hysteria 2 |
| `crates/ss` | Shadowsocks / SS2022 |
| `crates/proxy` | HTTP / SOCKS5 / mixed |
| `crates/dns` | DNS 和 Fake-IP |
| `crates/route` | 规则路由和 Lua 脚本 |
| `crates/sniffer` | 域名嗅探 |
| `crates/mitm` | MITM 和抓包 |
| `crates/tun` | TUN 和 Linux 路由配置 |
| `crates/linux` | Linux 下的进程识别、系统代理 |
| `crates/webapi` | 控制 API |

部分 crate 目录下有单独的 README。整体架构见 [架构与构建](docs/zh/other/architecture.md)。

## 性能

ADTP 和各协议的测试数据、测试方法和已知不足都放在 [性能基准](docs/zh/other/benchmarks.md) 里。
