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

calibox-core 是 [Calibox](https://github.com/jadrens/calibox) 用的内核。入站、出站、DNS、路由、TUN、MITM 和控制 API 都在同一个进程里，不依赖 Xray 或 Mihomo。

文档：<https://jadrens.github.io/calibox-core/>（仓库内：[中文](docs/zh/config/overview.md) / [English](docs/en/config/overview.md)）

## 功能

- 协议：VLESS（REALITY / Vision / TLS / WS / XHTTP）、Hysteria 2、Shadowsocks / SS2022、HTTP、SOCKS5、mixed
- ADTP：自己设计的 UDP 传输协议，支持 FEC 和重传两种模式，说明见 [ADTP](docs/zh/protocols/adtp.md)
- DNS：Fake-IP（IPv4/IPv6），上游支持 UDP / TCP / DoT / DoH / DoQ
- 路由：按顺序匹配规则，也可以用 LuaJIT 脚本选路
- 嗅探：从首包识别 HTTP / TLS / QUIC 的域名
- TUN：`smoltcp` / `mixed` / `system` 三种栈，Linux 下自动配置策略路由和 nftables
- MITM：本地 CA、HTTPS 解密、抓包和重写
- 控制 API：兼容 Clash 的 HTTP / WebSocket 接口，可以直接用 Yacd 之类的面板

各协议的配置项和限制写在文档的「协议」部分，这里不重复了。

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
