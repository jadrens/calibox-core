<p align="center">
  <img src="docs/assets/calibox-icon.svg" width="96" height="96" alt="calibox-core">
</p>
<h1 align="center">calibox-core</h1>
<p align="center"><a href="https://github.com/jadrens/calibox"><strong>Calibox</strong></a> 的内核。想要图形界面，请直接下载 <a href="https://github.com/jadrens/calibox/releases">Calibox 客户端</a>（Android、Windows、Linux）</p>
<p align="center">
  <a href="https://github.com/jadrens/calibox-core/releases"><img src="https://img.shields.io/github/v/release/jadrens/calibox-core?include_prereleases&label=Release" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--or--later-blue" alt="License: GPL-3.0-or-later"></a>
</p>

calibox-core 是用 Rust 编写的网络代理内核。它接管本机或局域网的流量，按你写的规则决定每条连接直连、拦截，还是经由代理服务器转发。同一个程序既可以做客户端，也可以做服务端。

它和 [Xray](https://github.com/XTLS/Xray-core)、[mihomo](https://github.com/MetaCubeX/mihomo)、[sing-box](https://github.com/SagerNet/sing-box) 属于同一类软件，支持常见的代理协议，并另外实现了三个自研协议：

- **[DirTLS](https://jadrens.github.io/calibox-core/zh/docs/protocols/dirtls/)**：消除 TLS in TLS 特征，减少握手往返和重复加密。[配置方法](https://jadrens.github.io/calibox-core/zh/docs/protocols/dirtls/#qi-yong-dirtls)。
- **[ADTP](https://jadrens.github.io/calibox-core/zh/docs/protocols/adtp/)**：用于丢包高，或对 UDP 限速的线路。
- **[LFP](https://jadrens.github.io/calibox-core/zh/docs/protocols/lfp/)**：极其轻量的 L3 代理协议，避免因 TCP 和 TLS 握手延迟不一致而被识别为代理。

**[文档](https://jadrens.github.io/calibox-core/zh/)** · [教程](https://jadrens.github.io/calibox-core/zh/docs/guide/choose/) · [English docs](https://jadrens.github.io/calibox-core/en/) · [下载](https://github.com/jadrens/calibox-core/releases) · [在线面板](https://cbox.calico.moe) · [面板演示](https://jadrens.github.io/calibox-core/dashboard/)

> [!NOTE]
> 目前只有预发布版（alpha），配置格式和自研协议仍可能变化，升级时请同时更新客户端和服务端。
>
> `main` 分支和[在线文档](https://jadrens.github.io/calibox-core/zh/)对应最近一次发布的版本。新功能在 [`dev`](https://github.com/jadrens/calibox-core/tree/dev) 分支开发，下次发布时才合入 `main`。

## 功能

| | |
| --- | --- |
| **接管流量** | [TUN](https://jadrens.github.io/calibox-core/zh/docs/config/tun/)、TPROXY、[HTTP / HTTPS](https://jadrens.github.io/calibox-core/zh/docs/protocols/http/)、[SOCKS5](https://jadrens.github.io/calibox-core/zh/docs/protocols/socks5/) |
| **代理协议** | [VLESS](https://jadrens.github.io/calibox-core/zh/docs/protocols/vless/)、[Hysteria 2](https://jadrens.github.io/calibox-core/zh/docs/protocols/hysteria2/)、[TUIC v5](https://jadrens.github.io/calibox-core/zh/docs/protocols/tuic/)、[Shadowsocks / SS2022](https://jadrens.github.io/calibox-core/zh/docs/protocols/shadowsocks/)、[AnyTLS](https://jadrens.github.io/calibox-core/zh/docs/protocols/anytls/)、[NaiveProxy](https://jadrens.github.io/calibox-core/zh/docs/protocols/naive/)、[Sudoku](https://jadrens.github.io/calibox-core/zh/docs/protocols/sudoku/)、[LFP](https://jadrens.github.io/calibox-core/zh/docs/protocols/lfp/)、[WireGuard](https://jadrens.github.io/calibox-core/zh/docs/protocols/wireguard/)、[Tsubasa](https://jadrens.github.io/calibox-core/zh/docs/config/outbounds/tsubasa/)，都可以做客户端和服务端。Tsubasa 只包含在 `-noncommercial` 安装包中，不可商用 |
| **VLESS 传输** | [REALITY / Vision / DirTLS](https://jadrens.github.io/calibox-core/zh/docs/protocols/dirtls/)、TLS、WebSocket、XHTTP、ADTP |
| **组网** | [Tailscale / Headscale](https://jadrens.github.io/calibox-core/zh/docs/config/outbounds/tailscale/)（仅客户端） |
| **[路由](https://jadrens.github.io/calibox-core/zh/docs/config/route/)** | 按域名、IP、端口、进程、用户等分流，支持逻辑组合和 Lua 脚本 |
| **[策略组](https://jadrens.github.io/calibox-core/zh/docs/config/group/)** | 手动选择、自动测速、故障转移、负载均衡、链式代理 |
| **[DNS](https://jadrens.github.io/calibox-core/zh/docs/config/dns/)** | Fake-IP、DoH、DoT、DoQ |
| **管理** | [Web API](https://jadrens.github.io/calibox-core/zh/docs/other/webapi/)（兼容 Clash）和面板、[多用户与配额](https://jadrens.github.io/calibox-core/zh/docs/config/users/)、[流量统计](https://jadrens.github.io/calibox-core/zh/docs/config/stats/)、[带宽调度](https://jadrens.github.io/calibox-core/zh/docs/config/qos/) |
| **调试** | [抓包](https://jadrens.github.io/calibox-core/zh/docs/config/capture/)、[HTTP(S) 重写](https://jadrens.github.io/calibox-core/zh/docs/config/mitm/) |

## 安装

从 [Releases](https://github.com/jadrens/calibox-core/releases) 下载对应平台的包：

| 平台 | 架构 | 格式 |
| --- | --- | --- |
| Linux | x86_64、arm64 | `.deb`、`.rpm`、`.tar.gz` |
| Windows | x86_64、arm64 | `.zip` |
| Android | arm64、x86_64 | `.tar.gz`，内含供 App 加载的 `libcalibox.so`，见 [Android](#android) |

每个包都有两种版本，除 tsubasa 外功能相同：

| 文件名 | 商业用途 | tsubasa 协议 |
| --- | --- | --- |
| 不带后缀 | 可以，须遵守 GPL-3.0 | 不含 |
| 带 `-noncommercial` | **不可以** | 包含 |

Linux 上可以直接安装：

```sh
sudo apt install ./calibox-core-*-linux-x86_64.deb   # Debian / Ubuntu
sudo dnf install ./calibox-core-*-linux-x86_64.rpm   # Fedora / RHEL
```

也可以[从源码构建](https://jadrens.github.io/calibox-core/zh/docs/other/architecture/#gou-jian)。

## 快速开始

### 1. 写配置

下面的配置在本机开一个 HTTP / SOCKS5 代理端口，所有流量直连，可以先用来确认程序正常运行。保存为 `config.yaml`：

```yaml
api:
  enable: true
  listen: 127.0.0.1:19090

dns:
  enable: false

inbounds:
  - name: local
    type: mixed
    listen: 127.0.0.1:17897

route:
  - MATCH,DIRECT
```

### 2. 运行

```sh
calibox-core --check -c config.yaml   # 只检查配置
calibox-core -c config.yaml

# 另开一个终端
curl -x http://127.0.0.1:17897 https://example.com
```

通过 `.deb` 或 `.rpm` 安装时，把配置放到 `/etc/calibox/config.yaml`，就可以作为服务运行：

```sh
sudo systemctl enable --now calibox-core
```

### 3. 接上代理服务器

已有 Clash（mihomo）、Xray 或 sing-box 配置时，可以直接转换。不支持的内容会略过，并逐条列出：

```sh
calibox-core convert -o config.yaml clash.yaml
```

没有现成的配置时，按[部署 DirTLS](https://jadrens.github.io/calibox-core/zh/docs/guide/dirtls/) 搭建服务端和客户端，或先看[怎样选择方案](https://jadrens.github.io/calibox-core/zh/docs/guide/choose/)。

各协议的写法见[配置参考](https://jadrens.github.io/calibox-core/zh/docs/config/overview/)，包含全部配置项的参考示例见 [`linux.yaml`](examples/linux.yaml)，Windows 桌面客户端示例见 [`windows.yaml`](examples/windows.yaml)。

### 4. 打开面板

运行内核后，打开在线面板 <https://cbox.calico.moe>，填入 API 地址（例如 `http://127.0.0.1:19090`）和密钥。使用在线面板前，必须在配置中设置 `api.secret`。

也可以[自己构建面板](dashboard/README.md)，由内核在 `/ui/` 提供。

## 性能

数据用 alpha-v0.1.1 测得，来自 GitHub Actions 的共享虚拟机，取多轮中位数，只适合在同一张表内比较。测试方法、完整结果和复现命令见[性能基准](https://jadrens.github.io/calibox-core/zh/docs/other/benchmarks/)。

### DirTLS

目标网站使用 TLS 1.3 时，新建连接少一次往返，数据也不会加密两次：

| | DirTLS | REALITY + Vision | Xray REALITY + Vision |
| --- | ---: | ---: | ---: |
| 新连接首字节（50 ms RTT，直连 154 ms） | **157 ms** | 208 ms | 209 ms |
| 下载吞吐（4 连接） | 16.8 Gbps | 15.5 Gbps | 16.6 Gbps |
| 上传吞吐（4 连接） | **16.7 Gbps** | 16.0 Gbps | 14.5 Gbps |
| 下载 CPU（每 GiB） | 0.48 s | 0.76 s | **0.39 s** |
| 上传 CPU（每 GiB） | **0.48 s** | 0.75 s | 0.91 s |

### 高丢包线路：ADTP 与 tsubasa

往返延迟 120 ms，可用带宽 100 Mbit/s，单连接下载速度（Mbit/s）：

| 每个方向的丢包率 | ADTP<br>UDP | tsubasa<br>UDP | ADTP<br>QUIC 伪装 | tsubasa<br>QUIC 伪装 | ADTP<br>Fake-TCP | tsubasa<br>Fake-TCP |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | 92.4 | **92.6** | 91.6 | **92.5** | 91.2 | **92.0** |
| 1% | 89.5 | **91.8** | 90.5 | **91.2** | 90.1 | **90.9** |
| 5% | 88.5 | **88.8** | **88.9** | 88.7 | 89.5 | **90.2** |
| 10% | **87.0** | 85.4 | **87.6** | 86.7 | 87.4 | **89.3** |
| 20% | **84.0** | 81.1 | **86.0** | 79.9 | 85.7 | **88.0** |
| 30% | **82.3** | 75.5 | **83.2** | 76.3 | 82.7 | **85.0** |

- 丢包不超过 5% 时两者相差不到 3%。丢包更高时，ADTP 的 UDP 和 QUIC 更快，tsubasa 的 Fake-TCP 更快。
- 使用 Fake-TCP 时，ADTP 每 GB 的 CPU 用量是 tsubasa 的四到五成。
- 30% 丢包时，ADTP 的速度波动更大：Fake-TCP 各轮为 74–86 Mbit/s，tsubasa 为 83–86。64 KiB 小文件的响应时间则是 ADTP 更稳定：143–156 ms，tsubasa 为 151–198 ms。

转发 UDP 数据（每秒 200 个 500 字节的报文，线路本身延迟 60 ms），tsubasa 使用 TUN 模式：

| 每个方向的丢包率 | ADTP<br>99% 延迟 | tsubasa<br>99% 延迟 | ADTP<br>实际发送量 | tsubasa<br>实际发送量 |
| ---: | ---: | ---: | ---: | ---: |
| 0% | 60 ms | 60 ms | 1.42 倍 | **1.28 倍** |
| 1% | **61 ms** | 65 ms | **1.56 倍** | 1.82 倍 |
| 5% | **60 ms** | 65 ms | 2.43 倍 | **2.42 倍** |
| 10% | 65 ms | 65 ms | **2.44 倍** | 2.99 倍 |
| 20% | 65 ms | 65 ms | 3.65 倍 | **3.64 倍** |
| 30% | 70 ms | **65 ms** | **3.68 倍** | 4.75 倍 |

丢失的报文基本都能补回，只有 20% 丢包时 ADTP 有一轮漏了 0.12%。

### 与其他内核比较

被测内核只用 1 个 CPU：

| | calibox-core | Concord | mihomo | sing-box | Xray |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTPS 下载（Gbps） | 8.9 | 8.8 | 6.1 | 6.1 | 4.8 |
| SS AES-128 下载（Gbps） | **7.4** | 6.3 | 3.1 | 3.3 | 6.8 |
| SS2022 AES-128 下载（Gbps） | **10.0** | 9.7 | 5.9 | 7.9 | 7.4 |
| HTTPS 每秒新建连接 | **2,950** | 2,420 | 1,590 | 1,250 | 1,030 |
| SS AES-128 每秒新建连接 | **4,330** | 3,860 | 3,140 | 3,360 | 2,810 |
| SS2022 AES-128 每秒新建连接 | 4,130 | 3,650 | 2,940 | 3,020 | 2,100 |
| 空闲内存（MiB） | **20–24** | 24–28 | 41–44 | 51–52 | 30–32 |
| 1000 个连接的内存（MiB） | 32–44 | 33–40 | 63–108 | 67–122 | 72–130 |

HTTPS 下载和 SS2022 新建连接与 Concord 的差值在误差范围内。HTTP 和 SOCKS5 下载受测试工具限制，除 Xray 较慢外各内核相当，没有列出。

## Android

Android 上编译为 `libcalibox.so`，由宿主 App 加载，通过 [`include/calibox.h`](include/calibox.h) 传入 `VpnService` 的 `tun_fd` 并注册回调。本仓库不包含 App，现成的 App 见 [Calibox](https://github.com/jadrens/calibox)。

## 参与贡献

请从 `dev` 分支开始，并向 `dev` 提交 pull request。开发环境和提交要求见[参与贡献](CONTRIBUTING.md)，代码结构见[架构与构建](https://jadrens.github.io/calibox-core/zh/docs/other/architecture/)。发现安全漏洞时，请按[安全策略](SECURITY.md)私下报告，不要提交公开 Issue。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://jadrens.github.io/calibox-core/code-lines-dark.svg">
  <img src="https://jadrens.github.io/calibox-core/code-lines-light.svg" width="720" alt="代码行数随提交历史的变化">
</picture>

## 许可证

Copyright 2026 Jadren

本项目采用 [GNU General Public License v3.0](LICENSE) 或其更新版本（GPL-3.0-or-later）。改编、移植和参考的其他项目，以及内核态代码的许可证，见[第三方代码与参考](THIRD-PARTY.md)。

> [!WARNING]
> **文件名带 `-noncommercial` 的安装包不可商用，** 因为它们包含改编自 [tsubasa](https://github.com/AFK-in-RL/tsubasa) 的 `crates/tsubasa/`，该部分采用 [PolyForm Noncommercial License 1.0.0](crates/tsubasa/LICENSE)。从源码编译时默认不含它。组合分发的条款见 [NOTICE](NOTICE)。
