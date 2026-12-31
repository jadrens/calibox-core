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

**[文档](https://jadrens.github.io/calibox-core/zh/)** · [教程](https://jadrens.github.io/calibox-core/zh/docs/guide/choose/) · [English docs](https://jadrens.github.io/calibox-core/en/) · [下载](https://github.com/jadrens/calibox-core/releases) · [在线面板](https://cbox.calico.moe) · [客户端面板演示](https://jadrens.github.io/calibox-core/client-dashboard/) · [服务端面板演示](https://jadrens.github.io/calibox-core/server-panel/)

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

也可以自己构建[客户端面板](client-dashboard/README.md)，由内核在 `/ui/` 提供。

在服务器上，Linux 安装包自带[服务端面板](https://jadrens.github.io/calibox-core/zh/docs/other/server-panel/)，可以在网页里改配置、管理用户、重启内核：

```sh
sudo calibox-panel setup
```

## 性能

数据取多轮中位数，只适合在同一张表内比较。高丢包线路用 alpha-v0.1.2 在本机测得，其余用 alpha-v0.1.1 在 GitHub Actions 的共享虚拟机上测得。测试方法、完整结果和复现命令见[性能基准](https://jadrens.github.io/calibox-core/zh/docs/other/benchmarks/)。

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

往返延迟 120 ms，单连接下载速度（Mbit/s）。可用带宽 100 Mbit/s：

| 每个方向的丢包率 | ADTP<br>UDP | tsubasa<br>UDP | ADTP<br>QUIC 伪装 | tsubasa<br>QUIC 伪装 | ADTP<br>Fake-TCP | tsubasa<br>Fake-TCP |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | 92.1 | **92.8** | 91.4 | **92.7** | 91.3 | **92.0** |
| 1% | 90.7 | **91.8** | 90.6 | **91.8** | 90.6 | **91.2** |
| 5% | 90.4 | **91.1** | 89.9 | **91.0** | 89.3 | **90.2** |
| 10% | 88.6 | **90.2** | 89.1 | **90.1** | 88.5 | **89.7** |
| 20% | 88.0 | **88.3** | 88.2 | **88.8** | 86.6 | **87.9** |
| 30% | **85.3** | 84.8 | **86.4** | 86.0 | 84.2 | **85.4** |

可用带宽 300 Mbit/s：

| 每个方向的丢包率 | ADTP<br>UDP | tsubasa<br>UDP | ADTP<br>QUIC 伪装 | tsubasa<br>QUIC 伪装 | ADTP<br>Fake-TCP | tsubasa<br>Fake-TCP |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | 271 | **275** | 267 | **275** | 266 | **273** |
| 1% | 264 | **272** | 269 | **272** | 266 | **269** |
| 5% | 260 | **268** | 265 | **269** | 261 | **267** |
| 10% | 260 | **268** | 262 | **266** | 257 | **265** |
| 20% | 254 | **259** | 253 | **265** | 254 | **262** |
| 30% | 249 | **252** | 242 | **255** | 248 | **252** |

- 两者速度很接近：100 Mbit/s 时相差不超过 2%，300 Mbit/s 时 tsubasa 快 1%–5%。
- ADTP 更省 CPU：每 GB 的用量，100 Mbit/s 时少三成到五成，300 Mbit/s 时少 5%–32%。
- 300 Mbit/s 时 ADTP 各轮的波动更大，例如 30% 丢包、UDP 时为 231–251 Mbit/s，tsubasa 为 248–256。
- 64 KiB 小文件的响应时间：丢包 5%–10% 时 ADTP 慢 10–15 ms，30% 时快 7–25 ms。

转发 UDP 数据（每秒 200 个 500 字节的报文，线路本身延迟 60 ms），tsubasa 使用 TUN 模式：

| 每个方向的丢包率 | ADTP<br>99% 延迟 | tsubasa<br>99% 延迟 | ADTP<br>实际发送量 | tsubasa<br>实际发送量 |
| ---: | ---: | ---: | ---: | ---: |
| 0% | 61 ms | 61 ms | 1.39 倍 | **1.18 倍** |
| 1% | 61 ms | 61 ms | **1.48 倍** | 1.74 倍 |
| 5% | **61 ms** | 63 ms | 2.37 倍 | **2.27 倍** |
| 10% | **65 ms** | 68 ms | **2.39 倍** | 2.85 倍 |
| 20% | **65 ms** | 71 ms | 3.58 倍 | **3.46 倍** |
| 30% | **66 ms** | 68 ms | **3.59 倍** | 4.62 倍 |

丢失的报文基本都能补回，ADTP 只在 30% 丢包时有两轮各漏了 0.06%。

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
