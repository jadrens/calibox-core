<p align="center">
  <img src="docs/assets/calibox-icon.svg" width="96" height="96" alt="calibox-core">
</p>
<h1 align="center">calibox-core</h1>
<p align="center"><a href="https://github.com/jadrens/calibox"><strong>Calibox</strong></a> 的内核。想要图形界面，请直接下载 <a href="https://github.com/jadrens/calibox/releases">Calibox 客户端</a>（Android、Windows、Linux）</p>
<p align="center">
  <a href="https://jadrens.github.io/calibox-core/"><img src="https://img.shields.io/badge/Docs-Online-0A66C2" alt="Online Docs"></a>
  <a href="https://jadrens.github.io/calibox-core/dashboard/"><img src="https://img.shields.io/badge/Dashboard-Demo-7C4DFF" alt="Dashboard demo"></a>
  <a href="https://github.com/jadrens/calibox-core/releases"><img src="https://img.shields.io/github/v/release/jadrens/calibox-core?include_prereleases&label=Release" alt="Release"></a>
  <a href="https://github.com/jadrens/calibox-core/actions/workflows/deploy-docs.yml"><img src="https://github.com/jadrens/calibox-core/actions/workflows/deploy-docs.yml/badge.svg?branch=main" alt="Deploy Docs"></a>
  <img src="https://img.shields.io/badge/Rust-2024%20Edition-DEA584?logo=rust&logoColor=white" alt="Rust 2024">
  <img src="https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20%7C%20Android-3DDC84" alt="Linux | Windows | Android">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--or--later-blue" alt="License: GPL-3.0-or-later"></a>
</p>

calibox-core 是用 Rust 编写的网络代理内核。它接管本机或局域网的流量，按你写的规则决定每条连接直连、拦截，还是经由代理服务器转发。同一个程序既可以做客户端，也可以做服务端。

它和 [Xray](https://github.com/XTLS/Xray-core)、[mihomo](https://github.com/MetaCubeX/mihomo)、[sing-box](https://github.com/SagerNet/sing-box) 属于同一类软件，支持常见的代理协议，并另外实现了三个自研协议：

- **[DirTLS](https://jadrens.github.io/calibox-core/zh/docs/protocols/dirtls/)**：消除 TLS in TLS 特征，减少握手往返和重复加密。[配置方法](https://jadrens.github.io/calibox-core/zh/docs/protocols/dirtls/#qi-yong-dirtls)。
- **[ADTP](https://jadrens.github.io/calibox-core/zh/docs/protocols/adtp/)**：用于丢包高，或对 UDP 限速的线路。
- **[LFP](https://jadrens.github.io/calibox-core/zh/docs/protocols/lfp/)**：极其轻量的 L3 代理协议，避免因 TCP 和 TLS 握手延迟不一致而被识别为代理。

**[文档](https://jadrens.github.io/calibox-core/zh/)** · [English docs](https://jadrens.github.io/calibox-core/en/) · [下载](https://github.com/jadrens/calibox-core/releases) · [在线面板](https://cbox.calico.moe) · [面板演示](https://jadrens.github.io/calibox-core/dashboard/)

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

`alpha-v0.1.0` 之后，每个包都有两种版本，除 tsubasa 外功能相同：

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

<details>
<summary><b>接上代理服务器：DirTLS 服务端和客户端示例</b></summary>

生成密钥：

```sh
openssl genpkey -algorithm X25519 -out reality.pem
openssl pkey -in reality.pem -outform DER | tail -c 32 | basenc --base64url | tr -d =          # 私钥，填服务端
openssl pkey -in reality.pem -pubout -outform DER | tail -c 32 | basenc --base64url | tr -d =  # 公钥，填客户端
openssl rand -hex 16   # dirtls-secret，两端相同
openssl rand -hex 4    # short-id，两端相同
uuidgen                # uuid，两端相同
```

服务端。`target` 和 `server-name` 填一个支持 TLS 1.3 的真实网站，未通过认证的访问会原样转发给它：

```yaml
dns:
  enable: false

inbounds:
  - name: vless-in
    type: vless
    listen: 0.0.0.0:443
    users:
      - uuid: <uuid>
    transport:
      type: reality
      config:
        server-name: www.example.com
        target: www.example.com:443
        private-key: <私钥>
        short-ids: [<short-id>]
        flow: xtls-rprx-vision
        ext:
          dirtls:
            enable: true
            secret: <dirtls-secret>

route:
  - DST-GEOIP,LAN,REJECT
  - MATCH,DIRECT
```

客户端：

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

outbounds:
  - name: my-server
    type: vless
    server: <服务器地址>
    port: 443
    uuid: <uuid>
    transport:
      type: reality
      config:
        server-name: www.example.com
        public-key: <公钥>
        short-id: <short-id>
        flow: xtls-rprx-vision
        ext:
          dirtls:
            enable: true
            secret: <dirtls-secret>

groups:
  - name: proxy
    type: select
    proxies: [my-server, DIRECT]

route:
  - DST-GEOIP,LAN,DIRECT
  - MATCH,proxy
```

</details>

各协议的写法见[配置参考](https://jadrens.github.io/calibox-core/zh/docs/config/overview/)，包含全部配置项的参考示例见 [`linux.yaml`](examples/linux.yaml)，Windows 桌面客户端示例见 [`windows.yaml`](examples/windows.yaml)。

### 4. 打开面板

运行内核后，打开在线面板 <https://cbox.calico.moe>，填入 API 地址（例如 `http://127.0.0.1:19090`）和密钥。使用在线面板前，必须在配置中设置 `api.secret`。

也可以[自己构建面板](dashboard/README.md)，由内核在 `/ui/` 提供。

## 性能

数据来自 GitHub Actions，取多轮中位数。CI 使用共享虚拟机，绝对数值仅供参考，主要看同一张表内的差距。ADTP 的数据来自 [2026-12-28 的运行](https://github.com/jadrens/calibox-core/actions/runs/52152219664)，DirTLS 的数据来自 [2026-12-27 的运行](https://github.com/jadrens/calibox-core/actions/runs/52117089834)，其余见各节。

### ADTP 与 tsubasa

[tsubasa](https://github.com/AFK-in-RL/tsubasa) 是同类的抗丢包隧道。测试采用它的方法，两者在同一台机器上运行：往返延迟 120 ms，上行和下行各自随机丢包，**丢包之后仍有 100 Mbit/s 可用**。ADTP 使用 `fec` 模式和 AES-128，tsubasa 使用流模式，每档测 6 轮。

单连接下载速度（Mbit/s）：

| 每个方向的丢包率 | ADTP<br>UDP | tsubasa<br>UDP | ADTP<br>QUIC 伪装 | tsubasa<br>QUIC 伪装 | ADTP<br>Fake-TCP | tsubasa<br>Fake-TCP |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | 92.3 | **92.6** | 92.2 | **92.5** | 91.6 | **92.0** |
| 1% | 90.8 | **91.3** | 90.7 | **91.4** | 90.1 | **90.9** |
| 5% | 88.7 | 88.7 | **89.2** | 88.7 | 88.9 | **90.3** |
| 10% | **88.1** | 85.8 | **88.6** | 85.7 | 85.7 | **89.5** |
| 20% | **85.5** | 82.0 | **87.4** | 80.7 | 81.8 | **88.5** |
| 30% | **78.7** | 74.7 | **80.4** | 75.8 | 83.1 | **85.1** |

- 丢包不超过 5% 时两者基本持平。丢包更高时，ADTP 的 UDP 和 QUIC 更快，tsubasa 的 Fake-TCP 更快。
- 使用 Fake-TCP 时，ADTP 每 GB 的 CPU 用量不到 tsubasa 的一半。
- ADTP 在高丢包下波动更大：20% 丢包时，Fake-TCP 各轮为 77.1–86.8 Mbit/s，tsubasa 为 87.9–89.0，更早的两次测试中 ADTP 还各有一轮低于 35。30% 丢包时，64 KiB 小文件的响应时间为 315–396 ms，tsubasa 为 167–177 ms。

转发 UDP 数据（每秒 200 个 500 字节的报文），tsubasa 使用 TUN 模式：

| 每个方向的丢包率 | ADTP<br>99% 延迟 | tsubasa<br>99% 延迟 | ADTP<br>实际发送量 | tsubasa<br>实际发送量 |
| ---: | ---: | ---: | ---: | ---: |
| 0% | 61 ms | 61 ms | **1.21 倍** | 1.28 倍 |
| 1% | 64 ms | **60 ms** | 1.97 倍 | **1.87 倍** |
| 5% | 63 ms | 63 ms | 2.64 倍 | **2.44 倍** |
| 10% | **64 ms** | 65 ms | **2.96 倍** | 2.98 倍 |
| 20% | 69 ms | **65 ms** | 3.70 倍 | **3.62 倍** |
| 30% | 93 ms | **65 ms** | **4.59 倍** | 4.80 倍 |

两者都补回了全部丢失的报文，线路本身的延迟为 60 ms。丢包不超过 20% 时延迟相近，30% 时 tsubasa 更低。发送量也大致相同。

### 与 Concord 比较

[Concord](https://github.com/concord-net/concord) 是 FlClash 使用的 Rust 内核，版本为官方发布的 `v0.1.1+3`。两者在同一台机器上交替运行，被测内核只用 1 个 CPU，每项测 6 轮。直连和两种 SS 测了两次（[第一次](https://github.com/jadrens/calibox-core/actions/runs/52238444021)、[第二次](https://github.com/jadrens/calibox-core/actions/runs/52244551954)，2026-12-28），分到的机器不同。下表是 calibox 相对 Concord 的变化，两次结果不同时用斜线隔开：

| | 直连 | HTTP | SOCKS5 | HTTPS | SS AES-128 | SS2022 AES-128 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 单连接下载吞吐 | — | — | — | **+3%** | **+19%** / 持平 | — / −11% |
| 下载 CPU（每 GB） | 持平 | 持平 | 持平 | 持平 | **−17%** / 持平 | +6% / +15% |
| 上传 CPU（每 GB） | 持平 | 持平 | 持平 | 持平 | **−29%** / 持平 | 持平 |
| 每秒新建连接 | **+16%** | **+9%** | **+7%** | **+29%** | 持平 | 持平 / **+9%** |
| 新建连接 CPU | 持平 / **−15%** | **−11%** | **−10%** | **−26%** | **−16%** / **−14%** | **−13%** / **−15%** |
| 64 字节请求的 CPU | 持平 / +5% | 持平 | +4% | 持平 | **−9%** / **−4%** | **−1%** / 持平 |
| 下载时的峰值内存 | **−18%** | **−19%** | **−19%** | **−15%** | **−17%** / **−18%** | **−20%** |
| 1000 个连接的内存 | **−4%** / **−3%** | **−3%** | **−3%** | +10% | **−8%** | **−11%** |

- “持平”指差值的 95% 置信区间包含 0。
- SS 的吞吐和传输 CPU 与机器型号有关，换一台机器，领先的一方可能不同。
- “—”表示瓶颈在测试工具或服务端，比不出两个内核的吞吐。上传吞吐全部如此，没有列出。

### 吞吐和内存

被测内核只用 1 个 CPU，作为客户端连接同一个 sing-box 服务端，每项测 6 轮取中位数。各协议分在不同的机器上测（[同一次运行](https://github.com/jadrens/calibox-core/actions/runs/52238444021)，2026-12-28），所以只能横向比较：

| | calibox-core | Concord | mihomo | sing-box | Xray |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP 下载（Gbps）¹ | 24.4 | 24.6 | 24.3 | 26.9 | 14.1 |
| SOCKS5 下载（Gbps）¹ | 36.5 | 36.9 | 36.3 | 37.5 | 15.8 |
| HTTPS 下载（Gbps） | **12.3** | 11.9 | 11.8 | 11.9 | 10.5 |
| SS AES-128 下载（Gbps） | **7.4** | 6.2 | 3.0 | 3.3 | 6.6 |
| SS2022 AES-128 下载（Gbps）² | 16.7 | 16.9 | 11.7 | 16.7 | 15.1 |
| HTTP 每秒新建连接 | **8,110** | 7,420 | 4,960 | 4,970 | 4,260 |
| SOCKS5 每秒新建连接 | **7,340** | 6,870 | 5,160 | 5,370 | 5,640 |
| HTTPS 每秒新建连接 | **3,860** | 2,990 | 1,850 | 1,520 | 1,180 |
| SS AES-128 每秒新建连接 | **4,140** | 3,730 | 3,030 | 3,220 | 2,720 |
| SS2022 AES-128 每秒新建连接 | **8,260** | 7,640 | 6,180 | 6,610 | 3,950 |
| 空闲内存（MiB） | **20–24** | 25–28 | 42–43 | 50–52 | 30–32 |
| 1000 个连接的内存（MiB） | 32–44 | 33–40 | 66–108 | 67–123 | 76–134 |

¹ 除 Xray 外，测试工具先于内核用满 CPU，各内核的差值在误差范围内，只能说明速度相当。

² Concord 这一项受服务端限制；calibox-core、Concord 和 sing-box 的差值在误差范围内。

### DirTLS

目标网站使用 TLS 1.3 时，DirTLS 直接复用网站自身的 TLS 连接，新建连接少一次往返，数据也不会加密两次。CPU 为客户端与服务端之和：

| | DirTLS | REALITY + Vision | Xray REALITY + Vision |
| --- | ---: | ---: | ---: |
| 新连接首字节（50 ms RTT，直连 154 ms） | **157 ms** | 208 ms | 209 ms |
| 下载吞吐（4 连接） | 24.9 Gbps | 23.2 Gbps | 25.0 Gbps |
| 上传吞吐（4 连接） | **25.2 Gbps** | 22.5 Gbps | 20.8 Gbps |
| 下载 CPU（每 GiB） | 0.26 s | 0.50 s | **0.22 s** |
| 上传 CPU（每 GiB） | **0.28 s** | 0.50 s | 0.68 s |

DirTLS 需要两端都使用 calibox-core；与 Xray 互通时使用 REALITY + Vision。更早的测试和复现方法见[性能基准](https://jadrens.github.io/calibox-core/zh/docs/other/benchmarks/)。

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
> **文件名带 `-noncommercial` 的安装包不可商用，** 因为它们包含 `tsubasa`。不带这个后缀的安装包不含它，可以在遵守 GPL 的前提下商用。`crates/tsubasa/` 改编自 [tsubasa](https://github.com/AFK-in-RL/tsubasa)，不适用 GPL，而是采用 [PolyForm Noncommercial License 1.0.0](crates/tsubasa/LICENSE)。从源码编译时默认不含它，加上 `--features tsubasa` 才会包含。包含它的程序不得用于任何商业用途，包括收费服务，除非另行取得 tsubasa 原作者的授权。本项目允许将 GPL 部分与它组合并分发，条款见 [NOTICE](NOTICE)。
