<p align="center">
  <img src="docs/assets/calibox-icon.svg" width="96" height="96" alt="calibox-core">
</p>
<h1 align="center">calibox-core</h1>
<p align="center">
  <a href="https://jadrens.github.io/calibox-core/"><img src="https://img.shields.io/badge/Docs-Online-0A66C2" alt="Online Docs"></a>
  <a href="https://jadrens.github.io/calibox-core/dashboard/"><img src="https://img.shields.io/badge/Dashboard-Demo-7C4DFF" alt="Dashboard demo"></a>
  <a href="https://github.com/jadrens/calibox-core/actions/workflows/deploy-docs.yml"><img src="https://github.com/jadrens/calibox-core/actions/workflows/deploy-docs.yml/badge.svg?branch=main" alt="Deploy Docs"></a>
  <img src="https://img.shields.io/badge/Rust-2024%20Edition-DEA584?logo=rust&logoColor=white" alt="Rust 2024">
  <img src="https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20x86__64%20%7C%20Android%20arm64-3DDC84" alt="Linux | Windows x86_64 | Android arm64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--or--later-blue" alt="License: GPL-3.0-or-later"></a>
</p>

calibox-core 是用 Rust 编写的网络代理内核，运行在 Linux、Windows（x86_64）和 Android（arm64）上。它在本机接管网络流量，按你写的规则决定每条连接直连、拦截，还是经由代理服务器转发。同一个程序既可以做客户端，也可以做服务端。

它和 [Xray](https://github.com/XTLS/Xray-core)、[mihomo](https://github.com/MetaCubeX/mihomo)、[sing-box](https://github.com/SagerNet/sing-box) 属于同一类软件，支持常见的代理协议，并在此之外实现了两个自研传输：减少握手往返的 **DirTLS**，以及面向高丢包、UDP 限速线路的 **ADTP**。

[文档](https://jadrens.github.io/calibox-core/) · [面板演示](https://jadrens.github.io/calibox-core/dashboard/) · [在线面板](https://cbox.calico.moe) · [配置参考](https://jadrens.github.io/calibox-core/zh/docs/config/overview/) · [English docs](https://jadrens.github.io/calibox-core/en/)

```mermaid
flowchart LR
  A["应用 / 局域网设备"] -->|"HTTP · SOCKS5 · TUN · TPROXY"| B
  subgraph C["calibox-core"]
    B["识别域名和进程"] --> D["路由规则"] --> E["策略组"]
  end
  E --> F["直连"]
  E --> G["代理服务器"]
  D --> H["拦截"]
```

## 是否适合你

**适合**：愿意自己写 YAML 配置，想试用 DirTLS / ADTP，或需要按进程、用户、Lua 脚本精细分流的人。

**目前的限制**：

- 尚无发布版，需要自行从源码构建
- 命令行版使用自己的配置格式，不能直接读取 Clash 配置或订阅链接；路由规则的写法与 Clash / mihomo 相近

## 功能

| | |
| --- | --- |
| **接管流量** | HTTP、HTTPS、SOCKS5、Mixed、TPROXY、[TUN](https://jadrens.github.io/calibox-core/zh/docs/config/tun/) |
| **代理协议**（入站和出站） | [Shadowsocks / SS2022](https://jadrens.github.io/calibox-core/zh/docs/protocols/shadowsocks/)、[Hysteria 2](https://jadrens.github.io/calibox-core/zh/docs/protocols/hysteria2/)、[TUIC v5](https://jadrens.github.io/calibox-core/zh/docs/config/outbounds/tuic/)、[VLESS](https://jadrens.github.io/calibox-core/zh/docs/protocols/dirtls/)、[LFP](https://jadrens.github.io/calibox-core/zh/docs/protocols/lfp/)、[AnyTLS](https://jadrens.github.io/calibox-core/zh/docs/config/outbounds/anytls/)、[WireGuard](https://jadrens.github.io/calibox-core/zh/docs/config/outbounds/wireguard/) |
| **组网**（仅出站） | [Tailscale / Headscale](https://jadrens.github.io/calibox-core/zh/docs/config/outbounds/tailscale/) |
| **VLESS 传输** | DirTLS、REALITY + Vision（兼容 Xray）、TLS、WebSocket、XHTTP、ADTP |
| **[策略组](https://jadrens.github.io/calibox-core/zh/docs/config/group/)** | `select`、`url-test`（自动测速）、`fallback`（故障转移）、`load-balance`（轮询 / 一致性哈希 / 粘性会话）、链式 `dialer` |
| **[路由](https://jadrens.github.io/calibox-core/zh/docs/config/route/)** | 域名、IP、GeoIP / GeoSite、端口、进程、用户等规则，可用 `AND` / `OR` / `NOT` 组合，也可以写 Lua 脚本 |
| **[DNS](https://jadrens.github.io/calibox-core/zh/docs/config/dns/)** | Fake-IP，上游支持 DoH、DoT、DoQ |
| **[带宽调度](https://jadrens.github.io/calibox-core/zh/docs/config/qos/)** | 按路由规则分配带宽权重和限速 |
| **[抓包](https://jadrens.github.io/calibox-core/zh/docs/config/capture/)与[重写](https://jadrens.github.io/calibox-core/zh/docs/config/mitm/)** | 查看 HTTP(S) 报文，改写请求和响应 |
| **[用户](https://jadrens.github.io/calibox-core/zh/docs/config/users/)与[统计](https://jadrens.github.io/calibox-core/zh/docs/config/stats/)** | 多用户、流量配额，按节点、应用、域名统计 |
| **[Web API](https://jadrens.github.io/calibox-core/zh/docs/other/webapi/)** | 兼容 Clash 接口，附带控制面板 |

## 快速开始

### 1. 构建

需要支持 Rust 2024 Edition 的工具链和 C 编译环境。构建会编译 AWS-LC、SQLite 和 LuaJIT，耗时较长。

```sh
git clone https://github.com/jadrens/calibox-core.git
cd calibox-core
cargo build --release --locked
```

产物是 `target/release/calibox-core`。静态 musl 和 Android 的构建方法见[架构与构建](https://jadrens.github.io/calibox-core/zh/docs/other/architecture/)。

### 2. 写配置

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

### 3. 运行

```sh
./target/release/calibox-core --check -c config.yaml   # 只检查配置
./target/release/calibox-core -c config.yaml

# 另开一个终端
curl -x http://127.0.0.1:17897 https://example.com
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

包含全部配置项的示例见 [`linux.yaml`](https://jadrens.github.io/calibox-core/examples/linux.yaml)。命令行选项、热重载信号见[命令行](https://jadrens.github.io/calibox-core/zh/docs/other/cli/)，作为系统服务运行见[架构与构建](https://jadrens.github.io/calibox-core/zh/docs/other/architecture/)。

### 4. 控制面板

[在线演示](https://jadrens.github.io/calibox-core/dashboard/)使用浏览器内的示例数据，不需要运行内核。

要管理本机运行的内核，可以直接打开在线面板 <https://cbox.calico.moe>，填入 API 地址（例如 `http://127.0.0.1:19090`）和密钥。内核只在设置了 `api.secret` 时接受来自其他网站的面板。

也可以自己构建面板，由内核提供：

```sh
cd dashboard && bun install --frozen-lockfile && bun run build
```

再在配置的 `api` 下加上 `ui: ./dashboard/public`（相对于配置文件所在目录），启动后打开 <http://127.0.0.1:19090/ui/>。

在线演示页也能添加自己的内核地址，但内核必须设置 `api.secret`，而且部分浏览器会拦截从 HTTPS 页面访问本机 HTTP 接口。

## DirTLS

通过普通 TLS 代理访问 HTTPS 网站时，数据会被加密两次，新建连接也要多等一次握手。DirTLS 基于 VLESS + REALITY，在目标网站使用 TLS 1.3 时直接复用网站自身的 TLS 连接，省去这两项开销。目标网站只支持 TLS 1.2 时，在原连接上升级为 REALITY。DirTLS 需要客户端和服务端都支持，官方版 Xray 不支持；与它互通时把 `dirtls.enable` 设为 `false`。

同机回环测试，5 轮取中位数，CPU 为客户端与服务端之和：

| 指标 | DirTLS | REALITY + Vision | Xray REALITY + Vision |
| --- | ---: | ---: | ---: |
| 新连接首字节（模拟 50 ms RTT，直连 156 ms） | **160 ms** | 212 ms | 214 ms |
| 下载 CPU（4 连接，每 GiB） | **0.85 s** | 2.10 s | 0.95 s |
| 上传 CPU（4 连接，每 GiB） | **0.90 s** | 2.22 s | 5.24 s |
| 下载吞吐（4 连接） | 22.7 Gbps | 20.5 Gbps | 23.4 Gbps |
| 上传吞吐（4 连接） | **23.9 Gbps** | 18.6 Gbps | 9.8 Gbps |

新建连接少一次往返，CPU 占用更低；下载吞吐三者接近，差异在波动范围内。测试环境、波动范围和复现方法见[性能基准](https://jadrens.github.io/calibox-core/zh/docs/other/benchmarks/#dirtls)，协议细节见 [VLESS / DirTLS](https://jadrens.github.io/calibox-core/zh/docs/protocols/dirtls/)。

## ADTP

ADTP 是自研的多路复用传输协议，用于丢包高，或运营商对 UDP 限速的线路，例如中转服务器之间。

- **两种抗丢包模式**：前向纠错（FEC，冗余量随丢包自动调整）和重传
- **四种承载方式**：普通 UDP（`adtp-udp`，无需特权）；加扰整个报文的 UDP（`adtp-udp-obfs`，无需特权）；伪装成 QUIC 的 `adtp-udp-quic`（无需特权）；伪装成 TCP 的 `adtp-ftcp`（支持 Linux 和 Windows，需要特权），在 Linux 上可通过原始套接字、内核驱动（eBPF）或 TUN 收发报文，在 Windows 上通过内核驱动，默认自动选择可用的方式
- **默认不加密**：用来承载 VLESS、SS2022 等协议，避免重复加密。VLESS 本身不加密，经过不可信网络时应设置 ADTP 的 `cipher` 和 `psks`，或改用 SS2022

协议细节见 [ADTP](https://jadrens.github.io/calibox-core/zh/docs/protocols/adtp/)，测试数据见[性能基准](https://jadrens.github.io/calibox-core/zh/docs/other/benchmarks/)。

## Android

Android 上编译为 `libcalibox.so`，由宿主 App 加载，通过 [`include/calibox.h`](include/calibox.h) 传入 `VpnService` 的 `tun_fd` 并注册回调。本仓库不包含 App。

## 开发

| 目录 | 内容 |
| --- | --- |
| `src/` | 引擎、热重载、命令行入口、Android 接口 |
| `crates/` | 各协议、路由、DNS、TUN 等独立模块 |
| `dashboard/` | [Web 控制面板](dashboard/README.md) |
| `docs/site/` | [文档网站](docs/site/README.md) |
| `tests/interop/` | 互通测试和性能测试脚本 |

```sh
cargo test --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Rust 代码统一用 `cargo fmt --all` 格式化，规范见 [`rustfmt.toml`](rustfmt.toml)，CI 会检查。克隆后运行一次 `git config core.hooksPath .githooks`，提交时就会先在本地检查。

本地反复调试优化版时用 `cargo build --profile release-fast --locked`，它关闭 LTO 并启用增量编译，改动后重编快得多。二进制略大，性能未做对比，发布和跑基准仍用 `--release`。产物在 `target/release-fast/calibox-core`。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://jadrens.github.io/calibox-core/code-lines-dark.svg">
  <img src="https://jadrens.github.io/calibox-core/code-lines-light.svg" width="720" alt="代码行数随提交历史的变化">
</picture>

## 参与贡献

提交代码前请先阅读[参与贡献](CONTRIBUTING.md)。只有接受[贡献者许可协议](CLA.zh.md)后，贡献才会被合并。

发现安全漏洞时，请按[安全策略](SECURITY.md)私下报告，不要提交公开 Issue。

## 许可证

Copyright 2026 Jadren

本项目采用 [GNU General Public License v3.0](LICENSE) 或其更新版本（GPL-3.0-or-later）。

> [!WARNING]
> **编译可选功能 `tsubasa` 后不可商用。** `crates/tsubasa/` 改编自 [tsubasa](https://github.com/AFK-in-RL/tsubasa)，不适用 GPL，而是采用 [PolyForm Noncommercial License 1.0.0](crates/tsubasa/LICENSE)。它默认不编译。使用 `--features tsubasa` 编译出的程序不得用于任何商业用途，包括收费服务，除非另行取得 tsubasa 原作者的授权。本项目允许将 GPL 部分与它组合并分发，条款见 [NOTICE](NOTICE)。

由内核加载的代码在 [`tools/kernel/`](tools/kernel) 中：`ebpf/tcp-cc/` 和 `ebpf/sock-owner/` 采用 GPL-2.0-or-later，`ebpf/adtp-mimic/` 和 `ebpf/syn-bait/` 采用 GPL-2.0 或 MIT，`module/` 中的内核模块采用 GPL-2.0，`windows/adtp-ftcp/` 采用 MIT 或 Apache-2.0，`windows/tcp-cc/` 采用 GPL-2.0-or-later。Windows 发布包附带未经修改的 [WinDivert](https://github.com/basil00/WinDivert)（LGPL-3.0 或 GPL-2.0）。

### 第三方代码与参考

**改编**：以原代码为基础修改而来。原作者的版权声明和许可证原文保留在对应目录中。

| 来源 | 原作者 | 改编了什么 | 位置 |
| --- | --- | --- | --- |
| [shoes](https://github.com/cfal/shoes) | Alex Lau | REALITY 的握手和 TLS 1.3 记录层 | [`crates/reality/`](crates/reality/THIRD-PARTY.md) |
| [xray-rust](https://github.com/aimalygin/xray-rust) | aimalygin | Hysteria 2 的拥塞控制，QUIC 的 Chrome ClientHello | [`crates/hy2/`](crates/hy2/THIRD-PARTY.md)、[`crates/chrome-quic/`](crates/chrome-quic/THIRD-PARTY.md) |
| [Quinn](https://github.com/quinn-rs/quinn) 的分支 [xray-quinn-proto](https://crates.io/crates/xray-quinn-proto) | The quinn Developers | ClientHello 在 QUIC 首包中的排列 | [`crates/chrome-quic/`](crates/chrome-quic/THIRD-PARTY.md) |
| [h3-quinn](https://github.com/hyperium/h3) | h3 authors | HTTP/3 与 Quinn 的连接封装 | [`crates/hy2/src/dispatch.rs`](crates/hy2/THIRD-PARTY.md) |
| [Yacd](https://github.com/haishanh/yacd) | Haishan | 网页面板 | [`dashboard/`](dashboard/LICENSE) |

**移植**：原代码是 Go 或 C，对照源码改写成 Rust 或 eBPF。

| 来源 | 原作者 | 移植了什么 | 位置 |
| --- | --- | --- | --- |
| [Xray-core](https://github.com/XTLS/Xray-core) | XTLS | VLESS 加密、Vision、XUDP 和 XHTTP | [`crates/dirtls/`](crates/dirtls/THIRD-PARTY.md)、[`crates/link/`](crates/link/THIRD-PARTY.md) |
| [Xray-core 分支](https://github.com/jadrens/Xray-core) | Jadren | DirTLS，其中的域名字典直接沿用 | [`crates/dirtls/`](crates/dirtls/THIRD-PARTY.md) |
| [BBR v3](https://github.com/google/bbr) | Google | `cb_bbr*` 的拥塞模型，按 eBPF 的限制做了修改 | [`tools/kernel/ebpf/tcp-cc/`](tools/kernel/ebpf/tcp-cc) |

**借鉴**：参考算法、数据或协议行为，代码自行编写。

| 来源 | 原作者 | 借鉴了什么 | 位置 |
| --- | --- | --- | --- |
| [tcp-brutal](https://github.com/apernet/tcp-brutal) | apernet | `cb_brutal` 按丢包补偿固定速率的算法，计算步骤与原版相近 | [`tools/kernel/ebpf/tcp-cc/`](tools/kernel/ebpf/tcp-cc) |
| [uTLS](https://github.com/refraction-networking/utls) | Refraction Networking | Chrome ClientHello 的扩展和参数 | `crates/reality/src/fingerprint.rs` |
| [Hysteria](https://github.com/apernet/hysteria) | apernet | Hysteria 2 协议，实现时对照了 Xray-core | `crates/hy2/` |

**直接使用**：[Patrick Hand SC](https://fonts.google.com/specimen/Patrick+Hand+SC) 字体，作者 Patrick Wagesreiter，只截取了用到的字符，仍按 [OFL](tools/code-lines/OFL.txt) 使用，位于 `tools/code-lines/`。

通过 Cargo 和 npm 引入的依赖库不在此列，见 `Cargo.lock` 和 `dashboard/` 中的锁文件。
