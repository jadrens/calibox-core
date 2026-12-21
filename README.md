<p align="center">
  <img src="docs/assets/calibox-icon.svg" width="96" height="96" alt="calibox-core">
</p>
<h1 align="center">calibox-core</h1>
<p align="center">面向高级用户的 Rust 2024 网络代理与流量管理内核（Linux / Android ARM64 原生进程）</p>
<p align="center">
  <a href="https://jadrens.github.io/calibox-core/"><img src="https://img.shields.io/badge/Docs-Online-0A66C2" alt="Online Docs"></a>
  <a href="https://github.com/jadrens/calibox-core/actions/workflows/deploy-docs.yml"><img src="https://github.com/jadrens/calibox-core/actions/workflows/deploy-docs.yml/badge.svg?branch=main" alt="Deploy Docs"></a>
  <img src="https://img.shields.io/badge/Rust-2024%20Edition-DEA584?logo=rust&logoColor=white" alt="Rust 2024">
  <img src="https://img.shields.io/badge/Platforms-Linux%20%7C%20Android%20arm64-3DDC84" alt="Linux | Android arm64">
</p>

`calibox-core` 在单个进程内完成入站/出站协议处理、双栈 Fake-IP DNS 租约、首包协议嗅探、有序规则/LuaJIT 路由、三层 TUN 与 Netlink 策略路由、本地 MITM 重写以及 Clash 兼容控制 API，不拉起外部 Xray 或 Mihomo 子进程。

配置由 **14 个**严格校验的顶级 YAML 字段组成（`crates/config/src/lib.rs` 根 `Config` 启用 `#[serde(deny_unknown_fields, rename_all = "kebab-case")]`）：`config`、`perf`、`stats`、`api`、`users`、`inbounds`（必填）、`outbounds`、`groups`、`dns`、`sniffer`、`mitm`、`capture`、`proxy`、`route`（必填）。

- 在线手册：[https://jadrens.github.io/calibox-core/](https://jadrens.github.io/calibox-core/)
- 仓库内参考：[docs/adtp.md](docs/adtp.md) · [docs/configuration.md](docs/configuration.md) · [docs/contracts.md](docs/contracts.md)

## 实测 Benchmark 摘要

以下结果严格区分**分支来源**与**测试口径**，未混用虚拟时钟仿真与真实回环 UDP 数据：

| 测试项 | 关键数据 | 口径与来源分支 |
| :--- | :--- | :--- |
| GF(2⁸) SIMD `mul_add` | `36.3 GB/s`（`14.51x` vs 标量）/ `35,662.7 MB/s`（`39.3 ns`/包，`14.05x`） | 微基准；`main`（`docs/adtp.md` §8.3）/ `feat/adtp-recovery-v2` |
| 代理回环 32 MiB（默认 `fec(dial=0)`） | `main`: VLESS `1417.35` / SS2022 `1376.95 Mbps`；`v2`: VLESS `258.95` / SS2022 `307.37 Mbps` | 真实回环 UDP（`adtp_bench`），不同运行批次与环境 |
| Wi-Fi 抖动（40 ms + 15–25 ms, 0.5% 丢包） | `main`: `fec(0)` `51.42` vs `retx(bbr3)` `33.57 Mbps`（107 vs 761 retx）；`v2`: `27.39` vs `25.36 Mbps`（5 vs 17 retx） | 真实回环 UDP（`adtp_bench`） |
| 动态突变（0% → 8% GE → 0%） | `main`: `63–64 ms`（~1.6 RTT）升至 ≥10%，`1043–1146 ms` 归零；`v2`: `7.0 RTT` 升至 `34.3%`，`27 ms` 归零 | 真实回环 UDP（`adtp_bench`） |
| 恢复决策耗时（单次前向 DP） | `delay-model plan`: `11,055 ns` → **`1,096 ns`**（`10.1x`），摊销 `13.16 ns`/包 @ 20 Mbps / 40 ms | CPU 微基准（`recovery_bench`，`feat/adtp-recovery-v2`） |
| 108 情景 × 30 种子汇总 | 完成率 `3185/3240` (`legacy`) → **`3240/3240`** (`v2 default`)；共享瓶颈 `qdrop` `1970 (f53)` → `314 (v2)`，`q_mean` `58.5` → `32.0 ms`，Jain `0.969`；`x-jitter30-long` `1.63` (2/30) → `15.89 Mbps` (30/30)；`x-rand30-long` `5.78` → `10.11 Mbps` | 虚拟时钟仿真（`adtp_lab`，`feat/adtp-recovery-v2`） |

**已知短板与未测项**：

- `feat/adtp-recovery-v2` 批次 `adtp_bench` 中，短/中突发起速 `fec(dial=0)` 仍落后 `retx(bbr3)`：Clean 16 MiB（`199.05` vs `288.77 Mbps`）、3% 丢包 2 MiB（`12.78` vs `21.40 Mbps`）、GE 8% 1 MiB（`6.56` vs `9.78 Mbps`）。
- `v2 delay-model` 未设为默认（相对 `v2 default` 非批量 p99 降 `7.7 ms`，开销升 `+0.088`，仍有 15 项退化）。
- 高 RTT 干净链路存在起速/队列丢包权衡（`rtt300-clean-bulk`: `qdrop 0→203`，`x-rtt600-clean-long`: `qdrop 1863→3364`）。
- 内核 `tc netem` 真实 UDP 交叉校验尚未执行（缺少 `CAP_NET_ADMIN` 测试环境）。

完整 7 场景对照表、108 情景明细与复现命令见在线文档 `/docs/other/benchmarks/` 及 [docs/adtp.md §8.3](docs/adtp.md#83-离线-42-点网格仿真adtp_sim与-7-大现实场景实测基准adtp_bench)。

## 核心协议与可调参数概览

| 协议 / 子系统 | 关键类型与可调配置键 | 说明与约束 |
| :--- | :--- | :--- |
| **ADTP v1** (`calibox-adtp`) | `transport.type`: `adtp-udp` \| `adtp-ftcp-mimic` \| `adtp-ftcp-tun`；`mode`: `fec` \| `retransmit`；`dial`: `-100..=100`；`cipher`: `none`（默认）\| `auto` \| `auto-fast` \| `chacha20-poly1305` \| `aes-128-gcm` \| `chacha8-poly1305` \| `chacha12-poly1305` \| `chacha8-lite`；`fec.*` (`codec`, `policy`, `max-window`, `fixed-redundancy-bps`, `fixed-k`, `fixed-m`)；`congestion.*` (`algo`, `up-bps`, `down-bps`, `guard-delay-ms`)；`mtu.{initial,max}`；`ebpf-iface` / `ebpf-object`；`tun-name` / `tun-ip` | 10B 基础头 + 2-bit `chk2` + 按需 `2B len / 2B type` TLV；`cid & 1 == 0` 走 `UtilityOptimizer` + FEC，`cid & 1 == 1` 零 FEC 分配纯重传；`adtp-ftcp-mimic` 需 `CAP_BPF + CAP_NET_ADMIN`，`adtp-ftcp-tun` 需 `CAP_NET_ADMIN`；出站不支持 `dialer-proxy` |
| **VLESS + DirTLS / REALITY / Vision / PQ / XHTTP** (`calibox-dirtls`, `calibox-reality`) | `transport.type`: `dirtls-reality-vision` \| `reality-vision` \| `tls` \| `ws` \| `wss` \| `xhttp` \| `adtp-*` \| `tcp`；`server-names`；`short-ids`；`xver` (`0`/`1`/`2`)；`fallbacks[]` (`name`, `alpn`, `path`, `dest`, `xver`, `rxcap`, `txcap`)；`mldsa65-seed` / `mldsa65-verify`；`enable-x25519mlkem768`；`encryption` / `decryption` (`mlkem768x25519plus.*`)；`xudp-reuse-mode` (`source` \| `multi-session`)；`xhttp` (`host`, `path`, `mode`, `x-padding-bytes`, `xmux`, `download-settings`) | `server-name`/`server-names` 与 `short-id`/`short-ids` 互斥；`fallbacks` 支持 `rxcap`/`txcap` 令牌桶限速；`mldsa65` 与 `ver-limit` 仅作用于普通 REALITY 握手；启用 `encryption`/`decryption` 时绕过 DirTLS 原始 `splice(2)` |
| **Hysteria 2** (`calibox-hy2`) | `quic.congestion`: `bbr` \| `cubic` \| `reno` \| `brutal` \| `force-brutal`；`bbr-profile`: `standard` \| `aggressive` \| `conservative`；`brutal.{up,down,disable-loss-compensation}`；`cwnd` (`4..=20000`)；`udp-mtu` (`1200..=1452`)；`disable-chrome-parrot`；`ports` / `hop-interval`（入站 `hop-ports` ≤256）；`security.type`: `none` \| `obfs` (Salamander) \| `masque` (`404`/`string`/`file`/`proxy`)；`enable-zero-rtt` | `cwnd` 与 `brutal`/`force-brutal` 互斥；启用 `enable-zero-rtt` 或 `ech-config` 时停用 Chrome Parrot；启用 Salamander 时 MTU 上限减 8B 且禁用 GSO；UDP 支持 Fullcone |
| **Shadowsocks / SS2022** (`calibox-ss`) | 标准 SIP004/SIP022 + 扩展套件 `none` / `plain` / `chacha8-lite` / `chacha8-ietf-poly1305` / `chacha12-ietf-poly1305` 及 `2022-blake3-{none,chacha8-lite,chacha8-poly1305,chacha12-poly1305}`；`udp-over-tcp` (v1/v2)；`transport.type`: `tcp` \| `tcp-plug-obfs` \| `ws-plug-v2ray` \| `tcp-plug-sip003` \| `adtp-*` | 轻量扩展套件仅限 Calibox 两端互通；SS2022 需两端时钟同步；`tcp-plug-sip003` 不支持 `interface-name`/`bind-address`/`dialer-proxy`；ADTP 出站自动走 UoT v2 |
| **TUN & Netlink** (`calibox-tun`, `calibox-linux`) | `proxy.tun.stack`: `smoltcp`（默认）\| `mixed` \| `system`；`enable-auto-route`；`enable-auto-redirect`；`enable-strict-route`；`enable-auto-route-lan`；`routing-mark`（默认 `2026`）；`route-exclude-address` / `exclude-interface` / `exclude-uid` / `exclude-uid-range`；`forward-icmp`；`enable-endpoint-independent-nat`；出站 `interface-name` / `bind-address` / `routing-mark` | 纯内核 `NETLINK_ROUTE` 策略路由（表 **`2026`**，优先级 **`8795–8801`**）与 `NETLINK_NETFILTER` `nf_tables` 表 `inet calibox_auto_redirect`（`NFT_TABLE_F_OWNER` 退出自毁）；Linux 检测到 `systemd-resolved` stub 时通过原生 D-Bus 接管与重启自愈 |

## 最小可运行命令

需要 Rust 2024 工具链（构建含 AWS-LC、SQLite 与 LuaJIT 原生依赖；编译建议配合 cgroup CPU/内存限制）：

```sh
cargo build --locked
target/debug/calibox-core --check -c examples/linux.yaml
target/debug/calibox-core -c examples/linux.yaml
```

`examples/linux.yaml` 默认仅监听回环地址（HTTP `127.0.0.1:17890`、SOCKS5 `127.0.0.1:17891`、Mixed `127.0.0.1:17897`、DNS `127.0.0.1:11053`、WebAPI `127.0.0.1:19090`），策略组默认选择 `DIRECT`：

```sh
dig @127.0.0.1 -p 11053 example.org A +short
dig @127.0.0.1 -p 11053 example.org A +tcp +short
curl -fsS http://127.0.0.1:19090/proxies/default
```

测试与静态检查：

```sh
cargo test --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Android 宿主通过 [`include/calibox.h`](include/calibox.h) 传入 `tun_fd` 并注册 `protect` 与 UID/包名回调；独立 ARM64 CLI 配置见 [`examples/android.yaml`](examples/android.yaml)。

## 18-Crate 工作区

| 目录 | Crate | 职责 | 文档 |
| :--- | :--- | :--- | :--- |
| `crates/core` | `calibox-transport` | `Flow`、`Handler`、异步流、拨号器、Happy Eyeballs、UDP/ICMP/splice 辅助 | — |
| `crates/config` | `calibox-config` | 14 项顶级 YAML 模型、`deny_unknown_fields` 校验、`users`、`perf` | — |
| `crates/inbound` | `calibox-inbound` | 入站注册表、监听生命周期与 Linux `tproxy` | — |
| `crates/outbound` | `calibox-outbound` | 出站注册表与内置 `DIRECT` / `REJECT` | — |
| `crates/group` | `calibox-group` | `select` / `dialer` 策略组与 SQLite 持久化 | — |
| `crates/adtp` | `calibox-adtp` | ADTP v1：10B 头、`UtilityOptimizer`、GF(2⁸) SIMD FEC、eBPF/TUN/UDP 载体 | [adtp.md](docs/adtp.md) |
| `crates/dirtls` | `calibox-dirtls` | VLESS 与统一 `transport`（DirTLS、REALITY/Vision、TLS、WS/WSS、XHTTP、ADTP） | [README](crates/dirtls/README.md) |
| `crates/reality` | `calibox-reality` | REALITY TLS 1.3、X25519MLKEM768、ML-DSA-65、Chrome 指纹与原地升级 | [README](crates/reality/README.md) |
| `crates/hy2` | `calibox-hy2` | Hysteria 2 入/出站、BBR/Brutal、端口跳跃、Salamander 与 MASQUE | [README](crates/hy2/README.md) |
| `crates/ss` | `calibox-ss` | Shadowsocks / SS2022、轻量扩展套件、`transport` 插件与 UoT v1/v2 | [README](crates/ss/README.md) |
| `crates/proxy` | `calibox-proxy` | HTTP/1、HTTPS、SOCKS5、`mixed` 入/出站 | [README](crates/proxy/README.md) |
| `crates/dns` | `calibox-dns` | 双栈 Fake-IP SQLite 租约池、UDP/TCP/DoT/DoH/DoQ 与透明 53 劫持 | [README](crates/dns/README.md) |
| `crates/route` | `calibox-route` | 有序规则匹配（离线）与内嵌 LuaJIT 脚本选路 | [README](crates/route/README.md) |
| `crates/sniffer` | `calibox-sniffer` | TCP/UDP 首包 HTTP/TLS/QUIC 域名嗅探 | [README](crates/sniffer/README.md) |
| `crates/mitm` | `calibox-mitm` | 本地 CA、HTTPS MITM 解密、抓包环形缓冲与重写引擎 | — |
| `crates/tun` | `calibox-tun` | `smoltcp`/`mixed`/`system` TUN、Netlink 策略路由、`nf_tables`、`systemd-resolved` | [README](crates/tun/README.md) |
| `crates/linux` | `calibox-linux` | 本机套接字归属（UID/进程/路径）与 GNOME 系统代理 | [README](crates/linux/README.md) |
| `crates/webapi` | `calibox-webapi` | axum Clash 兼容 HTTP/WebSocket 控制面与实时状态流 | [README](crates/webapi/README.md) |

## 在线文档手册

完整参考手册托管于 [https://jadrens.github.io/calibox-core/](https://jadrens.github.io/calibox-core/)，分为三个分类（22 页）：

- **配置（`config/`，15 页）**：配置概览与全量 YAML（`config/overview`）、`config / 内核配置`（`config/config`）、`perf / 性能`（`config/perf`）、`stats / 流量统计`（`config/stats`）、`users / 用户`（`config/users`）、`api / 控制接口`（`config/api`）、`dns / 域名解析`（`config/dns`）、`tun / 虚拟网卡`（`config/tun`）、`route / 路由`（`config/route`）、`groups / 组`（`config/group`）、`sniffer / 嗅探`（`config/sniffer`）、`mitm / 重写`（`config/mitm`）、`capture / 抓包`（`config/capture`）、`inbounds / 入站`（`config/inbounds`）、`outbounds / 出站`（`config/outbounds`）
- **协议（`protocols/`，4 页）**：ADTP（`protocols/adtp`）、VLESS / DirTLS（`protocols/dirtls`）、Hysteria 2（`protocols/hysteria2`）、Shadowsocks（`protocols/shadowsocks`）
- **其他（`other/`，3 页）**：性能基准（`other/benchmarks`）、WebAPI（`other/webapi`）、架构与构建（`other/architecture`）
