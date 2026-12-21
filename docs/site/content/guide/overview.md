---
title: 总览与运行模型
sidebar_position: 1
---

`calibox-core` 是用 Rust 2024 编写的单进程代理与流量管理内核，面向 Linux 桌面/服务端与 Android ARM64（原生 CLI 及 `VpnService` 宿主）。所有协议栈、DNS 租约、嗅探、规则路由、策略组、TUN/Netlink、MITM 与控制面均在进程内运行，不派生 Xray、Mihomo 或 `iproute2`/`nft`/`resolvectl` 子进程（外部 `tcp-plug-sip003` 插件除外）。

## 定位与边界

**负责的事情**：

- 入站监听与流量接入：`http`、`https`、`socks5`、`mixed`、`tproxy`、`ss`、`ss2022`、`hy2`、`vless`，以及三层 `proxy.tun`。
- 内置双栈 Fake-IP DNS 服务与上游解析（UDP/TCP/DoT/DoH/DoQ/`system`），SQLite 可选持久化租约池；DNS 缓存只存 IP 与域名映射。
- 首包协议嗅探（HTTP Host、TLS SNI、QUIC Initial SNI）与可选目标覆写。
- 离线有序规则匹配（Clash/Mihomo 语法、`RULE-SET`、GeoIP/GeoSite、`UID`/`PROCESS-*`、复合逻辑）与内嵌 LuaJIT 选路；单条 TCP 连接或 UDP 会话在建立时锁定选中的出站。
- 出站传输：`direct`、`reject`、`http`、`https`、`socks5`、`ss`、`ss2022`、`hy2`、`vless`（含 `dirtls-reality-vision`、`reality-vision`、`xhttp` 与 `adtp-*` 载体）。
- Linux Netlink 策略路由（表 `2026`，优先级 `8795–8801`）、`nf_tables` 透明 TCP 重定向与 `systemd-resolved` D-Bus 自动接管/自愈。
- 可选本地 HTTPS MITM 解密、环形抓包缓冲、Rewrite 引擎与 Clash 兼容 HTTP/WebSocket API。

**不负责的事情**：

- 不提供 GUI 桌面端或 Android APK 界面（通过 [WebAPI](/docs/reference/webapi) 和 `include/calibox.h` C ABI 对接宿主）。
- 不支持 Fake-IP 以外的 `dns.mode`（`Config::validate` 强制 `dns.mode == "fake-ip"`）。
- 不在规则匹配热路径执行 DNS 查询（仅在规则明确需要且未加 `no-resolve` 时触发）。
- ADTP 出站与 `tcp-plug-sip003` 出站不支持 `dialer-proxy`；Android CLI 不支持 `proxy.system-proxy`。

## 数据包与控制流

```text
  [Client App / LAN / Kernel]
      |
      +--> TCP/UDP 53 (when dns.enable-dns-hijack=true) ---> [calibox-dns]
      |                                                      | A/AAAA Fake-IP (198.18.0.0/15, 2001:2::/64)
      |                                                      | lease table (memory / SQLite)
      v                                                      v
  [Inbounds: http/socks5/mixed/tproxy/ss/hy2/vless]   [proxy.tun (smoltcp/mixed/system)]
      |                                                      |
      +------------------------+-----------------------------+
                               v
                      [Flow + Engine]
                        1. Fake-IP reverse lookup -> restore domain
                        2. Process lookup (strict/always -> UID/name/path)
                        3. Optional Sniffer (HTTP/TLS/QUIC first packet)
                        4. Optional MITM (matched hosts only, disabled by default)
                        5. Rule engine / LuaJIT (first-match, offline)
                        6. Group resolve (select/dialer, persisted in select.db)
                               |
                               v  (outbound pinned for flow lifetime)
            +------------------+------------------+
            |                  |                  |
            v                  v                  v
        [DIRECT]           [REJECT]       [Proxy Outbounds]
     (SO_MARK=2026 /                      ss/ss2022/hy2/vless
      bind / HEv2)                        via tcp/tls/ws/xhttp/adtp-*
            |                                     |
            +--> bypass table 2026 / VpnService protect()

  Control plane:
    [calibox-webapi (axum)] <--> HTTP / WS (127.0.0.1:19090)
      - /proxies, /dialers, /connections, /rules, /dns, /logs, /capture, /configs
      - runtime state under config.data-dir: select.db, config.db, history.db, stat.db, route.db
```

## 14 个顶级 YAML 配置块

根配置结构体（`crates/config/src/lib.rs` 中 `pub struct Config`）启用 `#[serde(deny_unknown_fields, rename_all = "kebab-case")]`，任何拼写错误或未知字段会在启动和 `--check` 阶段直接报错退出。

| 顶层字段 | 必填 | 默认行为 | 职责 | 对应手册 |
| :--- | :---: | :--- | :--- | :--- |
| `config` | 否 | `mode: rule`、`log-level: info` | `data-dir`、路由模式、进程查询策略、持久化开关与自动更新源 | [通用配置](/docs/config/general) |
| `perf` | 否 | `profile: balanced` | 内存/吞吐档位、IP/域名匹配器、校验和/Salamander/GF(2⁸) SIMD 分发与缓冲尺寸 | [通用配置](/docs/config/general) |
| `stats` | 否 | 按需跟随 `api.enable` | `persist`、`users`、`connections`、`apps` 流量统计开关（关闭项零热路径开销） | [通用配置](/docs/config/general) |
| `api` | 否 | `enable: false`、`127.0.0.1:19090` | HTTP/WebSocket 控制接口、`secret`（非回环必填）、静态面板与日志脱敏 | [WebAPI](/docs/reference/webapi) |
| `users` | 否 | `[]` | 全局用户目录（认证凭据复用、`id`、`traffic-limit` 硬配额） | [通用配置](/docs/config/general) |
| `inbounds` | **是** | 无（至少 1 项） | 入站监听器列表（`http`/`https`/`socks5`/`mixed`/`tproxy`/`ss`/`ss2022`/`hy2`/`vless`） | [本地入站](/docs/protocols/local-inbounds) |
| `outbounds` | 否 | 内置 `DIRECT` 与 `REJECT` | 出站节点列表、网卡/源 IP/`routing-mark` 绑定、`dialer-proxy` 与协议配置 | [协议参考](/docs/protocols/adtp) |
| `groups` | 否 | `[]` | `select` 选择组与 `dialer` 前置拨号器组（支持嵌套，禁止成环） | [路由与策略组](/docs/config/routing) |
| `dns` | 否 | `enable: true`、`127.0.0.1:1053` | 双栈 Fake-IP 池、上游列表（`core-ns`/`ns`/`proxy-ns`/`update-ns`）、Hosts 与 53 劫持 | [DNS 与 Fake-IP](/docs/config/dns) |
| `sniffer` | 否 | `enable: false` | HTTP/TLS/QUIC 嗅探、端口范围、`force-domain`/`skip-domain` 与目标覆写 | [协议嗅探](/docs/config/sniffer) |
| `mitm` | 否 | `enable: false` | 根 CA、HTTPS 解密主机名单、Rewrite 规则与 `.sgmodule`/`.conf` 模块 | [MITM 与抓包](/docs/config/mitm) |
| `capture` | 否 | `enable: false` | HTTP / MITM HTTPS 环形抓包缓冲条数与 Body 截断上限 | [MITM 与抓包](/docs/config/mitm) |
| `proxy` | 否 | 未启用 | `proxy.tun` 透明接管与 `proxy.system-proxy`（GNOME `gsettings`） | [TUN 与透明代理](/docs/config/tun) |
| `route` | **是** | 无（至少 1 项） | 有序路由规则、`SLOT` 动态规则锚点与 `LUA` 脚本选路 | [路由与策略组](/docs/config/routing) |

## 运行形态

### 1. CLI 进程

直接通过命令行参数启动（完整参数见 `src/main.rs`）：

```sh
calibox-core [-c|-f|--config config.yaml] [-d workdir] [-ext-ctl addr] [-t|--check] [-v|--version]
```

- `-c` / `-f` / `--config`：配置文件路径（默认 `config.yaml`，须为 `.yaml` 或 `.yml`）。
- `-d`：工作目录（会先 `chdir`，影响相对路径解析与默认 `data-dir`）。
- `-ext-ctl`：覆盖启用控制 API 监听地址（支持 `:9090` 简写；非回环地址要求配置非空 `api.secret`）。
- `-t` / `--check`：执行配置解析、校验与 dry-run 装配，不绑定监听端口也不修改路由表。

### 2. systemd 服务

Linux 服务端、网关或桌面 TUN 常驻场景推荐用 systemd 托管，并在 `ExecStartPre` 中先跑 `--check`。模板见 [快速上手](/docs/guide/quickstart)。

### 3. Android 原生 CLI 与 VpnService 宿主

- **无 root `VpnService` 模式**：宿主 App 通过 `include/calibox.h` C ABI 或环境变量 `CALIBOX_TUN_FD` 传入已打开的非阻塞 `tun_fd`，并注册出站 `protect` 与 UID/包名回调。此模式下禁止配置 `enable-auto-route`、`enable-auto-redirect`、`enable-strict-route`、`enable-auto-route-lan` 及排除项，也禁止 `proxy.system-proxy`。
- **Root 守护进程模式**：由 `calibox-core` 直接创建 `calibox0` 并写入 Android 策略路由（须设置 `routing-mark` 防环）。
- **独立 CLI 模式**：仅监听回环 SOCKS5/Mixed，按 UID、进程名或路径分流。

## Linux 权限矩阵

尽量使用最小 Linux Capabilities，而非长期以完整 `root` 运行：

| 功能 / 配置项 | 所需权限 | 说明 |
| :--- | :--- | :--- |
| 监听高位端口（≥1024）的普通入站与 `adtp-udp` | 无特权 | 标准用户态 TCP/UDP 套接字 |
| 监听低位端口（<1024，如 `53` / `443`） | `CAP_NET_BIND_SERVICE` | 绑定特权端口 |
| `interface-name`（`SO_BINDTODEVICE`） | `CAP_NET_RAW` | 绑定入站/出站/DNS 套接字到指定网卡 |
| `routing-mark`（`SO_MARK`） | `CAP_NET_ADMIN` 或 `CAP_NET_RAW` | 注入防火墙策略路由标记 |
| `proxy.tun`（自建设备、`enable-auto-route`、`enable-auto-redirect`） | `CAP_NET_ADMIN` | 创建 TUN、操作 `NETLINK_ROUTE` 与 `NETLINK_NETFILTER` `nf_tables` |
| `proxy.tun.file-descriptor`（继承 `tun_fd`） | 无特权 | 宿主已打开 FD 并自行管理路由 |
| `proxy.tun.forward-icmp: direct` / `<iface>` | `CAP_NET_RAW`（视 `ping_group_range`） | 未放开无特权 ICMP 套接字或指定网卡名时需要 |
| `inbounds[].type: tproxy` | `CAP_NET_ADMIN` | 设置 `IP_TRANSPARENT` / `IPV6_TRANSPARENT` |
| `transport.type: adtp-ftcp-mimic` | `CAP_BPF` + `CAP_NET_ADMIN` (+ `CAP_NET_RAW`) | 通过 `SYS_bpf` 挂载 `TCX`/`XDP` 并在指定 `ebpf-iface` 时绑定设备 |
| `transport.type: adtp-ftcp-tun` | `CAP_NET_ADMIN` | 创建 `/30` TUN 设备（`/dev/net/tun`）与 `NFT_TABLE_F_OWNER` NAT 表 |
| `find-process-mode` / `UID` / `PROCESS-*`（`hidepid` 下跨 UID） | `CAP_SYS_PTRACE` 或 `root` | 读取其他 UID 的 `/proc/<pid>/exe` |

进一步阅读：[快速上手](/docs/guide/quickstart)、[实测基准](/docs/guide/benchmarks)、[架构与契约](/docs/reference/architecture)。
