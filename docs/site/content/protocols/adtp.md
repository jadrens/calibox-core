---
title: ADTP
sidebar_position: 1
---

# ADTP

## 协议定义

ADTP（Adaptive Datagram Transport Protocol，`calibox-adtp`）是一种面向高丢包、突发乱序、长肥管道（LFN）及 UDP QoS 限速环境的低延迟多路复用传输协议。

协议设计遵循四项约束：

- **固定 10B 基础头 + 按需 TLV 扩展**：数据阶段无扩展字节开销，握手、协商与认证字段全部放入按需扩展区。
- **`cid & 1` 双模式硬隔离**：连接 ID 最低比特将连接严格划分为前向纠错模式（`mode: fec`）与纯重传模式（`mode: retransmit`），两者帧语义、内存分配与拥塞控制互不混用。
- **默认零加密数据面**：面向 `ss2022`、`vless` 等上层已加密代理消除双重加密与 16B Tag 开销；配置 PSK 时仅在握手扩展区附加 16B BLAKE3 Keyed MAC 防主动探测。
- **无队头阻塞（No HoL Blocking）**：外层 Fake-TCP 仅推进 `seq`/`ack` 状态机，不做内核字节流重排；所有流与数据报帧在 ADTP 层独立交付。

## 报文与封装结构

![ADTP v1 线缆格式与三种传输载体](/diagrams/adtp-wire.svg)

### 10B 统一基础头（Big-Endian）

| 字段 | 位宽 | 说明 |
| --- | :---: | --- |
| `ver` | `4b` | 协议版本（当前为 `1`） |
| `pkt_type` | `3b` | 包类型标识 |
| `ext` | `1b` | `1` 时后接 `ext_len(2B)` 与 `[len(2B) \| type(2B) \| data]` TLV 列表；数据面为 `0` |
| `flags` | `6b` | 包标志位 |
| `chk2` | `2b` | 前 14 bit 的 2-bit XOR-fold 校验（非零种子 `0x01`），失败静默丢弃 |
| `conn_id` | `32b` | 连接 ID；`conn_id & 1 == 0` 为 FEC 模式，`1` 为重传模式 |
| `packet_number` | `32b` | 单调递增包号 |

### Fake-TCP 外层头与抗 GRO 帧定界

数据阶段外层 Fake-TCP 固定为 `Data Offset = 5`（20B 标准 TCP 头），**禁止携带 TCP Timestamp 选项（Kind=8）**，防止中间箱 PAWS 丢弃乱序或延迟到达的数据包。TCP 载荷内使用 `[u16 be_len][adtp_packet]` 前缀切分报文，抵抗内核 NAPI GRO 粘包。

### 三种传输载体

| 载体 | 外层协议 | 开销（v4 / v6） | 权限与平台 | 防 RST 机制 |
| --- | --- | :---: | --- | --- |
| `adtp-udp` | UDP（`17`） | `28B / 48B` | 无特权，全平台双栈 | 不涉及内核 TCP 栈 |
| `adtp-ftcp-mimic` | Fake-TCP（`6`） | `42B / 62B` | `CAP_BPF` + `CAP_NET_ADMIN`，Linux 5.10+ | `XDP` / `TCX ingress` 在进入 TCP 栈前原地改回 UDP |
| `adtp-ftcp-tun` | Fake-TCP（`6`） | `42B`（IPv4） | `CAP_NET_ADMIN` + `/dev/net/tun`，Linux | 独立 `/30` 对端 IP + `nf_tables` 状态 NAT |

## 握手与连接生命周期

![ADTP 握手时序与双模式硬隔离](/diagrams/adtp-lifecycle.svg)

1. **Fake-TCP 三次握手（仅 `adtp-ftcp-*`）**：`SYN`（32B：MSS、SACK Permitted、Window Scale，无 Timestamp）→ `SYN+ACK`（对称选项）→ `ACK|PSH`（20B，**直接捎带 ADTP 0-RTT `CLIENT_HELLO`**）。
2. **0-RTT 防重放校验**：服务端校验 `|server_now_ms - client_ts_ms| <= replay-window-ms`（默认 `30000 ms`）并查重 `client_nonce`。命中重放或时钟超差时丢弃早期帧；若 PSK 合法则返回无状态 `RETRY`（含 `retry_token`）要求 1-RTT 重试。
3. **保活与异常 RST**：空闲超过 `keepalive-interval-sec`（默认 `15s`）时发送最小 `PING` 帧推进 `tcp.seq`/`ack`。收到窗口外异常 `RST` 不立即销毁会话，触发 `PATH_CHALLENGE` 探活或沿用原 `conn_id` 重建外层四元组。
4. **强杀回收**：`adtp-ftcp-mimic` 在 Linux 6.6+ 通过 `BPF_LINK_CREATE` 绑定 fd 自动卸载；`adtp-ftcp-tun` 通过 `NFT_TABLE_F_OWNER` 随 Netlink fd 关闭自动删表。

## 核心机制

### 双模式硬隔离（`cid & 1`）

- **FEC 模式（`cid & 1 == 0`，默认）**：关闭 BBR/Copa，由二维联合效用优化器 `UtilityOptimizer(x, y, dial)` 控制在途预算与冗余比例。使用三合一 `FEC_ACK`（严格区分物理收到区间 `recv_ranges` 与 FEC 恢复区间 `fec_ranges`），对流保留低频 ARQ 兜底，对 `DATAGRAM` 不重传。持续 0 丢包链路上即使 `dial = -100` 冗余仍自动收敛至约 `0%`。
- **重传模式（`cid & 1 == 1`）**：零 FEC 编解码内存分配、零 `T_fec_grace` 等待，仅使用 `RETX_ACK` 与 RACK-TLP，搭配 `bbr3` / `copa` / `brutal-guarded` / `brutal`。

### GF(2⁸) 编码与 SIMD

默认 `rlc-gf256` 弹性滑窗随机线性码，支持 `rs-block` 与 `xor-tail`。热点算子 `mul_add_slice` 在支持 AVX2/SSE2/NEON 时通过启动期函数指针分发 SIMD 路径。

### `adtp-ftcp-mimic` 原地改写

用户态 UDP 套接字开启 `SO_NO_CHECK`（IPv6 为 `UDP_NO_CHECK6_TX`/`RX`），在载荷前写入 12B 控制头（`"MMC"` + `flags` + `seq` + `ack_seq`）。因 `8B udphdr + 12B mimic_hdr == 20B tcphdr`，`tc/egress` 与 `xdp`/`tc/ingress` 无需调用 `bpf_skb_adjust_room` 即可原地完成 UDP ↔ Fake-TCP 转换。Linux 下强制 `IP_PMTUDISC_PROBE`（`DF=1`）防止 IP 分片绕过 XDP。

服务端可选配置 `transport.config.allow-udp-fallback: true`（默认 `false`），允许同一 UDP 端口兼收并直回原生 `adtp-udp` 报文；客户端无特权时可通过 [`config.on-unprivileged`](/docs/config/config/#onunprivilegedobject) 选择 `error`、`fallback-udp`、`fallback-tcp` 或 `disable`（均支持可选回落端口公式）。

### `adtp-ftcp-tun` 隔离 NAT

通过 `tun-rs` 创建专属 `/30` 点对点网卡（默认 `100.127.x.1/30`），主机 `.1` 绑给内核 TUN，相邻 `.2` 专供用户态 Fake-TCP 栈。纯 Rust `NETLINK_NETFILTER` 下发服务端 `DNAT` 或客户端 `MASQUERADE`（缺失模块自动回退 `SNAT`），并开启 `nf_conntrack_tcp_be_liberal = 1` 防止高乱序包被判 `INVALID`。

### 启动档位、热启动与单端覆盖

发送端启动策略完全本地生效、不做协议协商（客户端控上传、服务端控下载）：

- **四档 `startup`**：`conservative` / `normal`（默认）/ `aggressive` / `insane`，控制初始 `cwnd`、初始 `pacing`、ACK 增长斜率与发送热启动上限。
- **热启动与 `ml-startup`**：默认开启本端发送历史热启动（`congestion.warm-start: true`）与反向接收历史保守提示（`congestion.rx-warm-start: true`）；`congestion.ml-startup` 默认 `false`（仅 `auto`/`bbr3`）。
- **单端 `startup-overrides`（22 项）**：含通用 5 项、FEC 专用 8 项与纯重传专用 9 项，省略沿用所选 `startup` 档位（要求 `auto`/`bbr3` 且 `ml-startup: false`）。

完整参数与校验约束见 [inbounds / ADTP](/docs/config/inbounds/#adtp)。

> 提示：仅 `feat/adtp-recovery-v2` 分支新增 `fec.recovery`（`legacy` / `analytic` / `delay-model` / `online` / `neural`）、`fec.overhead-price-milli` 与 `fec.exogenous-delay-filter`，`main` 分支会因 `deny_unknown_fields` 拒绝。

完整 YAML 配置参数与双端示例见 [配置概览](/docs/config/overview/) 与 [ADTP 参数说明](/docs/config/overview/#完整配置全量选项-yaml)。
