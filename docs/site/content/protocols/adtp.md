---
title: ADTP
sidebar_position: 1
---

# ADTP

ADTP（`calibox-adtp`）是面向高丢包、乱序、长肥管道（LFN）的多路复用传输层，作为 `ss`、`ss2022`、`vless` 的 `transport.type` 配置。

标注 **`feat/adtp-recovery-v2`** 的字段仅存在于该开发分支，**`main` 分支会因 `deny_unknown_fields` 拒绝**。

## 线缆与模式

- **10B 基础头**：`ver(4b) | pkt_type(3b) | ext(1b)`、`flags(6b) | chk2(2b)`、`conn_id(u32)`、`packet_number(u32)`。`ext == 0` 时无扩展头。
- **`cid & 1` 双模式硬隔离**：
  - `mode: fec`（`cid & 1 == 0`，默认）：`UtilityOptimizer` + `dial ∈ [-100, 100]` 驱动，`FEC_ACK`/`FEC_REPAIR`/`DIAL_UPDATE`，流保留低频 ARQ，`DATAGRAM` 不重传；持续 0 丢包下冗余收敛至约 `0%`。
  - `mode: retransmit`（`cid & 1 == 1`）：零 FEC 分配，`RETX_ACK` + RACK-TLP + `bbr3`/`copa`/`brutal-guarded`/`brutal`。
- ADTP 出站本身禁设 `dialer-proxy`；下游可通过 `dialer-proxy` 指向 ADTP 出站。`ss`/`ss2022` 启用 `adtp-*` 且 `enable-udp: true` 时强制走 UoT v2。

## 三种载体（`transport.type`）

| 项 | `adtp-udp` | `adtp-ftcp-mimic` | `adtp-ftcp-tun` |
| --- | --- | --- | --- |
| 外层协议 | UDP（`17`） | Fake-TCP（`6`，数据头 20B） | Fake-TCP（`6`，数据头 20B） |
| 外层开销（v4 / v6） | `28B / 48B` | `42B / 62B`（含 2B 帧长前缀） | `42B`（IPv4） |
| 专属字段 | 无 | `ebpf-iface`、`ebpf-object` | `tun-name`、`tun-ip` |
| 权限 | 无特权 | `CAP_BPF` + `CAP_NET_ADMIN` | `CAP_NET_ADMIN` + `/dev/net/tun` |
| 平台 | 全平台双栈 | Linux 5.10+（6.6+ `TCX` 双栈） | Linux（IPv4，`nf_tables`+`nf_nat`） |
| 监听端口 | UDP | 同号 **TCP + UDP** | TCP |
| 防 RST | 不涉及 | `XDP`/`TCX` 入向改回 UDP | 独立 `/30` + `nf_tables` NAT |
| 强杀回收 | Socket 关闭 | 6.6+ `BPF_LINK_CREATE` 自动卸载 | `NFT_TABLE_F_OWNER` 自动删表 |

Fake-TCP 数据阶段固定 `Data Offset = 5`（无 TCP Timestamp），载荷前带 `[u16 be_len]` 抵抗 GRO 粘包。

| 载体字段 | 默认 | 约束 / 说明 |
| --- | --- | --- |
| `ebpf-iface` | 自动探测 | 仅 `adtp-ftcp-mimic`；显式指定时同步 `SO_BINDTODEVICE` |
| `ebpf-object` | `built-in` | `built-in` 或 `.o` 文件路径（相对 YAML 目录） |
| `tun-name` | `adtps<port>` / `adtpc<pid>_<seq>` | 仅 `adtp-ftcp-tun`，`1..=15` 字符 |
| `tun-ip` | 自动 `100.127.x.1/30` | IPv4 CIDR，`prefix ∈ 1..=30`，禁 `0.0.0.0` |

## `transport.config` 参数表

### 基础、安全与 0-RTT

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `cipher` | `string` | `none` | `none` / `auto` / `auto-fast` / `chacha20-poly1305` / `aes-128-gcm` / `chacha8-poly1305` / `chacha12-poly1305` / `chacha8-lite` |
| `psk` / `psks` | `string` / `array` | — / `[]` | 32B（64 位 Hex、Base64 或字节数组，禁全零）；`cipher != none` 必填；`none` 时可选用于握手 BLAKE3 MAC |
| `bind-addr` | `SocketAddr` | 自动 | 仅出站；非 `0` 端口时连接池收敛为 `1` |
| `enable-zero-rtt` / `allow-zero-rtt` | `bool` | `true` | 出站 / 入站 0-RTT 首包开关 |
| `replay-window-ms` | `u64` | `30000` | `1..=300000` ms，入站 0-RTT 时间窗 |
| `replay-cache-capacity` | `usize` | `65536` | `>= 16`，每 `psk_id` Nonce 去重桶容量 |
| `mode` | `string` | `fec` | `fec` / `retransmit` |
| `dial` | `i8` | `0` | `-100..=100`；`retransmit` 下必须为 `0` |

### `fec` 块

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `fec.codec` | `string` | `rlc-gf256` | `rlc-gf256` / `rs-block` / `xor-tail` / `none` |
| `fec.policy` | `string` | `auto` | `auto` / `fixed` / `off` |
| `fec.max-window` | `u8` | `32` | `1..=64` |
| `fec.fixed-redundancy-bps` | `u16` | `2000` | `0..=10000`（`2000` = `20%`） |
| `fec.fixed-k` / `fec.fixed-m` | `u8` | `10` / `3` | `rs-block + fixed` 时 `>= 1` 且 `k+m <= 64` |
| `fec.recovery` | `string` | `analytic` | **仅 `feat/adtp-recovery-v2`**：`legacy` / `analytic` / `delay-model` / `online` / `neural` |
| `fec.overhead-price-milli` | `u16` | `250` | **仅 `feat/adtp-recovery-v2`**：千分比冗余代价系数 |
| `fec.exogenous-delay-filter` | `bool` | `true` | **仅 `feat/adtp-recovery-v2`**：常驻外生延迟剔除开关 |

### `congestion` 块（仅 `mode: retransmit`）

`mode: fec` 下设为非默认值会报错。

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `congestion.algo` | `string` | `auto` | `auto` / `bbr3` / `copa` / `brutal-guarded` / `brutal` |
| `congestion.up-bps` | `u64` | `13107200` | B/s（默认约 `100 Mbps`，1024 进制） |
| `congestion.down-bps` | `u64` | `26214400` | B/s（默认约 `200 Mbps`） |
| `congestion.guard-delay-ms` | `u16` | `45` | `1..=5000` ms，`brutal-guarded` 退避阈值 |

### `mtu`、`perf` 与会话参数

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `mtu.initial` / `mtu.max` | `u16` | `1380` / `1460` | `initial >= 1200`，`max ∈ initial..=9000`（PPPoE 建议 `<= 1452`） |
| `perf.profile` | `string` | 继承顶层 | `low-memory` / `balanced` / `max-throughput` |
| `perf.gf256-fec` / `perf.checksum` | `string` | 继承顶层 | `auto` / `scalar` / `simd` |
| `perf.conn-window` / `perf.stream-window` | `usize` | `4 MiB` / `1 MiB` | `>= 64 KiB` / `>= 16 KiB` 且 `stream <= conn` |
| `perf.fec-max-window` | `u8` | `32` | `1..=64`（低内存 `16` / 吞吐 `64`） |
| `perf.replay-window-packets` | `usize` | `2048` | `>= 64`（低内存 `512` / 吞吐 `4096`） |
| `perf.slab-pool-bytes` | `usize` | `2 MiB` | 缓冲池上限（低内存 `512 KiB` / 吞吐 `8 MiB`） |
| `max-streams` | `u64` | `256` | `>= 1`，单连接并发双向流上限 |
| `max-pool-connections` | `usize` | `1` | `>= 1`，出站连接池上限 |
| `max-datagram-size` | `u16` | `1200` | `0` 禁用 `DATAGRAM` |
| `keepalive-interval-sec` / `idle-timeout-sec` | `u16` | `15` / `120` | 保活 `5..=120`；空闲 `>= keepalive` |
| `handshake-timeout-ms` | `u64` | `5000` | `>= 100`，仅出站 |
| `algo-switch-caps` | `u8` | `7` | `0..=7`，动态协商位掩码 |
| `path-cache-capacity` / `path-cache-ttl-secs` | `usize` / `u64` | `256` / `1800` | 按对端 IP 缓存路径画像 |
| `protocol-version` / `supported-versions` | `u16` / `u16[]` | `1` / `[1]` | 版本协商 |

`adtp-ftcp-mimic` 在 Linux 下强制 `IP_PMTUDISC_PROBE`（`DF=1`），避免 IP 分片绕过 XDP 并防止共享服务端套接字被 `EMSGSIZE` 阻塞。

## 双端示例（`SS2022` + `adtp-ftcp-mimic`）

```yaml
# 服务端（CAP_BPF + CAP_NET_ADMIN；安全组放行 TCP 54445）
inbounds:
  - name: ss2022-mimic-in
    type: ss2022
    listen: '0.0.0.0:54445'
    cipher: 2022-blake3-chacha8-lite
    password: '<32-byte-base64-key>'
    enable-udp: true
    transport:
      type: adtp-ftcp-mimic
      config:
        cipher: none
        ebpf-object: built-in
        mode: fec
        dial: 100

# 客户端（CAP_BPF + CAP_NET_ADMIN）
outbounds:
  - name: edge-ss2022-mimic
    type: ss2022
    server: edge.example.org
    port: 54445
    cipher: 2022-blake3-chacha8-lite
    password: '<32-byte-base64-key>'
    enable-udp: true
    transport:
      type: adtp-ftcp-mimic
      config:
        cipher: none
        ebpf-object: built-in
        mode: fec
        dial: 100
        enable-zero-rtt: true
```

## 自检命令

```sh
sudo tcpdump -ni eth0 'tcp port 54445' -c 20   # 应见 [S]/[S.]/[P.]，无 TS val 与 [R]
sudo bpftool net show dev eth0                 # mimic：确认挂载 XDP/TCX
sudo nft list tables | grep calibox_adtp_tun   # tun：确认 NAT 表
```
