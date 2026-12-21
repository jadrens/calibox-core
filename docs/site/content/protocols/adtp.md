---
title: ADTP
sidebar_position: 1
---

# ADTP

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

ADTP（`calibox-adtp`）是面向高丢包、乱序与长肥管道（LFN）的多路复用传输层，作为 `ss`、`ss2022`、`vless` 的 `transport.type` 配置。

> 注意：标注 **`feat/adtp-recovery-v2`** 的字段仅存在于该开发分支，**`main` 分支会因 `deny_unknown_fields` 拒绝**。ADTP 出站本身禁设 `dialer-proxy`；下游可通过 `dialer-proxy` 指向 ADTP 出站。`ss`/`ss2022` 启用 `adtp-*` 且 `enable-udp: true` 时强制走 UoT v2。

## `transport.type`

| 项 | `adtp-udp` | `adtp-ftcp-mimic` | `adtp-ftcp-tun` |
| --- | --- | --- | --- |
| 外层协议 | UDP（`17`） | Fake-TCP（`6`，数据头 20B） | Fake-TCP（`6`，数据头 20B） |
| 外层开销（v4 / v6） | `28B / 48B` | `42B / 62B`（含 2B 帧长前缀） | `42B`（IPv4） |
| 权限 | 无特权 | `CAP_BPF` + `CAP_NET_ADMIN` | `CAP_NET_ADMIN` + `/dev/net/tun` |
| 平台 | 全平台双栈 | Linux 5.10+（6.6+ `TCX` 双栈） | Linux（IPv4，`nf_tables`+`nf_nat`） |
| 监听端口 | UDP | 同号 **TCP + UDP** | TCP |
| 防 RST | 不涉及 | `XDP`/`TCX` 入向改回 UDP | 独立 `/30` + `nf_tables` NAT |
| 强杀回收 | Socket 关闭 | 6.6+ `BPF_LINK_CREATE` 自动卸载 | `NFT_TABLE_F_OWNER` 自动删表 |

10B 基础头：`ver(4b) | pkt_type(3b) | ext(1b)`、`flags(6b) | chk2(2b)`、`conn_id(u32)`、`packet_number(u32)`。`cid & 1 == 0` 为 `fec` 模式，`cid & 1 == 1` 为 `retransmit` 模式。Fake-TCP 数据阶段固定 `Data Offset = 5`（无 Timestamp），载荷前带 `[u16 be_len]` 抵抗 GRO 粘包。`adtp-ftcp-mimic` 在 Linux 下强制 `IP_PMTUDISC_PROBE`（`DF=1`）。

## `transport.config`

```yaml
transport:
  type: adtp-ftcp-mimic
  config:
    cipher: none
    psk: '<64-hex-or-base64>'   # 入站使用 psks: []
    ebpf-iface: eth0
    ebpf-object: built-in
    enable-zero-rtt: true       # 入站使用 allow-zero-rtt
    replay-window-ms: 30000
    replay-cache-capacity: 65536
    mode: fec
    dial: 0
    fec: {}
    # congestion: {}            # 仅 mode: retransmit
    mtu: { initial: 1380, max: 1460 }
    perf: {}
    max-streams: 256
    max-pool-connections: 1
    max-datagram-size: 1200
    keepalive-interval-sec: 15
    idle-timeout-sec: 120
    handshake-timeout-ms: 5000
    algo-switch-caps: 7
    path-cache-capacity: 256
    path-cache-ttl-secs: 1800
    protocol-version: 1
    supported-versions: [1]
```

**`cipher`**: `string`

默认 `none`。可选：`none` | `auto` | `auto-fast` | `chacha20-poly1305` | `aes-128-gcm` | `chacha8-poly1305` | `chacha12-poly1305` | `chacha8-lite`。

**`psk` / `psks`**: `string` | `[u8; 32]` / `array`

32B 密钥（64 位 Hex、Base64 或字节数组，禁全零）。`cipher != none` 时必填；`none` 时可选用于握手 BLAKE3 MAC。

**`bind-addr`**: `SocketAddr`

仅出站。非 `0` 端口时连接池收敛为 `1`。

**`ebpf-iface`**: `string`

仅 `adtp-ftcp-mimic`。默认按路由自动探测；显式指定时同步 `SO_BINDTODEVICE`。

**`ebpf-object`**: `string`

仅 `adtp-ftcp-mimic`。默认 `built-in`，或自定义 `.o` 文件路径（相对 YAML 目录）。

**`tun-name`**: `string`

仅 `adtp-ftcp-tun`。默认 `adtps<port>` / `adtpc<pid>_<seq>`，`1..=15` 字符。

**`tun-ip`**: `string`

仅 `adtp-ftcp-tun`。默认自动分配 `100.127.x.1/30`；IPv4 CIDR，`prefix ∈ 1..=30`，禁 `0.0.0.0`。

**`enable-zero-rtt` / `allow-zero-rtt`**: `bool`

默认 `true`。出站 / 入站 0-RTT 首包开关。

**`replay-window-ms`**: `u64`

仅入站，默认 `30000`。范围 `1..=300000` ms。

**`replay-cache-capacity`**: `usize`

仅入站，默认 `65536`。`>= 16`，每 `psk_id` Nonce 去重桶容量。

**`mode`**: `string`

默认 `fec`。`fec`（`UtilityOptimizer` + `FEC_ACK`/`FEC_REPAIR`/`DIAL_UPDATE`，持续 0 丢包收敛至约 `0%`）或 `retransmit`（零 FEC 分配，`RETX_ACK` + RACK-TLP）。

**`dial`**: `i8`

默认 `0`。范围 `-100..=100`；`retransmit` 模式下必须为 `0`。

**`fec`**: `FecObject`

FEC 参数块（`mode: fec` 生效）。

**`congestion`**: `CongestionObject`

拥塞控制参数块（仅 `mode: retransmit` 允许非默认值）。

**`mtu`**: `MtuObject`

MTU 预算与 DPLPMTUD 上限。

**`perf`**: `AdtpPerfObject`

可选。按字段覆盖顶层 `perf` 派生值。

**`max-streams`**: `u64`

默认 `256`。`>= 1`，单连接并发双向流上限。

**`max-pool-connections`**: `usize`

仅出站，默认 `1`。`>= 1`，连接池上限。

**`max-datagram-size`**: `u16`

默认 `1200`。`0` 禁用 `DATAGRAM`。

**`keepalive-interval-sec`**: `u16`

默认 `15`。范围 `5..=120` 秒。

**`idle-timeout-sec`**: `u16`

默认 `120`。须 `>= keepalive-interval-sec`。

**`handshake-timeout-ms`**: `u64`

仅出站，默认 `5000`。`>= 100` ms。

**`algo-switch-caps`**: `u8`

默认 `7`。范围 `0..=7`，动态协商能力位掩码。

**`path-cache-capacity`**: `usize`

默认 `256`。按对端 IP 缓存路径画像的容量（`0` 禁用）。

**`path-cache-ttl-secs`**: `u64`

默认 `1800`。路径画像缓存有效期（秒）。

**`protocol-version` / `supported-versions`**: `u16` / `[u16]`

默认 `1` / `[1]`。版本协商参数。

### FecObject

```yaml
fec:
  codec: rlc-gf256
  policy: auto
  max-window: 32
  fixed-redundancy-bps: 2000
  fixed-k: 10
  fixed-m: 3
  # 仅 feat/adtp-recovery-v2 分支：
  # recovery: analytic
  # overhead-price-milli: 250
  # exogenous-delay-filter: true
```

**`codec`**: `string`

默认 `rlc-gf256`。可选：`rlc-gf256` | `rs-block` | `xor-tail` | `none`。

**`policy`**: `string`

默认 `auto`。可选：`auto` | `fixed` | `off`。

**`max-window`**: `u8`

默认 `32`。范围 `1..=64`。

**`fixed-redundancy-bps`**: `u16`

默认 `2000`（`20%`）。范围 `0..=10000`。

**`fixed-k` / `fixed-m`**: `u8`

默认 `10` / `3`。`rs-block + fixed` 时须 `>= 1` 且 `k+m <= 64`。

**`recovery`**: `string`

**仅 `feat/adtp-recovery-v2`**。默认 `analytic`；可选 `legacy` | `analytic` | `delay-model` | `online` | `neural`。

**`overhead-price-milli`**: `u16`

**仅 `feat/adtp-recovery-v2`**。默认 `250`，千分比冗余代价系数。

**`exogenous-delay-filter`**: `bool`

**仅 `feat/adtp-recovery-v2`**。默认 `true`，常驻外生延迟剔除开关。

### CongestionObject

```yaml
congestion:
  algo: auto
  up-bps: 13107200
  down-bps: 26214400
  guard-delay-ms: 45
```

仅 `mode: retransmit` 允许配置；`mode: fec` 下设为非默认值会被校验拒绝。

**`algo`**: `string`

默认 `auto`。可选：`auto` | `bbr3` | `copa` | `brutal-guarded` | `brutal`。

**`up-bps`**: `u64`

默认 `13107200` B/s（约 `100 Mbps`，1024 进制）。

**`down-bps`**: `u64`

默认 `26214400` B/s（约 `200 Mbps`）。

**`guard-delay-ms`**: `u16`

默认 `45`。范围 `1..=5000` ms，`brutal-guarded` 排队时延退避阈值。

### MtuObject

```yaml
mtu:
  initial: 1380
  max: 1460
```

**`initial`**: `u16`

默认 `1380`。须 `>= 1200` 且 `<= max`。

**`max`**: `u16`

默认 `1460`。范围 `initial..=9000`（PPPoE 建议 `<= 1452`）。

### AdtpPerfObject

```yaml
perf:
  profile: balanced
  gf256-fec: auto
  checksum: auto
  conn-window: 4194304
  stream-window: 1048576
  fec-max-window: 32
  replay-window-packets: 2048
  slab-pool-bytes: 2097152
```

未填写字段自动继承顶层 `perf` 派生值。

**`profile`**: `string`

`low-memory` | `balanced` | `max-throughput`。

**`gf256-fec` / `checksum`**: `string`

`auto` | `scalar` | `simd`。

**`conn-window` / `stream-window`**: `usize`

`balanced` 默认 `4 MiB` / `1 MiB`；须 `>= 64 KiB` / `>= 16 KiB` 且 `stream <= conn`。

**`fec-max-window`**: `u8`

范围 `1..=64`（低内存 `16` / 默认 `32` / 吞吐 `64`）。

**`replay-window-packets`**: `usize`

`>= 64`（低内存 `512` / 默认 `2048` / 吞吐 `4096`）。

**`slab-pool-bytes`**: `usize`

缓冲池上限（低内存 `512 KiB` / 默认 `2 MiB` / 吞吐 `8 MiB`）。

## 自检命令

```sh
sudo tcpdump -ni eth0 'tcp port 54445' -c 20   # 应见 [S]/[S.]/[P.]，无 TS val 与 [R]
sudo bpftool net show dev eth0                 # mimic：确认挂载 XDP/TCX
sudo nft list tables | grep calibox_adtp_tun   # tun：确认 NAT 表
```
