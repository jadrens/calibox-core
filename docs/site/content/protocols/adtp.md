---
title: ADTP 传输协议
sidebar_position: 2
---

ADTP（Adaptive Datagram Transport Protocol，`calibox-adtp`）是面向高丢包、突发乱序、长肥管道（LFN）及 UDP QoS 限速环境的低延迟多路复用传输层。它作为 `ss`、`ss2022` 与 `vless` 的 `transport.type` 存在，所有结构均启用 `deny_unknown_fields` 与 `kebab-case` 严格校验。

本文参数已逐项对照当前 `main` 的 `crates/adtp/src/config.rs`；仅存在于开发分支 `feat/adtp-recovery-v2` 的新增字段已单独标注，**`main` 分支会拒绝这些未合入字段**。

## 核心线缆与架构

- **10 字节统一基础头**：`ver(4b) | pkt_type(3b) | ext(1b)`、`flags(6b) | chk2(2b)`、`conn_id(u32)`、`packet_number(u32)`。`chk2` 为前 14 bit 的 2-bit XOR-fold 校验（非零种子 `0x01`），入口校验失败静默丢弃。
- **按需扩展区（`ext == 1`）**：仅握手/协商/重试包附加 `ext_len(u16)` + 若干 `[len(u16) | type(u16) | data]` TLV；数据阶段 `ext == 0` 时零扩展开销。
- **`cid & 1` 双专用模式硬隔离**：
  - **`mode: fec`（`cid & 1 == 0`，默认）**：关闭 BBR/Copa，由二维联合效用优化器 `UtilityOptimizer` + 连续挡位 `dial ∈ [-100, 100]` 驱动；使用三合一 `FEC_ACK`、`FEC_REPAIR`、`DIAL_UPDATE`，对 `AdtpStream` 保留低频 ARQ 兜底，`DATAGRAM` 不重传。持续 0 丢包链路上即使 `dial: -100`，冗余也会自动收敛到约 `0%`。
  - **`mode: retransmit`（`cid & 1 == 1`）**：零 FEC 内存分配、零 `T_fec_grace` 等待，仅使用极简 `RETX_ACK` 与 RACK-TLP + `BBRv3` / `Copa` / `Brutal` / `BrutalGuarded`。收到 FEC 专属帧直接报错或忽略。
- **出站链式限制**：ADTP 节点自身**不允许**配置 `dialer-proxy`；下游节点可通过 `dialer-proxy` 指向 ADTP 节点。`ss`/`ss2022` 启用 `adtp-*` 且 `enable-udp: true` 时自动启用 `udp-over-tcp` v2（显式设为 `false` 报错）。

## 三种载体对比（`transport.type`）

不再使用旧版 `backend` / `backend-opts` 字段（配置即报错），直接由 `transport.type` 指定底层载体：

| 维度 | `adtp-udp` | `adtp-ftcp-mimic` | `adtp-ftcp-tun` |
| :--- | :--- | :--- | :--- |
| 外层协议 | 标准 UDP（`IPPROTO_UDP = 17`） | Fake-TCP（`IPPROTO_TCP = 6`，握手 32B / 数据 20B） | Fake-TCP（`IPPROTO_TCP = 6`，握手 32B / 数据 20B） |
| 外层头部开销 | IPv4 `28B` / IPv6 `48B` | IPv4 `42B` / IPv6 `62B`（含 2B GRO 帧长前缀） | IPv4 `42B`（含 2B GRO 帧长前缀） |
| 载体专属字段 | 无 | `ebpf-iface`、`ebpf-object` | `tun-name`、`tun-ip` |
| 所需权限 | 无特权 | `root` 或 `CAP_BPF + CAP_NET_ADMIN` | `root` 或 `CAP_NET_ADMIN` + `/dev/net/tun` |
| 支持平台 | Linux / Android / macOS / Windows（双栈） | Linux 5.10+（6.6+ 原生 `TCX`，双栈） | Linux（IPv4，依赖 `nf_tables` + `nf_nat`） |
| 监听占用端口 | 仅 UDP 端口 | 同号 **TCP + UDP** 端口 | 仅 TCP 端口 |
| 防内核 `RST` 机制 | 不涉及 TCP 栈 | `XDP` / `TCX ingress` 在进入 TCP 栈前原地改回 UDP | 独立 `/30` 对端 IP + `nf_tables` 状态 `DNAT`/`MASQUERADE` |
| 强杀回收（`SIGKILL`） | Socket 自动关闭 | 6.6+ `BPF_LINK_CREATE` 绑定 fd 自动卸载 | `NFT_TABLE_F_OWNER` 绑定 Netlink fd 自动删表 |

### 载体专属参数

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ebpf-iface` | `string` | 自动按路由探测 | 非空网卡名；仅 `adtp-ftcp-mimic` | 双端 | eBPF `TCX`/`XDP` 挂载网卡，显式指定时同步 `SO_BINDTODEVICE` |
| `ebpf-object` | `string` | `built-in` | `built-in` 或 `.o` 文件路径；仅 `adtp-ftcp-mimic` | 双端 | `built-in` 使用内嵌 `adtp_mimic.o`；自定义路径相对 YAML 解析 |
| `tun-name` | `string` | 服务端 `adtps<port>` / 客户端 `adtpc<pid>_<seq>` | `1..=15` 字符非空；仅 `adtp-ftcp-tun` | 双端 | 点对点 TUN 网卡名；客户端显式指定时连接池收敛为 1 |
| `tun-ip` | `string` | 自动分配 `100.127.x.1/30` | IPv4 CIDR `IP/prefix`，`prefix ∈ 1..=30`；仅 `adtp-ftcp-tun` | 双端 | 禁填 `0.0.0.0`、网络/广播地址。斜杠前主机 IP（如 `.1`）赋给内核 TUN，相邻主机 IP（如 `.2`）供用户态 Fake-TCP 栈使用 |

> Fake-TCP 数据阶段固定 `Data Offset = 5`（20B），**严禁 TCP Timestamp 选项**以规避中间箱 PAWS 丢弃乱序包。`adtp-ftcp-mimic` 与 `adtp-ftcp-tun` 在 TCP 载荷内使用 `[u16 be_len][adtp_packet]` 帧前缀抵抗 NAPI GRO 粘包。

## `transport.config` 完整参数表

### 基础、模式、安全与 0-RTT

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `cipher` | `string` | `none` | `none` / `auto` / `auto-fast` / `chacha20-poly1305` / `aes-128-gcm` / `chacha8-poly1305` / `chacha12-poly1305` / `chacha8-lite` | 双端 | 数据面加密套件。配合 `ss2022` / `vless` 时推荐保持 `none`（0B Tag） |
| `psk` | `string` / `[u8;32]` | 省略 | 64 位 Hex、32B Base64 或 32 字节数组；禁全零 | 出站 | `cipher != none` 时必填；`cipher == none` 时可选用于握手 16B BLAKE3 MAC 鉴权 |
| `psks` | `array` | `[]` | 每项格式同 `psk`，禁全零 | 入站 | 服务端多密钥表（按 `psk_id` O(1) 查找）；`cipher != none` 时至少 1 项 |
| `bind-addr` | `SocketAddr` | 自动按地址族 | 合法 `IP:port` | 出站 | 底层载体本地绑定地址；指定非 0 端口时连接池自动收敛为 1 |
| `enable-zero-rtt` | `bool` | `true` | `true` / `false` | 出站 | 是否在 `CLIENT_HELLO` 中捎带 0-RTT 首包流帧 |
| `allow-zero-rtt` | `bool` | `true` | `true` / `false` | 入站 | 是否接受客户端 0-RTT 早期数据 |
| `replay-window-ms` | `u64` | `30000` | `1..=300000` | 入站 | 握手时间戳防重放时间窗（ms），需双端时钟偏差在此范围内 |
| `replay-cache-capacity` | `usize` | `65536` | `>= 16` | 入站 | 每个 `psk_id` 的 0-RTT Nonce 去重桶容量 |
| `mode` | `string` | `fec` | `fec` / `retransmit` | 双端 | 连接工作模式，映射至 `cid & 1` |
| `dial` | `i8` | `0` | `-100..=100`；`retransmit` 模式下必须为 `0` | 双端 | `fec` 效用旋钮：`<0` 压低残余失败率 `δ(s)=10^(-2+s/25)`，`0` 延迟拐点，`>0` 偏向吞吐 |

#### 加密套件与 0-RTT 防重放

| `cipher` | Wire ID | Key / IV / Tag | 行为说明 |
| :--- | :---: | :---: | :--- |
| `none` | `0x00` | `0B / 0B / 0B` | 默认。未配 PSK 时全零加密；配 PSK 时仅握手扩展区附 16B BLAKE3 Keyed MAC 防探测 |
| `auto` | 动态 | AEAD | 有硬件 AES 选 `aes-128-gcm`，否则 `chacha20-poly1305` |
| `auto-fast` | 动态 | AEAD | 有硬件 AES 选 `aes-128-gcm`，否则 `chacha8-poly1305` |
| `chacha20-poly1305` | `0x01` | `32B / 12B / 16B` | RFC 8439 ChaCha20-Poly1305 + ChaCha20 HP |
| `aes-128-gcm` | `0x02` | `16B / 12B / 16B` | AES-128-GCM + AES-ECB HP |
| `chacha8-poly1305` | `0xE1` | `32B / 12B / 16B` | 非标准软件加速：8 轮 ChaCha + 64-bit Poly1305 |
| `chacha12-poly1305` | `0xE2` | `32B / 12B / 16B` | 非标准软件加速：12 轮 ChaCha + Poly1305 |
| `chacha8-lite` | `0xE3` | `32B / 12B / 16B` | 非标准极低 CPU：8 轮 ChaCha + SipHash-1-3 MAC |

0-RTT 防重放规则：服务端校验 `|server_now_ms - client_ts_ms| <= replay-window-ms` 并查重 `client_nonce`。命中重放或时钟超差时丢弃 `early_frames`，若 PSK 合法则回复无状态 `RETRY`（含 `retry_token`）要求 1-RTT 重试。

### `fec` 块

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `fec.codec` | `string` | `rlc-gf256` | `rlc-gf256` / `rs-block` / `xor-tail` / `none` | 双端 | 纠错编码器；`rlc-gf256` 为弹性滑窗随机线性码，支持 SIMD |
| `fec.policy` | `string` | `auto` | `auto` / `fixed` / `off` | 双端 | 冗余策略：`auto` 自适应，`fixed` 固定冗余，`off` 关闭 |
| `fec.max-window` | `u8` | `32` | `1..=64` | 双端 | 单编码周期最大源包窗口上限 |
| `fec.fixed-redundancy-bps` | `u16` | `2000` | `0..=10000` | 双端 | `policy: fixed` 下固定冗余基点（`2000` = `20%`） |
| `fec.fixed-k` | `u8` | `10` | `rs-block + fixed` 时 `>= 1` 且 `k+m <= 64` | 双端 | 块码数据分片数 `K` |
| `fec.fixed-m` | `u8` | `3` | `rs-block + fixed` 时 `>= 1` 且 `k+m <= 64` | 双端 | 块码校验分片数 `M` |
| `fec.recovery` | `string` | `analytic` | `legacy` / `analytic` / `delay-model` / `online` / `neural` | 双端 | **仅 `feat/adtp-recovery-v2`（`main` 未合入）**：`policy: auto` 下的前向冗余决策规则 |
| `fec.overhead-price-milli` | `u16` | `250` | `u16`（千分比） | 双端 | **仅 `feat/adtp-recovery-v2`（`main` 未合入）**：恢复代价模型中冗余字节相对 ARQ 延迟的价格系数 |
| `fec.exogenous-delay-filter` | `bool` | `true` | `true` / `false` | 双端 | **仅 `feat/adtp-recovery-v2`（`main` 未合入）**：学习并剔除不随退让下降的常驻外生延迟（消融开关） |

### `congestion` 块（仅 `mode: retransmit`）

在 `mode: fec` 下修改 `congestion` 任一字段至非默认值会被校验拒绝。

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `congestion.algo` | `string` | `auto` | `auto` / `bbr3` / `copa` / `brutal-guarded` / `brutal` | 双端 | 拥塞控制算法 |
| `congestion.up-bps` | `u64` | `13107200` | `brutal`/`brutal-guarded` 时 `> 0`（单位 B/s） | 双端 | 目标发送速率（默认约 `100 Mbps`，1024 进制） |
| `congestion.down-bps` | `u64` | `26214400` | `brutal`/`brutal-guarded` 时 `> 0`（单位 B/s） | 双端 | 目标接收速率（默认约 `200 Mbps`） |
| `congestion.guard-delay-ms` | `u16` | `45` | `1..=5000` | 双端 | `brutal-guarded` 排队延迟退避护栏阈值（ms） |

### `mtu` 块与 DPLPMTUD

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `mtu.initial` | `u16` | `1380` | `>= 1200` 且 `<= mtu.max` | 双端 | 建连初始外层链路 MTU 预算 |
| `mtu.max` | `u16` | `1460` | `mtu.initial..=9000` | 双端 | DPLPMTUD 最大探测上限（PPPoE 建议 `<= 1452`） |

- `adtp-ftcp-mimic` 套接字在 Linux 上强制设置 `IP_PMTUDISC_PROBE`（IPv6 为 `IPV6_PMTUDISC_PROBE`）：所有外发包置 `DF=1`，防止 PPPoE 或隧道网关将其拆成 IP 分片（XDP 收包位于分片重组之前，无法解析分片）；同时避免内核路由 PMTU 异常阻塞共享服务端套接字返回 `EMSGSIZE`。
- 探测帧使用 `PING` + `PADDING` 组合，超时不触发业务重传。

#### Fake-TCP MTU 预算表

| 层级 | IPv4 | IPv6 | 说明 |
| :--- | :---: | :---: | :--- |
| 物理链路 MTU（以太网 / PPPoE / 移动网） | `1500` / `1492` / `1420` | `1500` / `1492` / `1420` | 物理出口上限 |
| 外层 IP 头 | `-20` | `-40` | 无扩展头 |
| Fake-TCP 头 + 2B GRO 前缀 | `-22` | `-22` | 固定 20B TCP 头（无 Timestamp）+ 2B 长度前缀 |
| ADTP 统一基础头 | `-10` | `-10` | `ext == 0` |
| AEAD Tag | `0`（`none`）/ `-16`（AEAD） | `0` / `-16` | `cipher: none` 零 Tag |
| ADTP 可用明文载荷（`none`） | `1448` / `1440` / `1368` | `1428` / `1420` / `1348` | AEAD 再减 `16` |
| 典型 `STREAM` 帧头 | `-8` | `-8` | `4..14B` 随 varint 浮动 |
| 净应用有效载荷（`none`） | `1440` / `1432` / `1360` | `1420` / `1412` / `1340` | AEAD 再减 `16` |

### `perf` 继承与单节点覆盖

`transport.config.perf` 未填写的字段自动继承顶层 `perf` 派生值；显式填写的字段精准覆盖该节点（参见 [全局配置](/docs/config/general)）。

| 字段 | 类型 | `low-memory` | `balanced`（默认） | `max-throughput` | 约束 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `perf.profile` | `string` | `low-memory` | `balanced` | `max-throughput` | 预设档位 |
| `perf.gf256-fec` | `string` | `auto` | `auto` | `auto` | `auto` / `scalar` / `simd` |
| `perf.checksum` | `string` | `auto` | `auto` | `auto` | `auto` / `scalar` / `simd` |
| `perf.conn-window` | `usize` | `1 MiB` | `4 MiB` | `16 MiB` | `>= 65536` |
| `perf.stream-window` | `usize` | `256 KiB` | `1 MiB` | `4 MiB` | `>= 16384` 且 `<= conn-window` |
| `perf.fec-max-window` | `u8` | `16` | `32` | `64` | `1..=64` |
| `perf.replay-window-packets` | `usize` | `512` | `2048` | `4096` | `>= 64` |
| `perf.slab-pool-bytes` | `usize` | `512 KiB` | `2 MiB` | `8 MiB` | 缓冲池上限 |

### 复用、保活、路径缓存与版本

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `max-streams` | `u64` | `256` | `>= 1` | 双端 | 单条 ADTP 连接最大并发双向流数 |
| `max-pool-connections` | `usize` | `1` | `>= 1` | 出站 | 底层 ADTP 连接池上限 |
| `max-datagram-size` | `u16` | `1200` | `0..=65535` | 双端 | `DATAGRAM` 帧最大净荷（`0` 禁用） |
| `keepalive-interval-sec` | `u16` | `15` | `5..=120` | 双端 | 发送 `PING` 推进 Fake-TCP `seq`/`ack` 的间隔 |
| `idle-timeout-sec` | `u16` | `120` | `>= keepalive-interval-sec` | 双端 | 空闲断连超时秒数 |
| `handshake-timeout-ms` | `u64` | `5000` | `>= 100` | 出站 | 握手总超时（ms） |
| `algo-switch-caps` | `u8` | `7` | `0..=7` | 双端 | 动态算法协商能力位掩码 |
| `path-cache-capacity` | `usize` | `256` | `0` 关闭或 `>= 1` | 双端 | 按对端 IP 缓存路径画像的 LRU 容量 |
| `path-cache-ttl-secs` | `u64` | `1800` | 秒 | 双端 | 路径画像缓存有效期 |
| `protocol-version` | `u16` | `1` | 须在 `supported-versions` 内 | 出站 | 首包提议协议版本 |
| `supported-versions` | `array<u16>` | `[1]` | 非空 | 双端 | 允许协商的协议版本号列表 |

## 生产配置配方

### 配方 A：`SS2022` + `adtp-ftcp-mimic`（Linux 首选）

```yaml
# === 服务端（需 root / CAP_BPF + CAP_NET_ADMIN；云安全组放行 TCP 54445）===
perf:
  profile: max-throughput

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

# === 客户端（需 root / CAP_BPF + CAP_NET_ADMIN）===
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

### 配方 B：`VLESS` + `adtp-ftcp-tun`（无 eBPF 环境）

```yaml
# === 服务端（需 root / CAP_NET_ADMIN；云安全组放行 TCP 54446）===
inbounds:
  - name: vless-tun-in
    type: vless
    listen: '0.0.0.0:54446'
    enable-udp: true
    users:
      - uuid: '<vless-uuid>'
    transport:
      type: adtp-ftcp-tun
      config:
        cipher: none
        # tun-name: adtps54446
        # tun-ip: '100.127.250.1/30'
        mode: fec
        dial: 0

# === 客户端（需 root / CAP_NET_ADMIN）===
outbounds:
  - name: edge-vless-tun
    type: vless
    server: edge.example.org
    port: 54446
    uuid: '<vless-uuid>'
    enable-udp: true
    transport:
      type: adtp-ftcp-tun
      config:
        cipher: none
        mode: fec
        dial: 0
        enable-zero-rtt: true
```

## 安全组与 `tcpdump` 自检清单

1. **云安全组 / 防火墙放行规则**：
   - `adtp-udp`：放行目标 **UDP** 端口。
   - `adtp-ftcp-mimic` 与 `adtp-ftcp-tun`：放行目标 **TCP** 端口（服务端 `mimic` 本机还需无同号 UDP 进程占用）。
2. **抓包确认 Fake-TCP 生效（无内核 `RST`、数据阶段无 Options）**：
   ```sh
   # 在物理出口网卡抓取指定端口
   sudo tcpdump -ni eth0 'tcp port 54445' -c 20
   ```
   - 握手阶段应看到标准 3-way handshake：`[S]`、`[S.]`、`[.]`（长度 32B TCP 头，`mss`、`sackOK`、`wscale`，**无 `TS val`**）。
   - 数据阶段应看到 `[P.]` / `[.]`（`length > 0`，TCP 头固定 20B，无 `TS val`），**不应出现宿主机回发的 `[R]`（RST）**。
3. **验证 `adtp-ftcp-mimic` eBPF 挂载**：
   ```sh
   # Linux 6.6+ 查看 TCX 程序链
   sudo bpftool net show dev eth0
   ```
4. **验证 `adtp-ftcp-tun` Netlink 表与网卡**：
   ```sh
   ip addr show | grep -A 3 adtp
   sudo nft list tables | grep calibox_adtp_tun
   ```
5. **常见报错排查**：
   - `congestion is only supported in retransmit mode`：在 `mode: fec` 下删去 `congestion` 块，或改用 `mode: retransmit`。
   - `dial is only supported in fec mode`：`mode: retransmit` 下 `dial` 必须省略或为 `0`。
   - `encrypted cipher requires a non-empty psk`：当 `cipher != none` 时必须填写非全零 32B `psk` / `psks`。
   - `unknown field recovery` / `overhead-price-milli` / `exogenous-delay-filter`：当前二进制构建自 `main`，这些字段仅存在于 `feat/adtp-recovery-v2`。
   - 0-RTT 一直触发 `RETRY`：检查双端 NTP 时钟偏差是否超过 `replay-window-ms`（默认 `30000` ms）。
