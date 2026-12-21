---
title: "ADTP 协议规范与部署手册"
sidebar_position: 1
---

# ADTP v1 协议规范与部署手册（Adaptive Datagram Transport Protocol）

> 版本：v1.0（生产实现规范）  
> 所在模块：`calibox-core/crates/adtp`（包名 `calibox-adtp`）  
> 适用范围：高丢包、突发乱序、长肥管道（LFN）以及运营商对 UDP 实施严苛 QoS 限速或阻断环境下的低延迟多路复用传输层。

---

## 1. 设计目标与架构总览

ADTP（Adaptive Datagram Transport Protocol）是一种运行在**伪造 TCP 字节流外壳（Fake-TCP）**之上的**面向数据报加密、原生 0-RTT、支持前向纠错（FEC）与多拥塞控制热切换**的多路复用传输协议。

### 1.1 核心设计原则

1. **10 字节统一基础头 + `2B len / 2B type` 按需扩展区**：所有包共享固定 10 字节基础头（`ver: u4 | pkt_type: u3 | ext: u1`，`flags: u6 | chk2: u2`，`conn_id: u32`，`packet_number: u32`）。前 14 bit 由 `chk2` 做 2-bit 校验，入口不通过直接丢弃。数据阶段 `ext = 0` 时零扩展开销；握手/协商/认证字段全部放入 `ext = 1` 时的 `2B len / 2B type` TLV 扩展区。
2. **`cid & 1` 双专用模式硬隔离**：`conn_id` 最低 1 bit 决定整条连接的协议路径：
   - **默认纠错模式（`cid & 1 == 0`，`mode: fec`）**：彻底抛弃 BBR，改由二维联合效用优化器 **`UtilityOptimizer`** 与用户连续挡位 **`dial ∈ [-100, 100]`**（默认 `0`）统一控制归一化总在途预算 $x$ 与 FEC 冗余比例 $y$；采用三合一 `FEC_ACK` 帧，保留 `FEC_REPAIR` 与运行期 `DIAL_UPDATE`，对 `AdtpStream` 保留低频 ARQ 兜底，`DATAGRAM` 彻底不重传。**强制零丢包抑制**：在持续 0 丢包链路上，即使 `dial = -100`，冗余自动收敛至约 0%，仅在观测到真实丢包或突发时立刻按目标恢复失败率 $\delta(s)$ 拉升。
   - **显式重传模式（`cid & 1 == 1`，`mode: retransmit`）**：握手扩展显式声明，零 FEC 内存分配（不建 `FecEncoder`/`FecDecoder`）、去掉 `T_fec_grace` 延迟，仅保留极简 `RETX_ACK` 与 RACK-TLP + `BBRv3`/`Copa`，收到任何 FEC 专属帧直接报错/忽略。
3. **默认零加密数据面（`cipher: none`）+ 可选 PSK 握手认证**：面向 SS2022 / VLESS 等上层已加密代理消除双重加密与 16B Tag 开销；配置 `psk`/`psks` 时仅在握手扩展区携带 16B BLAKE3 Keyed MAC 防公网主动探测与冒充建链；仍完整保留显式 AEAD（`chacha20-poly1305` / `aes-128-gcm`）+ X25519 PFS 选项。
4. **无队头阻塞（No HoL Blocking）与 RFC 9265 精确丢包解耦**：外层 Fake-TCP 仅推进 `seq`/`ack` 状态机不执行内核重排；`FEC_ACK` 严格区分物理收到区间 `recv_ranges` 与 FEC 恢复区间 `fec_ranges`，`UtilityOptimizer` 与 ARQ 各自消费对应语义。
5. **三种传输封装统一内层字节流**：不再设置下级 `backend` 字段，直接由 `transport.type` 选择 `adtp-udp`（标准 UDP 封装）、`adtp-ftcp-mimic`（内核 eBPF TCX/XDP 20B Fake-TCP）或 `adtp-ftcp-tun`（用户态点对点 TUN + Netlink `nf_tables` NAT 20B Fake-TCP），三者向上输出 100% 一致的内层 ADTP 数据包字节流。

### 1.2 分层模型

```text
+-------------------------------------------------------------------+
|  上层代理适配层（SS / SS2022 / VLESS / calibox-transport Stream）  |
+-------------------------------------------------------------------+
|  ADTP 多路复用与流控层（STREAM / DATAGRAM / 两级背压 / 半关闭）      |
+-------------------------------------------------------------------+
|  cid & 1 == 0 (默认 FEC 模式)   |  cid & 1 == 1 (显式重传模式)     |
|  UtilityOptimizer(x,y,dial)    |  零 FEC 分配 / 零 T_fec_grace     |
|  + FEC_ACK + 低频 ARQ 兜底      |  + RETX_ACK + RACK-TLP + BBRv3  |
+-------------------------------------------------------------------+
|  ADTP 成帧与安全层（10B 统一头 + chk2 + 可选 2B/2B 扩展 + 可选 AEAD）|
+===================================================================+
|                  统一内层字节流（Inner Packet）                     |
+=====================+=======================+=====================+
|  adtp-ftcp-mimic    |  adtp-ftcp-tun        |  adtp-udp           |
|  (eBPF 20B FTCP)    |  (TUN+NAT 20B FTCP)   |  (标准 UDP 直通承载) |
+---------------------+-----------------------+---------------------+
```

---

## 2. 符号约定与基础编码

- **字节序**：所有多字节定长整数均采用网络字节序（Big-Endian）。
- **VarInt（变长整数）**：沿用 QUIC（RFC 9000 §16）2-bit 前缀无符号变长整数编码：

| 高 2 位 | 总字节数 | 可用比特 | 取值范围 |
| :--- | :---: | :---: | :--- |
| `0b00` | 1 | 6 | `0 ..= 63` |
| `0b01` | 2 | 14 | `0 ..= 16,383` |
| `0b10` | 4 | 30 | `0 ..= 1,073,741,823` |
| `0b11` | 8 | 62 | `0 ..= 4,611,686,018,427,387,903` |

- **时间单位**：除显式标注为秒（`s`）或毫秒（`ms`）外，内部 RTT 与排队延迟计算均使用微秒（`us`）。
- **速率单位**：协议线格式中统一使用 `u64` 字节每秒（`B/s`）；YAML 配置兼容 `calibox-core` 既有字符串格式（`bps` / `kbps` / `Mbps` / `Gbps`，1024 进制，`1 Mbps = 131072 B/s`）。

---

## 3. 外层承载与 20B Fake-TCP Wire Format

### 3.1 外层 Fake-TCP 协议头（数据阶段固定 20B）

数据阶段严格固定为 **20 字节** 标准 TCP 头（`Data Offset = 5`，**严禁携带 TCP Options，尤其是禁止 TCP Timestamp (Kind=8)**，以彻底规避中间箱/防火墙 PAWS 检查丢弃乱序或延迟到达的包）。

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |       Destination Port        |  0..4
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Sequence Number                        |  4..8
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Acknowledgment Number                      |  8..12
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  DO=5 | Res=0 |C|E|U|A|P|R|S|F|            Window             |  12..16
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Checksum            |        Urgent Pointer=0       |  16..20
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    ADTP Inner Packet (N bytes)                |  20..20+N
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

#### 字段约束

| 字段 | 握手阶段 | 数据阶段 | 说明 |
| :--- | :--- | :--- | :--- |
| `Data Offset` | `8`（32B，含 12B 选项） | 固定 `5`（20B） | 数据阶段零选项，防 PAWS |
| `Flags` | `SYN` / `SYN+ACK` / `ACK` | `ACK`（`0x10`）或 `ACK+PSH`（`0x18`） | 携带数据时建议置 `ACK+PSH` |
| `Sequence Number` | 随机 32-bit ISN | 按发送内层载荷字节数单调递增（mod $2^{32}$） | `next_seq = seq.wrapping_add(inner_len as u32)` |
| `Acknowledgment Number` | 对端 `ISN + 1` | 推进至已观测到的对端最高前沿 `max_peer_seq_end` | 使用 RFC 1982 有符号差值比较，仅单调前进 |
| `Window` | `65535` | 动态通告（配合 WScale=8..10 覆盖 ≥16 MiB 窗口） | 防止状态防火墙误判窗口溢出丢包 |
| `Checksum` | 合法 TCP 校验和 | 合法 TCP 校验和（IPv4/IPv6 伪首部） | 接入 `perf.checksum` SIMD 加速 |

### 3.2 Fake-TCP 三次握手与选项规范

为通过运营商级状态防火墙（Stateful Firewall / CGNAT / DPI 校验），建立外层 Fake-TCP 连接时必须完成标准 3-way handshake：

1. **Client → Server (`SYN`)**：
   - `seq = client_isn`（CSPRNG 32-bit），`ack = 0`，`flags = SYN`，`window = 65535`。
   - TCP Options（共 12 字节，4 字节对齐，**无 Timestamp**）：
     - `MSS`（Kind=2, Len=4）：按链路 MTU 计算（IPv4 `MTU - 40`，IPv6 `MTU - 60`，默认 `1460` / `1440`）。
     - `SACK Permitted`（Kind=4, Len=2）。
     - `NOP`（Kind=1）× 3 + `Window Scale`（Kind=3, Len=3, `shift ∈ {8, 9, 10}`，默认 `9`，对应最大窗口 $65535 \times 512 \approx 32\text{ MiB}$）。
2. **Server → Client (`SYN+ACK`)**：
   - `seq = server_isn`，`ack = client_isn + 1`，`flags = SYN|ACK`，`window = 65535`。
   - 携带对称 TCP Options：`MSS`、`SACK Permitted`、`Window Scale`（`shift ∈ {8, 9, 10}`），**无 Timestamp**。
3. **Client → Server (`ACK` + ADTP 0-RTT `CLIENT_HELLO`)**：
   - `seq = client_isn + 1`，`ack = server_isn + 1`，`flags = ACK|PSH`，`Data Offset = 5`（20B 头）。
   - **关键优化**：Fake-TCP 第 3 次握手的 `ACK` 包**直接捎带 ADTP `CLIENT_HELLO`（含 0-RTT 业务数据）**。因此整个“Fake-TCP 建连 + ADTP 0-RTT 首包业务”总计仅需 **1 RTT（对 Fake-TCP）+ 0 RTT（对 ADTP）**；在 `udp` 后端或已建立的 Fake-TCP 复用连接上则为纯 **0 RTT**。

### 3.3 `tcp.seq` / `tcp.ack` 推进与保活机制

- **无内核重排**：接收端收到任意 Fake-TCP 数据包，仅校验 4 元组、TCP 校验和后立即提取 `payload[20..]` 交给 ADTP 内层；同时更新：
  ```rust
  let seg_end = tcp_seq.wrapping_add(payload_len as u32);
  if (seg_end.wrapping_sub(state.peer_max_seq_end) as i32) > 0 {
      state.peer_max_seq_end = seg_end;
  }
  ```
- **窗口防误杀**：由于真实数据可能存在少量乱序，外层通告 `Window` 始终保持在 `>= 4096`（乘以 `2^wscale` 后为 `>= 2 MiB`），确保状态防火墙的 `seq` 窗口合法性检查永远通过。
- **连接保活（Keepalive）**：
  - 不使用 0 字节内核 TCP Keepalive（部分中间箱不刷新 conntrack）。
  - 当连接空闲超过 `keepalive_interval`（默认 `15s`，可配置 `5..=120s`）时，发送端构造一个最小 ADTP 短头包（携带 `PING` 帧，总内层长度 31B），推进 `tcp.seq`；对端回复携带 `ACK_RANGE` 的最小包推进 `tcp.ack`，双向刷新 NAT 与防火墙会话超时。
- **优雅关闭与 RST 防护**：
  - 收到 ADTP `CLOSE` 帧后，延迟 `1 * SRTT` 发送 Fake-TCP `FIN+ACK`；若收到非本连接预期 `seq` 窗口内的异常 `RST`（中间箱注入），**不立即销毁 ADTP 会话**，而是触发 `PATH_CHALLENGE` 探活或无缝重建底层 Fake-TCP 4 元组并沿用原 `CID` 迁移。

### 3.4 三种传输封装（`transport.type`）深度原理对比

ADTP 直接通过节点 `transport.type` 选择底层封装，无额外嵌套层级，向上暴露完全统一的 `PacketCarrier` 内层字节流：

| 维度 | `adtp-udp` | `adtp-ftcp-mimic` | `adtp-ftcp-tun` |
| :--- | :--- | :--- | :--- |
| **外层线缆协议** | 标准 UDP（`IPPROTO_UDP = 17`） | 标准 TCP（`IPPROTO_TCP = 6`，握手 32B / 数据 20B） | 标准 TCP（`IPPROTO_TCP = 6`，握手 32B / 数据 20B） |
| **外层头部总开销** | IPv4 `28B` / IPv6 `48B` | IPv4 `42B` / IPv6 `62B`（含 2B GRO 帧长前缀） | IPv4 `42B`（含 2B GRO 帧长前缀） |
| **专属配置字段** | 无 | `ebpf-iface`、`ebpf-object`（`built-in` 或 `.o` 路径） | `tun-name`、`tun-ip`（如 `'100.127.250.1/30'`） |
| **所需系统权限** | **无特权**（普通用户态 Socket） | `root` 或 `CAP_BPF + CAP_NET_ADMIN` | `root` 或 `CAP_NET_ADMIN`（及 `/dev/net/tun`） |
| **支持平台与栈** | Linux / Android / macOS / Windows（IPv4 & IPv6） | Linux 5.10+（6.6+ 原生 `TCX`，支持 IPv4 & IPv6） | Linux（支持 IPv4，内核 `nf_tables` + `nf_nat`） |
| **端口预留行为** | 仅占用 **UDP** 端口（可与同端口 TCP 服务共存） | 同时预留 **TCP + UDP** 同号端口 | 仅占用 **TCP** 端口（可与同端口 UDP 服务共存） |
| **内核态 / 拷贝路径** | 单次 `sendmsg`/`recvmsg` | **零 `bpf_skb_adjust_room` 原地改写**，单次 UDP 收发 | 用户态读写 `tun-rs` 字符设备 + 内核转发/Conntrack NAT |
| **防内核 `RST` 机制** | 不涉及 TCP 栈 | `XDP` / `TCX ingress` 在进入内核 TCP 栈前已改回 UDP，**零防火墙依赖** | 专用 `/30` 对端 IP + `nf_tables` 状态 `DNAT`/`MASQUERADE` 隔离本机 TCP 栈 |
| **进程强杀（`SIGKILL`）回收** | Socket 自动关闭 | Linux 6.6+ `BPF_LINK_CREATE` 绑定 `OwnedFd`，内核自动卸载钩子 | `NFT_TABLE_F_OWNER` 绑定 Netlink `OwnedFd` + TUN 设备自动销毁 |
| **典型适用场景** | 无 UDP 限速链路、移动端 / 桌面普通权限客户端 | **Linux 服务端与软路由客户端首选**（极致吞吐、最低 CPU、双栈） | 不便挂载 TC/XDP eBPF 的云主机或定制内核 Linux 环境 |

#### 3.4.1 `adtp-ftcp-mimic` 内核态零调整原地改写原理

1. **定长 20 字节对称映射（零 `bpf_skb_adjust_room`）**：
   - 用户态绑定标准 `UdpSocket`，并开启 `SO_NO_CHECK = 1`（IPv4）与 `UDP_NO_CHECK6_TX = 1` / `UDP_NO_CHECK6_RX = 1`（IPv6），强制发包 `skb->ip_summed = CHECKSUM_NONE`，彻底杜绝网卡硬件校验和卸载在偏移 `csum_offset = 6` 处篡改 TCP `Sequence Number`。
   - 发包时，用户态在 UDP 载荷前部写入 12 字节控制头（`"MMC"` 魔术字 + `1B tcp_flags` + `4B seq` + `4B ack_seq`）。由于 `8B udphdr + 12B mimic_hdr == 20B == sizeof(tcphdr)`，`tc/egress` eBPF 程序无需移动任何载荷字节，直接将这 20 字节原地覆写为合法的 20B TCP 头（握手 `SYN`/`SYN+ACK` 包额外附带 12B 标准选项构成 32B `doff=8` TCP 头），重算 IP 头与 RFC 793/8200 TCP 校验和后直发网卡（最大支持 `9216B` 巨型帧）。
   - 收包时，`xdp`（驱动层 GRO 之前）或 `tc/ingress` 拦截目的端口匹配的入向 TCP 包，将前 20B TCP 头原地覆写为 `8B udphdr (check=0) + 12B ("MM" + doff_bytes + flags + seq + ack_seq)`。由于报文在抵达 `ip_local_deliver` 前已变为 `IPPROTO_UDP`，宿主机内核 TCP 协议栈完全不可见，**从根源上杜绝内核误发 `TCP RST`**，无需任何 `iptables` / `nftables` 规则。
2. **抗 GRO 粘包帧定界**：当网卡未运行原生 XDP 而走 `tc/ingress` 时，内核 NAPI GRO 可能将多个连续到达的 Fake-TCP 数据段合并为单个超长 GSO 段。`adtp-ftcp-mimic` 与 `adtp-ftcp-tun` 均在数据面 TCP 载荷内采用 `[u16 be_len][adtp_packet]` 帧前缀，接收端循环拆帧还原每一包独立的 ADTP 数据报，既享受 GRO 批处理吞吐，又保持零队头阻塞。
3. **`ebpf-object: built-in` 纯 Rust 内存补丁加载器**：
   - `calibox-core` 在编译期将架构无关的 `crates/adtp/bpf/adtp_mimic.o` 静态内嵌至二进制中（默认 `ebpf-object: built-in`，开箱即用，无需外部 `clang`/`llvm` 或 `.o` 文件）。
   - 启动时，纯 Rust ELF 解析器在内存中定位 `tc/egress`、`tc/ingress` 与 `xdp` 节，将绑定端口补丁写入 `0x4D494D43CAFEFFFF` 64 位立即数指令槽，优先通过 `SYS_bpf`（`BPF_PROG_LOAD` + `BPF_LINK_CREATE`）挂载 Linux 6.6+ 多程序链 `TCX`（支持同一网卡并发挂载任意多个不同端口的 `adtp-ftcp-mimic` 实例），并在 5.10–6.5 旧内核上自动回退至 `tc filter replace ... bpf da`。
   - 若用户指定自定义路径（如 `ebpf-object: ./custom_mimic.o`），路径按配置文件所在目录解析并校验 ELF 节完整性。

#### 3.4.2 `adtp-ftcp-tun` 点对点虚拟网卡 + 纯 Rust Netlink `nf_tables` 状态 NAT 原理

1. **点对点 `/30` 隔离网段（`tun-ip: 'IP/xx'`）**：
   - 用户态通过 `tun-rs` 创建专属三层虚拟网卡（默认自动命名为服务端 `adtps<port>` / 客户端 `adtpc<pid>_<seq>`）。
   - `tun-ip` 采用统一 CIDR 格式 `'IP/xx'`（例如 `'100.127.250.1/30'`）：
     - `/xx` 为 IPv4 子网前缀长度（`1..=30`，推荐 `/30`）；严禁填写未指定地址 `0.0.0.0/xx`、子网网络地址（如 `.0/30`）或广播地址（如 `.3/30`）。
     - 斜杠前的主机 IP（如 `100.127.250.1`）绑定在**内核侧 TUN 网卡**上；同一子网的相邻主机 IP（如 `100.127.250.2`）不绑定在内核任何接口上，专供 **ADTP 用户态 Fake-TCP 协议栈**作为源/目的端点。
     - 省略 `tun-ip` 时，自动扫描 `/proc/net/route` 并在 `100.127.0.0/16`（CGNAT 高段，与常见内网 `10/8`、`172.16/12`、`192.168/16` 及 Fake-IP `198.18.0.0/15` 互不重叠）中分配零冲突的 `/30` 子网。
2. **纯 Rust `NETLINK_NETFILTER` 状态 NAT 与防 `RST` 闭环**：
   - 无需宿主机安装 `nft` 或 `iptables` 命令行工具，直接通过 `NETLINK_NETFILTER` 原子事务下发带 `NFT_TABLE_F_OWNER` 标志的独立表（`calibox_adtp_tun_*`）：
     - **服务端（`ServerDnat`）**：在 `PREROUTING (priority -100)` 将入向 `tcp dport == <listen_port>` 的流量 `DNAT` 至用户态栈虚地址 `100.127.x.2:<listen_port>`；用户态回发的 `SYN+ACK` 与数据包经 Conntrack 自动反向还原为网卡公网/内网 IP 发出。
     - **客户端（`ClientMasquerade`）**：在 `POSTROUTING (priority 100)` 将源地址为 `100.127.x.2` 的出向包执行 `MASQUERADE`（若精简内核未编译 `nft_masq.ko`，自动无缝回退为显式出站 IP `SNAT`）；服务端返回的 `SYN+ACK` 与数据经 Conntrack 自动反解回 `100.127.x.2` 送入 TUN，永不触碰宿主机 `INPUT` TCP 栈，实现零 `RST`。
     - **自动穿透宿主机 `FORWARD DROP` 与乱序窗口限制**：自动在表内建立 `forward` 放行链，并写入 `net.ipv4.ip_forward = 1`、`rp_filter` 松弛模式以及 `net.netfilter.nf_conntrack_tcp_be_liberal = 1`（防止跨网高乱序包被 Conntrack 误判为 `INVALID` 丢弃）。
     - **双保险清理**：正常退出或热重载时通过所属 Netlink Socket 同步删除表（杜绝同端口毫秒级热重载竞态）；进程若遭 `kill -9` 强杀，内核凭 `NFT_TABLE_F_OWNER` 自动回收整张表。

**统一接口契约**：

```rust
pub trait PacketCarrier: Send + Sync {
    /// 返回当前后端在指定链路 MTU 下可用于 ADTP Inner Packet 的最大载荷字节数。
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize;
    /// 发送一个完整的 ADTP Inner Packet（短头或长头 + 密文 + 16B Tag）。
    async fn send_inner(&self, dst: SocketAddr, packet: &[u8]) -> io::Result<()>;
    /// 接收一个完整的 ADTP Inner Packet 及其来源地址。
    async fn recv_inner(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
}
```

---

## 4. 10 字节统一基础头、`2B len / 2B type` 扩展区与 `cid & 1` 双模式

ADTP 取消旧版 14B 短头 / 20B 长头分裂结构，全部数据包统一采用 **10 字节固定基础头**：

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  ver  |type |E|   flags   |chk|      conn_id[31..16]          |  0..4
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      conn_id[15..0] (bit0=M)  |    packet_number[31..16]      |  4..8
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     packet_number[15..0]      | [ext_len (u16) if E==1 ...]   |  8..10(+2)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  [Ext TLV: len(u16) | type(u16) | data[len] ...]  (if E==1)   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|               Payload (Multi-Frame, 明文或 AEAD 密文)          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           [AEAD Tag (16B, 仅非 cipher=none 时存在)]            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 4.1 10 字节基础头字段布局

| 字节偏移 | 位域 | 字段 | 说明 |
| :---: | :---: | :--- | :--- |
| `0` | bits `7..4` | `ver: u4` | 协议版本，ADTP v1 = `1` |
| `0` | bits `3..1` | `pkt_type: u3` | `0=Short`, `1=Init`（`ClientHello`/`ServerHello`）, `2=EarlyData`, `3=VersionNeg`, `4=Retry` |
| `0` | bit `0` | `ext: u1` | `0=无扩展区`（数据面 0 字节开销），`1=后接扩展区` |
| `1` | bits `7..2` | `flags: u6` | `bit5=NO_ENCRYPT`, `bit4=SERVER_HELLO`, `bit3=KEY_PHASE`, `bit2=SPIN`, `bit1=FEC_REPAIR`, `bit0=ACK_ELICITING` |
| `1` | bits `1..0` | `chk2: u2` | 对前 14 bit（Byte 0 全 8 bit + Byte 1 高 6 bit）做 2-bit XOR-fold 校验（非零种子 `0x01`，使全零包非法）；入口校验失败立即静默丢弃 |
| `2..6` | 32-bit BE | `conn_id: u32` | 32-bit 连接标识。**最低 1 bit 决定模式**：`cid & 1 == 0` 为默认**纠错模式（FEC Mode）**，`cid & 1 == 1` 为**重传模式（Retransmit Mode）** |
| `6..10` | 32-bit BE | `packet_number: u32` | 32-bit 包序号（AEAD 模式下由 16B Tag 派生的 4B 掩码保护 `Bytes 6..10`，`Byte 0..6` 始终明文以支持快速路由与 `chk2` 校验） |

### 4.2 可选扩展区（仅 `ext == 1` 时出现）

当 `Byte 0` 的 `ext == 1` 时，紧随 10B 基础头后为 `ext_len: u16`（扩展区总字节数），其后为若干条 **`len: u16 | type: u16 | data[len]`** 扩展 TLV：

| Ext Type | 名称 | 载荷说明 |
| :---: | :--- | :--- |
| `0x0001` | `PSK_ID` | 4B `psk_id` |
| `0x0002` | `PSK_MAC` | 16B BLAKE3 Keyed MAC（`cipher=none` 且配置 PSK 时用于握手鉴权） |
| `0x0003` | `MODE` | 1B 连接模式（`0=fec`, `1=retransmit`） |
| `0x0004` | `NONCE` | 16B `client_nonce` |
| `0x0005` | `TS_MS` | 8B UTC 毫秒时间戳 |
| `0x0006` | `EPHEMERAL_PK` | 32B X25519 临时公钥 |
| `0x0007` | `CAPABILITIES` | 能力协商 TLV 列表（含 `mode`、`dial`、加密套件、窗口等） |
| `0x0008` | `SUPPORTED_VERSIONS` | `u16` 版本列表 |
| `0x0009` | `RETRY_TOKEN` | 服务端签发的无状态重试令牌 |
| `0x000A` | `DIAL` | 1B 有符号 `i8` 效用挡位（`-100..=100`） |
| `0x000B` | `CLIENT_VERSION` | 2B 客户端提议版本 |
| `0x000C` | `SELECTED_VERSION` | 2B 服务端确认版本 |
| `0x000D` | `SELECTED_CIPHER` | 1B 服务端选定加密套件 |
| `0x000E` | `ZERO_RTT_ACCEPTED` | 1B 布尔值（0/1） |

`ext == 0` 时数据面总头开销严格固定为 **10 字节**（`cipher: none` 下 0B Tag，比旧 14B 短头再省 4 字节）。

---

## 5. 原生 0-RTT 握手、密钥派生与全能力协商

### 5.1 密码学原语与密钥调度（Key Schedule）

ADTP 支持零加密默认模式与两种可选 AEAD 加密套件（KDF 与握手 MAC 均基于 **BLAKE3**）：

| Cipher ID | 配置值 (`cipher`) | 默认 | Key / IV / Tag | 鉴别与校验原语 | 适用场景 |
| :---: | :--- | :---: | :---: | :--- | :--- |
| `0x00` | **`none`** | **是** | `0B / 0B / 0B` | 明文 `pn`（配置 `psk` 时握手附加 16B BLAKE3 MAC） | **推荐默认**：配合 SS2022 / VLESS 使用，消除双重加密与每包 16B Tag 开销 |
| — | `auto` | 否 | 动态协商 | 有 AES-NI / ARMv8-Crypto 优选 `aes-128-gcm`，否则 `chacha20-poly1305` | 裸承载或需标准高强度传输层 AEAD + X25519 PFS |
| — | `auto-fast` | 否 | 动态协商 | 有硬件 AES 优选 `aes-128-gcm`，否则自动降轮选 `chacha8-poly1305` | 异构弱 CPU 设备群的传输层高速加密 |
| `0x01` | `chacha20-poly1305` | 否 | `32B / 12B / 16B` | RFC 8439 ChaCha20-Poly1305 + ChaCha20 HP | 标准 20 轮全强度软件 AEAD |
| `0x02` | `aes-128-gcm` | 否 | `16B / 12B / 16B` | AES-128-GCM + AES-ECB HP | 具备硬件 AES 指令集的 x86_64 / ARM64 主机 |
| `0xE1` | `chacha8-poly1305` | 否 | `32B / 12B / 16B` | 8 轮 ChaCha + 64-bit `u128` Poly1305 + HP | 无硬件 AES 的软路由/嵌入式 CPU 平衡之选 |
| `0xE2` | `chacha12-poly1305` | 否 | `32B / 12B / 16B` | 12 轮 ChaCha + Poly1305 + HP | 兼顾安全余量与弱 CPU 吞吐 |
| `0xE3` | `chacha8-lite` | 否 | `32B / 12B / 16B` | 8 轮 ChaCha + 双路 64-bit SipHash-1-3 标签 | 极致低 CPU 占用（零大整数乘法） |

#### `cipher: none`（默认）与可选 PSK 握手认证

- **未配置 `psk`/`psks`**：握手（`flags.NO_ENCRYPT=1`）与数据面均完全零加密、零 AEAD/HP/MAC 开销；仍保留 0-RTT 能力协商与 `EarlyReplayGuard`（±30s + 三桶 Nonce 防重放）。
- **配置了 `psk`/`psks`**：仅在握手扩展区（`CLIENT_HELLO` / `SERVER_HELLO`）附加 16 字节轻量 **BLAKE3 Keyed MAC**（防公网主动探测与冒充建链，未知 `psk_id` 或 MAC 校验失败静默丢弃）；握手完成后数据面仍为纯 **10 字节**明文短头（明文 `pn`，无 HP，无 16B Tag）+ 明文多帧，每包立省 16 字节载荷空间与全部加解密 CPU。
- **显式开启加密套件（`cipher != none`）**：强制要求非空且非全零的 32 字节 `psk`/`psks`（64 位 Hex 或 Base64），完整启用 0-RTT AEAD、1-RTT X25519 PFS 密钥升级、16B Tag Header Protection 与无停顿密钥轮换。

#### 密钥派生层级

1. **PSK 静态派生**：
   - `psk_id = BLAKE3_derive("adtp-v1 psk id", PSK)[0..4]`
   - `vn_key = BLAKE3_derive("adtp-v1 vn key", PSK)`
2. **0-RTT Early Keys**（基于 `PSK` + 客户端 16B 随机 `client_nonce`）：
   - `early_secret = BLAKE3_keyed(PSK, "adtp-v1 early" || client_nonce || version_u16)`
   - `c2s_early_key / c2s_early_iv / c2s_early_hp`
   - `s2c_hs_key / s2c_hs_iv`（用于加密 `SERVER_HELLO`）
3. **1-RTT Forward-Secret Session Keys**（混合 PSK + X25519 ECDH）：
   - `ecdh_shared = X25519(sk, peer_pk)`
   - `transcript = BLAKE3(client_hello_plain_header || client_hello_body || server_hello_plain_header || server_hello_body)`
   - `master_secret = BLAKE3_keyed(PSK, ecdh_shared || transcript)`
   - 分别派生 `c2s_app_key / iv / hp` 与 `s2c_app_key / iv / hp`。
4. **密钥轮换（Key Update）**：
   - 通过短头 `flags.K`（Key Phase）位触发无停顿密钥轮换：`next_key = BLAKE3_keyed(curr_key, "adtp-v1 key update")`。每传输 $2^{30}$ 个包或超过 24 小时自动轮换一次。

### 5.2 `CLIENT_HELLO` 载荷与防重放滑动窗

`CLIENT_HELLO` 长头包的明文前缀（位于长头之后、密文之前）需包含未加密的 `client_nonce`（16B）以便服务端派生 `early_secret`；随后为 AEAD 密文：

```text
+---------------------------------------------------------------+
| Long Header (20B, type=CLIENT_HELLO, ver=0x0001)              |
+---------------------------------------------------------------+
| client_nonce (16B, 明文，纳入 AAD)                              |
+---------------------------------------------------------------+
| AEAD Ciphertext (early_key 加密):                              |
|   client_ts_ms: u64          // UTC 毫秒时间戳，防重放窗口       |
|   client_ephemeral_pk: [u8;32] // X25519 临时公钥               |
|   supported_versions: Vec<u16> // 客户端支持的版本列表           |
|   capabilities: CapTlvList   // 首次握手全能力协商列表           |
|   early_frames: [Frame...]   // 可选：0-RTT 首批 STREAM/DGRAM   |
+---------------------------------------------------------------+
| AEAD Tag (16B)                                                |
+---------------------------------------------------------------+
```

#### 服务端 0-RTT 防重放滑动窗

1. **时间窗校验**：检查 `|server_now_ms - client_ts_ms| <= replay_window_ms`（默认 `30_000 ms`，允许 ±30s 时钟漂移）。
2. **Nonce 去重表**：服务端为每个 `psk_id` 维护双桶轮转哈希集合（或 Counting Bloom Filter + 精确 LRU，容量默认 65,536 条，按 `replay_window_ms` 周期翻转）。
3. **重放/过期处理**：
   - 若 `client_nonce` 未命中且时间窗合法 → **接受 0-RTT**，立即解包并投递 `early_frames` 给上层代理，回复 `SERVER_HELLO(0rtt_accepted = 1)`。
   - 若命中重放或时钟超出 ±30s → **拒绝 0-RTT**（丢弃 `early_frames`），若客户端仍携带合法 PSK 验签，则回复 `RETRY`（携带服务端签发的 stateless `retry_token` 与服务端时间戳）要求 1-RTT 重试，避免业务重放攻击。

### 5.3 `SERVER_HELLO` 载荷

```text
+---------------------------------------------------------------+
| Long Header (20B, type=SERVER_HELLO, ver=0x0001, cid=assigned)|
+---------------------------------------------------------------+
| AEAD Ciphertext (s2c_hs_key 加密):                             |
|   server_ephemeral_pk: [u8;32] // X25519 临时公钥               |
|   0rtt_accepted: u8          // 0=拒绝(需重传早期流), 1=已接受   |
|   selected_version: u16      // 确认版本 (0x0001)               |
|   selected_caps: CapTlvList  // 双方最终选定的协商参数集         |
|   initial_frames: [Frame...] // 可选：确认 0-RTT 的 ACK_RANGE   |
+---------------------------------------------------------------+
| AEAD Tag (16B)                                                |
+---------------------------------------------------------------+
```

收到 `SERVER_HELLO` 并验签后，双方立即切换至 **1-RTT Forward-Secret Short Header** 通道。

### 5.4 全能力协商项（Capabilities TLV）

每项能力采用 `tag: u8` + `len: varint` + `value` 编码。客户端上报按优先级排序的支持列表与期望上限，服务端取交集并在 `SERVER_HELLO` 中返回唯一选定值。

| Tag | 协商项 | 枚举 / 值编码 | 说明 |
| :---: | :--- | :--- | :--- |
| `0x01` | **加密套件** (`cipher`) | `0x00`: `none`（默认）<br>`0x01`: `chacha20-poly1305`<br>`0x02`: `aes-128-gcm` | 默认 `none` 避免与上层 SS2022/VLESS 双重加密；显式配置 `auto` 时按 CPU 特性（AES-NI/ARMv8 Crypto）排序上报 AEAD 套件 |
| `0x02` | **FEC 编码器** (`fec_codec`) | `0x00`: `none`<br>`0x01`: `xor-tail`<br>`0x02`: `rlc-gf256`<br>`0x03`: `rs-block` | 客户端上报支持的编码器掩码与首选；服务端确定初始编码器 |
| `0x03` | **FEC 策略** (`fec_policy`) | `0x00`: `off`<br>`0x01`: `auto`（三态 Gilbert-Elliott 滞回）<br>`0x02`: `fixed`（附 `k: u8, m: u8` 或目标冗余率） | `auto` 为默认推荐策略 |
| `0x04` | **拥塞控制** (`cc_algo`) | `0x00`: `auto`（初始 `bbr3`，允许遥测切换）<br>`0x01`: `bbr3`<br>`0x02`: `copa`<br>`0x03`: `brutal-guarded`<br>`0x04`: `brutal` | 支持客户端上报候选列表与 `brutal_up_bps` / `brutal_down_bps`（1024 进制 `u64 B/s`） |
| `0x05` | **流并发上限** (`max_streams`) | `varint`（双向流数，默认 `256`） | 双方各自通告可接受的对端发起最大并发流数 |
| `0x06` | **连接级窗口** (`conn_window`) | `varint`（字节，默认随 `perf.profile` 设定） | 两级背压的连接级初始接收窗口 |
| `0x07` | **单流级窗口** (`stream_window`) | `varint`（字节，默认随 `perf.profile` 设定） | 两级背压的单流初始接收窗口 |
| `0x08` | **MTU 预算** (`mtu`) | `initial_mtu: u16`, `max_mtu: u16` | 取双方 `min(max_mtu)` 作为 DPLPMTUD 上限 |
| `0x09` | **动态切换能力** (`algo_switch_caps`) | `u8` bitmask：bit0 允许 FEC 热切换，bit1 允许 CC 热切换，bit2 启用 `TELEMETRY` 上报 | 默认 `0x07` 全开 |
| `0x0A` | **DATAGRAM 支持** (`max_dgram_size`) | `u16`（`0` 表示禁用） | 用于原生 UDP / XUDP 透传 |

---

## 6. 多帧打包格式（AEAD 密文内部）

单个 ADTP 短头包的 AEAD 明文由一个或多个连续帧拼接而成，直至明文末尾。

### 6.1 精简帧类型注册表（9 公共帧 + 模式专属帧）

| Type | 帧名称 | 适用模式 | 触发 ACK | 简述 |
| :---: | :--- | :---: | :---: | :--- |
| `0x00` | `PADDING` | 公共 | 否 | 1 字节零填充，配合 `PING` 完成 MTU 探测（取消独立 `PMTUD_PROBE`） |
| `0x01` | `PING` | 公共 | 是 | 1 字节保活/探活帧，强制对端回复对应模式 ACK |
| `0x02` | `RETX_ACK` | 仅重传 (`cid&1==1`) | 否 | 极简区间确认（`largest_acked`, `ack_delay_us`, `recv_ranges`，彻底无 `fec_ranges`） |
| `0x03` | `FEC_ACK` | 仅纠错 (`cid&1==0`) | 否 | 三合一确认（`largest_acked`, `ack_delay_us`, `recv_ranges`, `fec_ranges`, `d_avg_us`, `d_p95_us`, `rank_deficit`） |
| `0x04..0x07` | `STREAM` | 公共 | 是 | 可靠有序多路复用字节流（低 2 位：`bit0=FIN`, `bit1=LEN`） |
| `0x08` | `STREAM_RESET` | 公共 | 是 | 异常中止流写端（`stream_id`, `error_code`, `final_size`） |
| `0x0A` | `DATAGRAM` | 公共 | 是 | 不可靠数据报（`flags`, `len`, `payload`），彻底不重传 |
| `0x0B` | `FEC_REPAIR` | 仅纠错 (`cid&1==0`) | 否 | FEC 修复包（`epoch_id`, `codec`, `base_pn`, `window_size`, `repair_index`, `seed`, `payload`） |
| `0x0D` | `WINDOW_UPDATE` | 公共 | 是 | 连接级（`stream_id=0`）或单流级（`stream_id>0`）最大偏移更新 |
| `0x0F` | `DIAL_UPDATE` | 仅纠错 (`cid&1==0`) | 是 | 运行期动态调整效用挡位 `dial: i8 ∈ [-100, 100]` |
| `0x12` | `PATH_CHALLENGE` | 公共 | 是 | 8 字节随机挑战（连接迁移 / NAT 重绑定） |
| `0x13` | `PATH_RESPONSE` | 公共 | 否 | 回显 8 字节挑战值 |
| `0x14` | `CLOSE` | 公共 | 否 | 优雅或错误关闭连接（`error_code: varint`, `reason_len`, `reason`） |

> 重传模式收到任何 FEC 专属帧（`FEC_ACK` / `FEC_REPAIR` / `DIAL_UPDATE`）直接报错/忽略。

### 6.2 关键帧字节布局

#### 6.2.1 `ACK_RANGE` (`0x02`) — 严格遵循 RFC 9265

```text
+---------------------------------------------------------------+
| type = 0x02 (1B)                                              |
+---------------------------------------------------------------+
| largest_acked: varint          // 最大已确认包号（物理或恢复）   |
| ack_delay_us: varint           // 接收至发出 ACK 的处理延迟(us) |
| recv_range_count: varint       // 物理收到区间数 (>= 1)         |
| recv_ranges: [(gap, len)...]   // 物理实际收到的 PN 闭区间列表   |
| fec_range_count: varint        // FEC 恢复区间数 (>= 0)         |
| fec_ranges: [(gap, len)...]    // 仅由 FEC 恢复的 PN 闭区间列表  |
+---------------------------------------------------------------+
```

**RFC 9265 消费规则**：
- **ARQ 重传模块**：将 `recv_ranges ∪ fec_ranges` 视为**已送达**，绝不对 `fec_ranges` 中的包触发重传。
- **拥塞控制模块（CC）**：仅将 `recv_ranges` 视为物理送达，将 `fec_ranges` 中原本在物理链路丢失的包**计入链路丢包观测**（但在 `brutal-guarded` / `auto-tuner` 中结合排队延迟 $d_q$ 区分随机丢包与拥塞丢包，避免无排队时的随机丢包误触发剧烈降速）。
- **RTT 采样**：仅当 `largest_acked` 属于 `recv_ranges` 且为新确认包时更新 `min_rtt` / `srtt`；`FEC_RECOVERED` 包不参与 RTT 采样（防止解码等待时间污染 RTT 估计）。

#### 6.2.2 `STREAM` (`0x04..0x07`)

- `type = 0x04 | (fin << 0) | (has_len << 1)`。若 `has_len = 0`，表示该帧占据当前包剩余全部明文。
- 流 ID 奇偶约定：客户端发起双向流为偶数（`2, 4, 6, ...`），服务端发起双向流为奇数（`1, 3, 5, ...`），`0` 保留给连接级控制（`WINDOW_UPDATE`）。

```text
+---------------------------------------------------------------+
| type = 0x04..0x07 (1B)                                        |
| stream_id: varint                                             |
| offset: varint                 // 该流字节流起始偏移量          |
| [length: varint]               // 仅当 bit1=1 时存在           |
| data: [u8; length]                                            |
+---------------------------------------------------------------+
```

#### 6.2.3 `FEC_REPAIR` (`0x0B`)

```text
+---------------------------------------------------------------+
| type = 0x0B (1B)                                              |
| fec_epoch: u16                 // 与 ALGO_UPDATE 同步的纪元号   |
| codec: u8                      // 0x01=xor-tail, 0x02=rlc-gf256, 0x03=rs-block |
| base_pn: varint                // 编码窗口起始源包 PN           |
| window_len: u8                 // 覆盖的连续源包数量 W (1..=64)  |
| repair_meta: u32               // xor-tail: 0; rlc-gf256: TinyMT32 seed; rs-block: shard_idx |
| repair_len: varint             // 修复符号有效长度              |
| repair_payload: [u8; repair_len]                              |
+---------------------------------------------------------------+
```

> **源包长度编码**：为支持变长源包在 $\text{GF}(2^8)$ 上线性组合，每个参与 FEC 编码的源包在进入编码器时，在逻辑上前置 2 字节大端 `plain_len: u16` 并以 `0x00` 零填充至当前窗口最大符号长度 $S_{max}$；解码还原出该逻辑缓冲区后，读取前 2 字节即可无损截断还原原始明文帧序列。

#### 6.2.4 `FEC_FEEDBACK` (`0x0C`)

```text
+---------------------------------------------------------------+
| type = 0x0C (1B)                                              |
| fec_epoch: u16                                                |
| decoded_upto_pn: varint        // 接收端已连续解码/确认的 PN 前沿|
| recovered_count: varint        // 本统计窗内 FEC 成功恢复包数    |
| unrecoverable_count: varint    // 本统计窗内超秩无法恢复包数     |
| suggested_redundancy_bps: u16  // 建议冗余率（基点，1000=10.0%） |
+---------------------------------------------------------------+
```

#### 6.2.5 `TELEMETRY` (`0x0E`)

接收端每 `max(2 * SRTT, 200ms)` 或在丢包突变时发送一次：

```text
+---------------------------------------------------------------+
| type = 0x0E (1B)                                              |
| seq: u16                       // 遥测序号                      |
| raw_loss_ppm: u32              // 物理链路原始丢包率 (parts per million) |
| res_loss_ppm: u32              // FEC 恢复后残余丢包率 (ppm)     |
| burst_len_q8: u16              // 估计平均突发丢包长度 L_b (Q8.8 定点数) |
| queueing_delay_us: varint      // 排队延迟 d_q = RTT_curr - RTT_min (us) |
| min_rtt_us: varint             // 观测最小 RTT (us)             |
| rx_rate_bps: varint            // 接收端测量吞吐 (B/s)          |
| ge_p_gb_ppm: u32               // Gilbert-Elliott Good->Bad 转移概率 (ppm) |
| ge_p_bg_ppm: u32               // Gilbert-Elliott Bad->Good 转移概率 (ppm) |
+---------------------------------------------------------------+
```

#### 6.2.6 `ALGO_UPDATE` (`0x0F`) 与 `ALGO_UPDATE_ACK` (`0x10`)

```text
+---------------------------------------------------------------+
| type = 0x0F (1B)                                              |
| epoch: u16                     // 严格单调递增的配置纪元号       |
| apply_mask: u8                 // bit0=FEC, bit1=CC, bit2=BrutalRate |
| fec_codec: u8                  // 目标 FEC 编码器               |
| fec_policy: u8                 // 目标 FEC 策略                 |
| fec_window: u8                 // 编码窗口 W (1..=64)           |
| fec_redundancy_bps: u16        // 目标冗余率 (基点, 0..=10000)  |
| cc_algo: u8                    // 目标拥塞控制算法               |
| target_rate_bps: varint        // brutal / brutal-guarded 目标速率 (B/s) |
| guard_delay_ms: u16            // brutal-guarded 排队延迟护栏阈值 (ms) |
+---------------------------------------------------------------+
```

`ALGO_UPDATE_ACK` (`0x10`) 仅携带 `epoch: u16` + `status: u8`（`0x00 = ACCEPTED`, `0x01 = UNSUPPORTED_ALGO`, `0x02 = REJECTED_POLICY`）。

---

## 7. FEC 编码器与三态 Gilbert-Elliott 自适应策略

### 7.1 四种 FEC 编码器规格

1. **`none` (`0x00`)**：关闭前向纠错，零额外带宽与 CPU 开销。
2. **`xor-tail` (`0x01`)**：
   - 极低开销尾包 XOR 保护：对最近 $W \in [2, 8]$ 个源包按字节异或生成 1 个修复包，特别适用于轻度随机丢包（$p_{raw} \in [0.5\%, 3\%]$）及防尾部丢包（TLP）导致的 1-RTT 停顿。
3. **`rlc-gf256` (`0x02`) — 弹性滑动窗口随机线性码 + TinyMT32**：
   - 有限域：$\text{GF}(2^8)$，不可约本原多项式固定为 **$P(x) = x^8 + x^4 + x^3 + x^2 + 1$（`0x11D`）**。
   - 系数生成：发送端为每个 `FEC_REPAIR` 包选择 32-bit `seed`（`repair_meta`），以 **TinyMT32**（固定标准参数 `mat1 = 0x8F7011EE`, `mat2 = 0xFC78FF1F`, `tmat = 0x3793FDFF`）确定性生成窗口内 $W$ 个非零编码系数 $c_0, \dots, c_{W-1} \in \text{GF}(2^8) \setminus \{0\}$：
     $$R = \bigoplus_{i=0}^{W-1} c_i \odot S_{\text{base\_pn}+i}$$
   - 弹性滑动窗口：窗口左边界随 `ACK_RANGE` / `FEC_FEEDBACK` 中的 `decoded_upto_pn` 实时前移，最大窗口 $W \le 64$，无需等待整块凑齐即可按需即时发射修复包（特别适合交互式小包与突发丢包）。
   - 接收端解码：维护稀疏带状高斯消元矩阵（On-the-fly Gaussian Elimination），每当收到新源包或修复包立即执行增量消元；一旦某行退化为单位元，即刻还原缺失源包并置入 `FEC_RECOVERED` 集合交付上层。
4. **`rs-block` (`0x03`) — 系统码 Reed-Solomon 块码**：
   - 同样基于 $\text{GF}(2^8)$（`0x11D`）上的 Cauchy 矩阵，将连续 $K$ 个源包组织为一块生成 $M$ 个修复包（$K + M \le 64$），适用于大流量持续下载且链路存在周期性高强度突发丢包的场景。

### 7.2 `auto` 策略：三态 Gilbert-Elliott 滞回状态机

为避免丢包率轻微抖动导致 FEC 频繁开关，内置基于 **Gilbert-Elliott 两态马尔可夫信道模型**（Good 态丢包率 $p_G \approx 0$，Bad 态丢包率 $p_B$，状态转移概率 $p_{GB}, p_{BG}$）的三态滞回控制器：

- 估计平均突发长度：$\hat{L}_b = 1 / \hat{p}_{BG}$（直接统计连续丢失游程的 EWMA）。
- 三个工作状态与滞回切换阈值：

| 状态 | 启用编码器 | 典型窗口 $W$ 与冗余 $\rho$ | 升级条件（持续 $\ge 2$ 个遥测周期） | 降级条件（持续 $\ge 6$ 个遥测周期） |
| :--- | :--- | :--- | :--- | :--- |
| **`S0: CLEAN`** | `none` | $W=0, \rho=0\%$ | $p_{raw} \ge 0.8\%$ 或 $\hat{L}_b \ge 1.5$ → 升至 `S1`；若 $p_{raw} \ge 4\%$ 或 $\hat{L}_b \ge 2.5$ → 直升 `S2` | — |
| **`S1: LIGHT`** | `xor-tail` | $W=4..8, \rho \approx 10\%..20\%$ | $p_{raw} \ge 3.5\%$ 或 $\hat{L}_b \ge 2.2$ 或残余丢包 $p_{res} \ge 0.5\%$ → 升至 `S2` | $p_{raw} \le 0.3\%$ 且 $\hat{L}_b < 1.2$ → 降至 `S0` |
| **`S2: BURST`** | `rlc-gf256` | $W = \min(64, \max(8, \lceil 4\hat{L}_b \rceil))$<br>$\rho = \text{clamp}(1.35 \cdot p_{raw} + \frac{\hat{L}_b}{W}, 15\%, 60\%)$ | 保持 `S2` 并动态调节 $(W, \rho)$ | $p_{raw} \le 1.5\%$ 且 $\hat{L}_b \le 1.5$ → 降至 `S1` |

> **拥塞护栏**：若检测到高排队延迟（$d_q > \max(0.5 \cdot RTT_{min}, 40\text{ms})$）且丢包随发送速率同步上升，判定为**缓冲区溢出型拥塞丢包**，Auto-Tuner **禁止提高 FEC 冗余率**（避免正向放大拥塞），转而触发 CC 降速或切换至 `copa`。

---

## 8. 纠错模式二维效用优化器（`UtilityOptimizer`）与重传模式拥塞控制

### 8.1 默认纠错模式（`cid & 1 == 0`）：`UtilityOptimizer`（彻底抛弃 BBR）

在默认 `mode: fec` 下，连接不运行任何 BBR/Copa 拥塞控制器，而是由 `crates/adtp/src/optimizer.rs` 中的 **`UtilityOptimizer`** 统一联合决策两个连续控制量：
- $x$：归一化总在途发送预算（含 FEC 修复包，$x = 1.0$ 对应当前 BDP）；
- $y$：FEC 冗余比例；
- 用户连续挡位 `dial: i8 ∈ [-100, 100]`（默认 `0`，可通过 `DIAL_UPDATE` 帧运行期实时调整）。

#### 归一化效用函数与绝对延迟死区（Absolute Delay Deadband）

$$U(x, y) = a \cdot \frac{G(x, y)}{\hat{G}_{\max}} + \frac{b}{1 + A(x, y)} + \frac{c}{1 + J(x, y)}$$

为避免亚毫秒本地回环下的 OS 调度微抖动或 Wi-Fi/无线链路随机微抖动导致归一化延迟项爆炸、误触发降窗，引入**绝对延迟死区**与**底噪保护分母**：

- 有效排队延迟：$Q_{\text{eff}} = \max\!\left(0,\; D_{\text{avg}} - D_0 - \Delta_{\text{deadband}}\right)$，其中 $\Delta_{\text{deadband}} = \max(1.5\text{ ms},\; 0.03 \cdot D_0)$；
- 有效尾延迟：$J_{\text{eff}} = \max\!\left(0,\; D_{95} - D_0 - \Delta_{J,\text{deadband}}\right)$，其中 $\Delta_{J,\text{deadband}} = \max(3.0\text{ ms},\; 0.05 \cdot D_0)$；
- 底噪保护分母：$D_{\text{base}} = \max(D_0,\; 5.0\text{ ms})$，令 $A = Q_{\text{eff}} / D_{\text{base}}$、$J = J_{\text{eff}} / D_{\text{base}}$；
- $D_0$ 为基础最小 RTT（由每包 `min_rtt_us` 实时锚定），$D_{\text{avg}}$ / $D_{95}$ 来自 `FEC_ACK` 实测滑动窗口（接收端无样本时返回 `0` 由发送端回退），真实物理丢包率 $\hat{p}$ 与 Gilbert-Elliott 平均突发长度 $\hat{L}_b$ 由 `recv_ranges` 缺口与 `fec_ranges` 精确计算（符合 RFC 9265）。

#### 现实场景自适应与冷启动快速爬坡

- **超低延迟 / 本地回环（$D_0 < 2\text{ ms}$）**：放开 `cwnd`（下限 `1.5 MiB`，安全低于 `2 MiB` UDP `SO_RCVBUF`）与 Pacing（`>= 2 GB/s`，高吞吐路径旁路 EDT 休眠），彻底杜绝亚毫秒调度抖动误降速。
- **高抖动无线 / Wi-Fi 场景**：实时跟踪滑动窗口分位差 $(D_{95} - D_{50})$，在无真实带宽饱和时自适应抬高排队死区（上限 $\max(30\text{ ms}, 0.75 \cdot D_0)$），避免无线微抖动误杀窗口。
- **持续排队拥塞护栏**：仅在**连续 $\ge 2$ 个 RTT** 满足 $Q_{\text{eff}} > \max(10\text{ ms}, q_{\text{frac}} \cdot D_0)$ 且交付速率不再增长（或低抖动链路突发严重缓冲膨胀、或伴随真实排队的拥塞丢包突增）时，才旁路 SPSA 触发快循环退让 $x$。
- **类 HyStart++ 冷启动快速爬坡**：初始 `cwnd = 256 KiB`、`pacing = 128 MB/s`，冷启动阶段每 ACK 实时累加已确认字节（每 RTT 窗口翻倍）并按 `1.75x/RTT` 放大 $x$，Pacing 随 `cwnd / RTT * 1.25` 同步抬升不自我锁死；检测到有效排队抬头或连续 3 轮交付速率平台期后退出 Startup 锁定 $x_0 = \text{BDP}$，切入中循环解析 $y^*$ + 慢循环 SPSA 微调；子 RTT 突发丢包通过 `on_loss_onset()` 即时拉升 $y$ 而不污染 RTT 带宽窗口。

#### 挡位语义与强制零丢包抑制

- **`dial == 0`（默认）**：延迟跃点（满足排队增量 $L \le L_{\min} + \epsilon$ 下最大化有效业务吞吐 $G(x,y)$）。
- **`dial > 0`（至 `+100`）**：逐步偏向最大化有效吞吐 $G(x,y)$（带拥塞安全护栏，非盲发）。
- **`dial < 0`（至 `-100`）**：目标恢复失败率 $\delta(s) = 10^{-2 + s/25}$ 指数下降 + 额外冗余保障。
- **强制零丢包抑制规则**：在持续 0 丢包（$\hat{p} \approx 0$ 且近期无丢包/突发）的干净链路上，**即使 `dial = -100`，冗余也自动收敛至 0%**；一旦观测到真实物理丢包或突发，1 RTT 内立刻按 $\delta(s)$ 拉升冗余。

#### 三时间尺度控制

1. **冷启动 + 快循环（每 RTT）**：HyStart++ 风格指数爬坡锁定 $D_0$ 与带宽拐点 $x_0$；稳态每 RTT 在死区保护下评估 $Q_{\text{eff}}$，仅对持续排队膨胀或拥塞丢包立即旁路 SPSA 退让 $x$。
2. **中循环（每 4 RTT，或丢包突增时子 RTT 即时触发）**：基于 $(\hat{p}, \hat{L}_b, W, \text{dial})$ 解析计算最优 $y^*(x, s)$。
3. **慢循环（10–16 RTT）**：2 点 SPSA 联合微调 $(x, y)$，带 EMA 平滑、交替探测顺序与步长限幅。

### 8.2 显式重传模式（`cid & 1 == 1`）：零 FEC 极简路径

仅当配置 `mode: retransmit` 时启用：不分配 `FecEncoder`/`FecDecoder`、零 `T_fec_grace` 等待延迟，直接使用 `RETX_ACK` + RACK-TLP + `BBRv3`（或 `Copa` / `BrutalGuarded` / `Brutal`）。

### 8.3 离线 42 点网格仿真（`adtp_sim`）与 7 大现实场景实测基准（`adtp_bench`）

`crates/adtp/examples/adtp_sim.rs` 内建 Bernoulli 随机丢包、Gilbert-Elliott 突发丢包与 Token Bucket + 有限队列离散事件模型（$C = 50\text{ Mbps}, D_0 = 40\text{ ms}, K = 16$），穷举 $7 \times 6 = 42$ 组 $(x, y)$ 网格求出 $U_{\text{grid}}$，实测 `UtilityOptimizer` 结果如下：

| 场景 | Dial | $U_{\text{grid}}$ | $U_{\text{algo}}$ | Efficiency | 实测 Goodput | $D_{\text{avg}}$ / $D_{95}$ |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 0% Clean | `-100` / `0` / `+100` | `0.9956` / `0.9967` / `0.9987` | `0.9649` / `0.9952` / `0.9821` | `96.9%` / **`99.8%`** / `98.3%` | `41.24` / `49.73` / `49.79 Mbps` | `40.0–46.4` / `40.2–46.5 ms` |
| 3% Random | `-100` / `0` / `+100` | `0.9904` / `0.9848` / `0.9951` | `0.9277` / `0.9383` / `0.9406` | `93.7%` / `95.3%` / `94.5%` | `31.93` / `44.31` / `47.63 Mbps` | `40.2–48.5` / `40.2–47.7 ms` |
| 8% GE Burst | `-100` / `0` / `+100` | `0.8559` / `0.8578` / `0.9569` | `0.8507` / `0.7546` / `0.8394` | `99.4%` / `88.0%` / `87.7%` | `27.69` / `30.79` / `43.13 Mbps` | `41.3–47.6` / `49.2–75.9 ms` |

- **42 点网格综合效率**：Mean Optimization Efficiency = **`94.85%`**，Min Efficiency = **`87.72%`**。
- **零丢包抑制验证（`dial = -100`）**：Phase 1（0% Clean, 40 RTT）平均冗余 **`0.00%`**；Phase 2（8% GE Burst）**`1 RTT`** 内拉升至 $\ge 15\%$（峰值 `60.0%`）；Phase 3（恢复 0% Clean）回落至 **`0.00%`**。

`crates/adtp/examples/adtp_bench.rs`（`--release --offline`）全 7 大现实场景实测对照数据：

| 场景 | 链路条件 | 模式 / 挡位 | 有效吞吐 | 耗时 | $D_{\text{avg}}$ / $D_{95}$ | 冗余率 / FEC 恢复 / 重传 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **S1 干净专线 (4 MiB)** | 40ms, 0% loss | `retx(bbr3)` vs `fec(-100/0/+100)` | `126.29` vs **`127.59 / 129.88 / 127.74 Mbps`** | `265.7` vs `258.4–263.0 ms` | `42.4–42.6` / `44.6–45.7 ms` | `0.0%` / `0` / `0` |
| **S1 干净专线 (16 MiB)** | 40ms, 0% loss | `retx(bbr3)` vs `fec(-100/0/+100)` | `381.50` vs `318.92 / 323.53 / 321.07 Mbps` | `351.8` vs `414.9–420.8 ms` | `41.6–41.7` / `42.2–42.8 ms` | `0.0%` / `0` / `0` |
| **S2 随机丢包+乱序** | 80ms, 3% loss, 5% reorder, 2 MiB | `retx(bbr3)` / `retx(copa)` vs `fec(0 / +100)` | `21.85 / 20.13` vs **`22.61 / 24.54 Mbps`** | `767.7 / 833.5` vs `741.9 / 683.5 ms` | `82.6–83.4` / `86.1–88.3 ms` | `retx`: `101 / 98` vs **`15 / 25`** (`fec_rec=83/54`) |
| **S3 跨境晚高峰突发** | 100ms, 8% GE burst, 4×256 KiB | `retx(bbr3)` vs `fec(0 / -100)` | `13.43` vs **`18.81 / 22.44 Mbps`** | `624.4` vs **`446.0 / 373.9 ms`** | `105.7` vs `104.2` / `116.4` vs **`111.2–112.5 ms`** | `retx`: `72` vs **`45 / 32`** (`fec_rec=27/50`) |
| **S4 真实代理回环 (32 MiB)** | 127.0.0.1 UDP, 默认 `fec(dial=0)` | `VLESS-over-ADTP` / `SS2022-over-ADTP` | **`1417.35 Mbps`** / **`1376.95 Mbps`** | **`189.4 ms`** / **`194.9 ms`** | — | `0.0%` 冗余，SIMD `36.3 GB/s` (`14.51x`) |
| **S5 严重弱网突发** | 120ms, 15% GE burst, 1 MiB | `retx(bbr3)` vs `fec(0 / -100)` | `13.23` vs `12.79 / 12.74 Mbps` | `634.2` vs `656.1 / 658.3 ms` | `124.6` vs `123.8–125.1` / `134.4` vs **`131.6 ms`** | `retx`: `125` vs **`64 / 72`** (`fec_rec=52/42`) |
| **S6 Wi-Fi 高抖动低丢包** | 40ms + 15–25ms jitter, 0.5% loss, 2 MiB | `retx(bbr3)` vs `fec(0 / +100)` | `33.57` vs **`51.42 / 54.35 Mbps`** | `499.7` vs **`326.3 / 308.7 ms`** | `60.5` vs `59.6–60.0` / `66.5` vs **`63.5–64.0 ms`** | `retx`: `761` vs **`107 / 23`** (`fec_rec=473/279`) |
| **S7 动态突变链路** | 40ms, 0% → 8% GE → 0% 恢复 | `fec(dial=-100 / 0)` | P1 均 `0.00%` 冗余 | P2 **`63–64ms (~1.6 RTT)`** 拉升至 $\ge 10\%$（峰值 `60.0%`） | P3 `1043–1146ms` 归零 | `final_red = 0.00%` (`fec_rec=70/75`) |

```sh
cargo run --release -p calibox-adtp --example adtp_sim --offline
cargo run --release -p calibox-adtp --example adtp_bench --offline
```

---

## 9. 与 `calibox-core` 对接规范

### 9.1 `perf:` 配置块扩展与 SIMD 分发

`calibox-core` 在 `crates/config/src/perf.rs` 中通过 `PerfConfig` / `ResolvedPerf` 在启动期解析 CPU 特性并完成函数指针分发（热路径零配置分支）。ADTP 完全复用并最小化扩展该机制：

```yaml
perf:
  profile: balanced          # low-memory | balanced | max-throughput
  ip-matcher: auto           # 既有字段
  domain-matcher: auto       # 既有字段
  checksum: auto             # 既有字段：ADTP Fake-TCP/IP 校验和直接复用
  salamander-xor: auto       # 既有字段
  gf256-fec: auto            # 新增：auto | scalar | simd（ADTP FEC GF(2^8) 算子）
  relay-buffer-kb: 64        # 既有字段
  splice-pipe-kb: 64         # 既有字段
  tun-tcp-buffer-kb: 64      # 既有字段
```

#### 9.1.1 标量 vs SIMD $\text{GF}(2^8)$ 乘加（`gf256-fec`）

FEC 编码与高斯消元的热点操作为 `mul_add_slice(dst: &mut [u8], src: &[u8], coeff: u8)`（即 `dst[i] ^= gf_mul(src[i], coeff)`）：

| 实现 | CPU 目标 | 核心指令与原理 | 吞吐特征 |
| :--- | :--- | :--- | :--- |
| **`scalar`** | 全平台回退 | 256×256 预计算乘法表（64 KiB，常驻 L2）或按字节查表展开（4 路循环展开） | 约 0.8–1.5 GB/s，零 SIMD 依赖 |
| **`simd` (x86_64)** | SSSE3 / AVX2 | 4-bit Nibble 拆分查表：`vpshufb`（AVX2 一次处理 32 字节；SSSE3 一次处理 16 字节），利用低 4 位表 `lo_tbl[16]` 与高 4 位表 `hi_tbl[16]` 执行 `vpand` + `vpsrlw` + `vpshufb` + `vpxor` | 约 12–25 GB/s（AVX2），单核轻松支撑 >10 Gbps FEC |
| **`simd` (aarch64)** | ARMv8 NEON | 16 字节向量查表：`vqtbl1q_u8`（`vtbl`），双 nibble 查表 + `veorq_u8`，与 Android ARM64 / ARM 路由器完美匹配 | 约 6–12 GB/s（NEON） |

- **启动期分发**：在 `ResolvedPerf` 中增加 `pub gf256_fec: ResolvedSimd`，启动时通过静态函数指针 `fn(&mut [u8], &[u8], u8)` 绑定具体实现（`cpu_supports_simd()` 在 x86_64 额外检测 `avx2`/`ssse3`，在 aarch64 检测 `neon`）。

#### 9.1.2 校验和 SIMD（复用 `perf.checksum`）

Fake-TCP 外层 20B 头部与 IPv4 头部校验和（RFC 1071 16-bit 反码和）直接复用 `ResolvedPerf.checksum`：
- `scalar`：64-bit 累加器折叠。
- `simd`：x86_64 AVX2/SSE2 32-bit 并行累加或 aarch64 NEON `vpadalq_u16`，并支持增量更新（修改 `seq`/`ack`/`window` 时按 RFC 1624 增量修正，无需重算整包校验和）。

#### 9.1.3 内存档位映射（`perf.profile`）

| ADTP 参数 | `low-memory` | `balanced`（默认） | `max-throughput` |
| :--- | :---: | :---: | :---: |
| 连接级接收窗口 (`conn_window`) | `1 MiB` | `4 MiB` | `16 MiB` |
| 单流初始接收窗口 (`stream_window`) | `256 KiB` | `1 MiB` | `4 MiB` |
| FEC 编码/解码最大窗口 $W_{max}$ | `16` | `32` | `64` |
| 每连接重放窗与乱序重排槽位 | `512` 包 | `2048` 包 | `4096` 包 |
| 复用包缓冲池（Slab Pool）上限 | `512 KiB` | `2 MiB` | `8 MiB` |
| 关联 `relay-buffer-kb` | `16 KiB` | `64 KiB` | `128 KiB` |
| 关联 `tun-tcp-buffer-kb` | `16 KiB` | `64 KiB` | `128 KiB` |

### 9.2 完整配置参数参考表与生产示例

ADTP 作为 `ss`、`ss2022` 或 `vless` 的底层传输（`transport.type: adtp-udp | adtp-ftcp-mimic | adtp-ftcp-tun`）配置，所有结构均启用 `#[serde(deny_unknown_fields, rename_all = "kebab-case")]` 严格校验未知字段与跨模式参数。

#### 9.2.1 服务端与客户端 `transport.config` 参数全表

| 字段名 | 作用域 | 类型 | 默认值 | 取值范围 / 校验约束 | 详细说明 |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `cipher` | 双端 | `string` | `none` | `none` \| `auto` \| `auto-fast` \| `chacha20-poly1305` \| `aes-128-gcm` \| `chacha8-poly1305` \| `chacha12-poly1305` \| `chacha8-lite` | ADTP 数据面加密套件；上层为 `ss2022` 或带加密的 `vless` 时推荐保持 `none` |
| `psks` | 入站 | `list<string>` | `[]` | 64 位 Hex 或 32B Base64，禁止全 0 | 服务端允许的 32B 预共享密钥列表；`cipher != none` 时至少填 1 项，`cipher == none` 时可选用于握手防探测 MAC |
| `psk` | 出站 | `string` | 无 | 64 位 Hex 或 32B Base64，禁止全 0 | 客户端 32B 预共享密钥；`cipher != none` 时必填 |
| `bind-addr` | 出站 | `SocketAddr` | 自动按目标地址族选 `0.0.0.0:0` / `[::]:0` | 合法 `IP:port` | 客户端底层载体本地绑定地址与源端口（指定非 0 固定端口时连接池自动收敛为单连接） |
| `ebpf-iface` | 双端 | `string` | 自动按路由表探测 | 非空网卡名（**仅 `adtp-ftcp-mimic` 允许声明**） | eBPF `TCX`/`XDP` 挂载的物理出口网卡（显式指定时套接字同步绑定 `SO_BINDTODEVICE`） |
| `ebpf-object` | 双端 | `string` | `built-in` | `built-in` 或 `.o` 路径（**仅 `adtp-ftcp-mimic` 允许声明**） | `built-in` 使用内嵌 `adtp_mimic.o`；填路径时相对配置文件目录解析并校验 `tc/egress` 与 `tc/ingress` 节 |
| `tun-name` | 双端 | `string` | 服务端 `adtps<port>` / 客户端 `adtpc<pid>_<seq>` | `1..=15` 字符（**仅 `adtp-ftcp-tun` 允许声明**） | ADTP 专用点对点 TUN 网卡名（客户端显式指定时连接池自动收敛为单连接） |
| `tun-ip` | 双端 | `string` | 自动在 `100.127.0.0/16` 分配无冲突 `/30` | `'IP/xx'`，IPv4 `xx ∈ 1..=30`（**仅 `adtp-ftcp-tun` 允许声明**） | 专用 TUN 点对点网段 CIDR（禁止 `0.0.0.0`、网络地址与广播地址；斜杠前如 `.1` 赋给内核 TUN，相邻主机如 `.2` 供用户态 Fake-TCP 栈使用） |
| `allow-zero-rtt` | 入站 | `bool` | `true` | `true` \| `false` | 服务端是否接受客户端 `CLIENT_HELLO` 捎带 0-RTT 首包数据 |
| `enable-zero-rtt` | 出站 | `bool` | `true` | `true` \| `false` | 客户端是否在首包捎带 0-RTT 流帧 |
| `replay-window-ms` | 入站 | `u64` | `30000` | `1 ..= 300000` | 服务端握手时间戳防重放窗口毫秒数（要求双端时钟偏差在此范围内） |
| `replay-cache-capacity` | 入站 | `usize` | `65536` | `>= 16` | 服务端每个 `psk_id` 的 0-RTT Nonce 去重桶容量 |
| `mode` | 双端 | `string` | `fec` | `fec` \| `retransmit` | `fec`（`cid & 1 == 0`，`UtilityOptimizer` 自适应前向纠错）；`retransmit`（`cid & 1 == 1`，零 FEC 开销纯重传） |
| `dial` | 双端 | `i8` | `0` | `-100 ..= 100`（**仅 `mode: fec` 允许非 0**） | 效用旋钮：`< 0` 压低残余恢复失败率（抗突发丢包），`> 0` 激进偏向吞吐与低冗余（如跨境高带宽链路常用 `50..100`）；0 丢包链路下任意挡位均自动压至零冗余 |
| `fec.codec` | 双端 | `string` | `rlc-gf256` | `rlc-gf256` \| `rs-block` \| `xor-tail` \| `none` | FEC 纠错编码器（推荐保持 `rlc-gf256` 滑动窗口随机线性码，自动启用 AVX2/SSSE3/NEON SIMD） |
| `fec.policy` | 双端 | `string` | `auto` | `auto` \| `fixed` \| `off` | 冗余度决策策略：`auto` 由优化器实时驱动，`fixed` 按固定比例发修复包 |
| `fec.max-window` | 双端 | `u8` | `32` | `1 ..= 64` | 单编码周期最大源数据包窗口上限 |
| `fec.fixed-redundancy-bps` | 双端 | `u16` | `2000` | `0 ..= 10000` | `policy: fixed` + `rlc-gf256` 下的固定冗余基点（`2000` = `20%`） |
| `fec.fixed-k` | 双端 | `u8` | `10` | `>= 1` 且 `fixed-k + fixed-m <= 64` | `rs-block` + `fixed` 模式下每组源数据分片数 $K$ |
| `fec.fixed-m` | 双端 | `u8` | `3` | `fixed-k + fixed-m <= 64` | `rs-block` + `fixed` 模式下每组校验冗余分片数 $M$ |
| `congestion.algo` | 双端 | `string` | `auto` | `auto` \| `bbr3` \| `copa` \| `brutal-guarded` \| `brutal` | **仅 `mode: retransmit` 允许自定义**（`fec` 模式下自定义会被拒绝） |
| `congestion.up-bps` | 双端 | `u64` | `13107200` | `> 0`（字节/秒，默认约 `100 Mbps`） | `brutal` / `brutal-guarded` 目标发送速率 |
| `congestion.down-bps` | 双端 | `u64` | `26214400` | `> 0`（字节/秒，默认约 `200 Mbps`） | `brutal` / `brutal-guarded` 目标接收速率 |
| `congestion.guard-delay-ms` | 双端 | `u64` | `45` | `1 ..= 5000` | `brutal-guarded` 排队延迟退避护栏阈值（毫秒） |
| `mtu.initial` | 双端 | `u16` | `1380` | `>= 1200` 且 `<= mtu.max` | 建连初始外层链路 MTU 预算 |
| `mtu.max` | 双端 | `u16` | `1460` | `mtu.initial ..= 9000` | DPLPMTUD 最大允许 MTU 上限（PPPoE 建议 `<= 1452`） |
| `perf.*` | 双端 | `object` | 继承全局 `perf` | `profile`、`gf256-fec`、`checksum`、`conn-window` (`>=65536`)、`stream-window` (`16384..=conn-window`)、`fec-max-window` (`1..=64`)、`replay-window-packets` (`>=64`)、`slab-pool-bytes` | 单节点细粒度性能覆盖：未显式填写的字段自动继承全局 `perf` 派生值，显式填写的字段精准覆盖该节点 |
| `max-streams` | 双端 | `u32` | `256` | `>= 1` | 单条 ADTP 连接允许并发复用的最大双向流数 |
| `max-pool-connections` | 出站 | `usize` | `1` | `>= 1` | 客户端底层 ADTP 并发连接池上限（单连接多流复用建议 `1`；超高带宽多核扩展可设 `2..4`） |
| `max-datagram-size` | 双端 | `u16` | `1200` | `0 ..= 65535` | 不可靠 `DATAGRAM` 帧单包最大净荷字节数 |
| `keepalive-interval-sec` | 双端 | `u64` | `15` | `5 ..= 120` | 空闲保活探测（`PING` 帧推进 Fake-TCP `seq`/`ack`）间隔秒数，确保持续刷新 NAT/防火墙会话 |
| `idle-timeout-sec` | 双端 | `u64` | `120` | `>= keepalive-interval-sec` | 无收发活动自动回收连接的空闲超时秒数 |
| `handshake-timeout-ms` | 出站 | `u64` | `5000` | `>= 100` | 客户端建连握手总超时毫秒数（内置指数退避新 CID 重试） |
| `algo-switch-caps` | 双端 | `u8` | `7` | `0 ..= 7` | 动态算法热切换能力位掩码 |
| `path-cache-capacity` | 双端 | `usize` | `256` | `0` 关闭，或 `>= 1` | 按对端 IP 缓存历史带宽/RTT/损耗画像的 LRU 容量（加速 Careful Resume 热启动） |
| `path-cache-ttl-secs` | 双端 | `u64` | `1800` | 秒 | 历史路径画像缓存有效期 |
| `protocol-version` | 出站 | `u16` | `1` | 须包含在 `supported-versions` 内 | 客户端首包提议协议版本 |
| `supported-versions` | 双端 | `list<u16>` | `[1]` | 非空版本号列表 | 允许协商的 ADTP 版本集合 |

#### 9.2.2 生产就绪配置配方（服务端 + 客户端）

**场景 A：`SS2022`（`2022-blake3-chacha8-lite`）+ `adtp-ftcp-mimic`（推荐 Linux 突破运营商 UDP QoS 首选）**

```yaml
# === 服务端 (Linux root / CAP_BPF + CAP_NET_ADMIN，云安全组放行 TCP 54445) ===
perf:
  profile: max-throughput

inbounds:
  - name: ss2022-mimic-in
    type: ss2022
    listen: '0.0.0.0:54445'
    cipher: 2022-blake3-chacha8-lite
    password: '<32字节Base64主密钥>'
    enable-udp: true
    transport:
      type: adtp-ftcp-mimic
      config:
        cipher: none                 # SS2022 已加密，ADTP 层零重复加密
        ebpf-object: built-in        # 直接使用内嵌 adtp_mimic.o，自动探测默认出口网卡
        mode: fec
        dial: 100                    # 高吞吐偏好，零丢包时零冗余，遇丢包按需纠错

# === 客户端 (Linux 软路由 / 桌面 root) ===
outbounds:
  - name: tw-ss2022-mimic
    type: ss2022
    server: edge.example.org         # 支持 IP 字面量或域名（自动经 proxy-ns 解析并按 30s TTL 刷新）
    port: 54445
    cipher: 2022-blake3-chacha8-lite
    password: '<32字节Base64主密钥>'
    enable-udp: true                 # 自动启用 UoT v2 经 ADTP 多路复用流承载 UDP
    transport:
      type: adtp-ftcp-mimic
      config:
        cipher: none
        ebpf-object: built-in
        mode: fec
        dial: 100
        enable-zero-rtt: true
```

**场景 B：`SS2022` / `VLESS` + `adtp-ftcp-tun`（无 eBPF 环境下的点对点 TUN + `nf_tables` NAT Fake-TCP）**

```yaml
# === 服务端 (Linux root / CAP_NET_ADMIN，云安全组放行 TCP 54446) ===
inbounds:
  - name: ss2022-tun-in
    type: ss2022
    listen: '0.0.0.0:54446'
    cipher: 2022-blake3-chacha8-lite
    password: '<32字节Base64主密钥>'
    transport:
      type: adtp-ftcp-tun
      config:
        cipher: none
        # tun-name: adtps54446       # 可选，省略自动生成
        # tun-ip: '100.127.250.1/30' # 可选，省略自动分配无冲突 /30（.1 归内核 TUN，.2 归用户态 Fake-TCP 栈）
        mode: fec
        dial: 100

# === 客户端 (Linux root / CAP_NET_ADMIN) ===
outbounds:
  - name: tw-ss2022-tun
    type: ss2022
    server: edge.example.org
    port: 54446
    cipher: 2022-blake3-chacha8-lite
    password: '<32字节Base64主密钥>'
    transport:
      type: adtp-ftcp-tun
      config:
        cipher: none
        mode: fec
        dial: 100
```

### 9.3 SS2022 / VLESS 接入约束

#### 9.3.1 半关闭（Half-Close）语义

`calibox-transport` 中的 `Handler::open_tcp` 与 `copy_bidirectional_with_sizes` 严格依赖 TCP 双向独立半关闭（尤其是 SS2022、VLESS 与 HTTP/1.x 代理连接）：
- 本地调用 `AsyncWrite::poll_shutdown` → 发送携带 `FIN = 1` 的 `STREAM` 帧，关闭本端写方向，**保持读方向完全开放**，继续接收对端剩余字节流。
- 收到对端 `STREAM(FIN = 1)` → 在应用层读完 `final_size` 之前所有字节后，`AsyncRead::poll_read` 返回 `Ok(0)`（EOF），**绝不自动取消本端写方向或关闭整条 ADTP 连接**。
- 仅当双向均完成 `FIN` 确认，或任一方发出 `STREAM_RESET` / 触发 `CancellationToken` 时，才回收该 `stream_id` 资源。

#### 9.3.2 两级背压（Two-Level Backpressure）

多条 SS2022 / VLESS 流复用同一 ADTP 连接时，必须防止单条慢速流或下行阻塞拖垮整条隧道：
1. **单流级窗口（Stream Window）**：每条流拥有独立接收窗口（初始值见 9.1.3）。接收端在应用层通过 `poll_read` 实际消费字节并累计达到 `window / 2` 时，发射 `WINDOW_UPDATE(stream_id, new_max_offset)`；发送端单流额度耗尽时仅阻塞该流的 `poll_write` 返回 `Poll::Pending`，不影响其他流调度。
2. **连接级窗口（Connection Window）**：所有流共享连接级接收上限（`WINDOW_UPDATE(stream_id = 0, new_max_conn_offset)`），并与 `calibox-core` `perf.profile` 内存上限严格绑定。
3. **调度公平性**：多路复用打包器采用 **Deficit Round-Robin (DRR)** 调度就绪流，优先发送控制帧（`ACK_RANGE` / `WINDOW_UPDATE` / `ALGO_UPDATE` / `PING`），其次为交互式小包与 `DATAGRAM`，最后按权重轮询大流量 `STREAM` 帧。

#### 9.3.3 MTU 预算（MTU Budget）

为彻底杜绝外层 IP 分片（分片会显著放大丢包并破坏 Fake-TCP 伪装），各层开销必须精确扣减：

| 层级 | IPv4 (字节) | IPv6 (字节) | 备注 |
| :--- | :---: | :---: | :--- |
| 物理链路 MTU（以 PPPoE / 常见移动网为例） | `1492` / `1420` | `1492` / `1420` | 以太网标准为 `1500` |
| 外层 IP 头 | `-20` | `-40` | 无 IP 选项 / 扩展头 |
| 外层 Fake-TCP 头 + 2B GRO 帧长前缀 | `-22` | `-22` | 数据阶段固定 20B TCP 头（无 Timestamp）+ 2B 长度前缀 |
| ADTP 内层统一基础头 | `-10` | `-10` | `ver/type/ext(1)+flags/chk2(1)+cid(4)+pn(4)` |
| AEAD Tag | `0`（默认 `none`） / `-16`（AEAD） | `0` / `-16` | `cipher=none` 零 Tag 开销，有效载荷 +16B |
| **可用 ADTP 明文载荷（单包净容量）** | **`1440` / `1368`**（`none`）<br>`1424` / `1352`（AEAD） | **`1420` / `1348`**（`none`）<br>`1404` / `1332`（AEAD） | 以 `1500` MTU 计：`none` 为 `1448` (v4) / `1428` (v6)；AEAD 为 `1432` / `1412` |
| `STREAM` 帧头（典型 4B offset + 2B len） | `-8` | `-8` | 视 `stream_id`/`offset` varint 长度浮动 `4..14B` |
| **净应用流有效载荷（MSS_inner）** | **`1432` / `1360`**（`none`）<br>`1416` / `1344`（AEAD） | **`1412` / `1340`**（`none`）<br>`1396` / `1324`（AEAD） | — |
| 上层 SS2022（单 chunk 长度+Tag） | `-18` | `-18` | 建议 SS2022 写分块与 `MSS_inner` 对齐，避免跨包裂帧 |
| 上层 VLESS（流式无每包 Tag，首包头 ~24B） | `0`（稳态） | `0`（稳态） | 稳态零额外每包开销，直接受益于 ADTP 外层 AEAD |

- **载体感知 MTU 自动钳位与 DPLPMTUD（RFC 8899）**：
  - `ConnDriver` 初始化时自动调用 `PacketCarrier::max_inner_payload(link_mtu, is_ipv6)` 按外层载体与地址族扣减协议头预算（标准 `1500B` 以太网下：`adtp-udp` IPv4/IPv6 上限 `1472B`/`1452B`，`adtp-ftcp-mimic` 与 `adtp-ftcp-tun` IPv4/IPv6 上限 `1458B`/`1438B`，且 `adtp-ftcp-mimic` 额外读取 `/sys/class/net/<iface>/mtu` 实际物理网卡 MTU 防止超帧），即使配置保留默认 `mtu.max: 1460` 也绝不会溢出 `1500B` 网卡队列。
  - `adtp-ftcp-mimic` 底层套接字默认启用 `IP_PMTUDISC_PROBE` / `IPV6_PMTUDISC_PROBE`（强制所有外发包置 `DF = 1`，避免家宽 PPPoE `1492` 网关将超长 Fake-TCP 包切成 IP 分片后被分片重组前的 `xdp/ingress` 丢弃，同时不因单对端路由 PMTU 缓存导致共享监听套接字报 `EMSGSIZE`）；`adtp-ftcp-tun` 同样显式置 `IPv4 DF = 1`。
  - 连接建立后以 `initial`（默认 `1380B`）起步，每 `10s` 发送 `PING + PADDING` 向上探测（步进 `+40B`）直至有效上限；超 `1492B` 的 PPPoE 探测包因 `DF = 1` 被静默丢弃后自动稳定在安全档位（`1420B`，线长 `1462B <= 1492B`），**探测丢包不计入拥塞丢包、不触发 FEC 升级**。

---

## 10. 安全模型与实现检查清单

### 10.1 安全属性

- **机密性与完整性**：所有控制帧、能力协商项与业务流均受 AEAD 保护；14B 公共短头作为 AAD 参与验签，防篡改。
- **元数据隐蔽**：通过基于 Tag 的 Header Protection 隐藏 `pn` 与控制标志位；长头校验失败静默丢弃，抵御主动探测与重放。
- **前向安全（FS）**：1-RTT 立即切换至 `PSK + X25519` 混合派生密钥，即使长期 PSK 事后泄露也无法解密历史 1-RTT 流量（0-RTT 首包受限于无提前交互，仅受 PSK + 防重放窗保护，敏感非幂等操作可由配置关闭 `enable-zero-rtt`）。
- **防放大攻击**：服务端在验证 `CLIENT_HELLO` 合法 `psk_id` 与 AEAD Tag 之前不发送任何字节（放大倍数为 `0x`）。

### 10.2 `crates/adtp` 代码树结构

```text
crates/adtp/
├── Cargo.toml
├── bpf/
│   ├── adtp_mimic.c        # 零 bpf_skb_adjust_room 内核 eBPF TCX/TC/XDP UDP<->Fake-TCP 转换器源码
│   └── adtp_mimic.o        # 预编译架构无关 BPF ELF（由 include_bytes! 内嵌供 built-in 使用）
└── src/
    ├── lib.rs              # 公共 API 导出
    ├── config.rs           # ClientConfig / ServerConfig / CarrierKind / EbpfObject / TunIpCidr / AdtpPerf
    ├── wire.rs             # 10B 统一基础头、chk2、2B/2B TLV 扩展区与精简多帧编解码
    ├── crypto.rs           # BLAKE3 KDF、X25519、全系列 AEAD 与 ChaCha8-Lite / Poly1305 加速、防重放窗
    ├── carrier/
    │   ├── mod.rs          # PacketCarrier trait 与服务端/客户端载体装配器
    │   ├── mimic.rs        # adtp-ftcp-mimic：纯 Rust BPF ELF 补丁加载器、TCX/XDP OwnedFd 与三次握手
    │   ├── tun.rs          # adtp-ftcp-tun：点对点 /30 tun-rs 虚拟网卡与用户态 20B Fake-TCP 状态机
    │   ├── tun_nft.rs      # 纯 Rust NETLINK_NETFILTER nf_tables 状态 DNAT/MASQUERADE/SNAT 管理
    │   └── udp.rs          # adtp-udp：免特权标准 UDP 套接字承载
    ├── gf256.rs            # GF(2^8) 标量 + x86_64 AVX2/SSSE3 vpshufb + aarch64 NEON vtbl 分发
    ├── fec.rs              # rlc-gf256 在线高斯消元环形解码器、rs-block Cauchy RS 与 xor-tail
    ├── optimizer.rs        # mode: fec 二维联合效用优化器 UtilityOptimizer、dial 曲线与路径画像缓存
    ├── ml_residual.rs      # 轻量残差辅助推理与安全护栏
    ├── arq.rs              # RFC 9265 丢包解耦、RACK 因果判损与包级速率采样器
    ├── cc.rs               # mode: retransmit BBRv3、Copa、Brutal / Brutal-Guarded 控制器
    ├── mux.rs              # AdtpStream 多路复用、双向独立半关闭与两级流量控制窗口
    └── engine.rs           # AdtpListener、AdtpClientPool、0-RTT 建连重试与连接主循环
```

### 10.3 公网部署检查清单与常见故障排查

1. **云厂商安全组 / 本机防火墙协议类型必须与 `transport.type` 匹配**：
   - 使用 `adtp-ftcp-mimic` 或 `adtp-ftcp-tun` 时，物理网线上收发的是**标准 `IPPROTO_TCP (6)` 报文**，云平台安全组和宿主机防火墙**必须放行入向 `TCP <端口>`**（仅放行 UDP 会导致客户端 `SYN` 无法到达服务端而报 `HandshakeTimeout`）。
   - 使用 `adtp-udp` 时，安全组必须放行入向 **`UDP <端口>`**。
2. **线上抓包自检命令**：
   - 在服务端物理网卡执行 `tcpdump -ni eth0 -c 10 'tcp and port 54445'`：
     - 正常建连应依次看到客户端 `Flags [S]`（32B 头，含 `mss 1460,sackOK,nop,nop,nop,wscale 9`）、服务端 `Flags [S.]`、紧随其后的 `Flags [P.]` 数据帧，且**全程出现 `0` 个 `Flags [R]`（RST）**。
     - 若看到服务端发出 `Flags [R]`，说明入向包未命中 `adtp-ftcp-mimic` 挂载网卡（多网卡主机请显式填写 `ebpf-iface`）或 `adtp-ftcp-tun` 的 `nf_tables` `PREROUTING` 链被更高优先级的 `notrack` 规则绕过。
3. **权限与容器 / systemd 部署要求**：
   - systemd 服务单元若开启了 `CapabilityBoundingSet`，运行 `adtp-ftcp-mimic` 需保留 `CAP_BPF CAP_NET_ADMIN CAP_NET_RAW`（且关闭 `MemoryDenyWriteExecute` 对 JIT 的限制或保持默认内核 BPF JIT），运行 `adtp-ftcp-tun` 需保留 `CAP_NET_ADMIN` 并允许访问 `/dev/net/tun`。
4. **PPPoE / 多层隧道 MTU 调整**：
   - 家宽 PPPoE（物理 MTU `1492`）或外层套有 WireGuard 时，建议将 `mtu: { initial: 1360, max: 1440 }` 下调，避免大包触发沿途静默丢弃。
5. **链式代理约束**：
   - ADTP 节点自身需直接操控底层 UDP/eBPF/TUN 载体，因此 **ADTP 出站自身不支持配置 `dialer-proxy`**；但任何其他节点（如落地 `ss`、`vless`、`socks5`）均可通过 `dialer-proxy: <adtp节点名>` 将流量稳定承载在 ADTP 隧道之上。
