---
title: ADTP
sidebar_position: 1
section: wrapper
---

# ADTP

## 协议定义

ADTP（Adaptive Datagram Transport Protocol，`calibox-adtp`）是一种低延迟的多路复用传输协议，用于高丢包、突发乱序、长肥管道（LFN）以及 UDP 受 QoS 限速的网络．

协议设计遵循以下约束：

- 基础头固定为 10B，扩展使用 TLV 编码．握手、协商和认证字段都放在扩展区，数据阶段不携带扩展．
- 连接 ID 的最低位 `cid & 1` 决定连接的模式：前向纠错模式（`mode: fec`）或纯重传模式（`mode: retransmit`）．两种模式的帧语义、内存分配和拥塞控制互相独立．
- 数据面默认不加密．`ss2022`、`vless` 等上层代理已经加密，这样可以避免双重加密和 16B Tag 的开销．配置 PSK 时，仅在握手扩展区附加 16B 的 BLAKE3 Keyed MAC，用于防御主动探测．
- 没有队头阻塞（HoL Blocking）．外层 Fake-TCP 只推进 `seq`/`ack` 状态机，不在内核中重排字节流，各个流和数据报帧在 ADTP 层独立交付．

## 报文与封装结构

![ADTP 线缆格式与三种传输载体](/diagrams/adtp-wire.svg)

### 10B 统一基础头（Big-Endian）

| 字段 | 位宽 | 说明 |
| --- | :---: | --- |
| `ver` | `4b` | 数据头格式的版本，当前为 `2` |
| `pkt_type` | `3b` | 包类型 |
| `ext` | `1b` | 为 `1` 时后接 `ext_len(2B)` 与 `[len(2B) \| type(2B) \| data]` TLV 列表；数据面为 `0` |
| `flags` | `6b` | 包标志位 |
| `chk2` | `2b` | 前 14 bit 的 2-bit XOR-fold 校验（非零种子 `0x01`），校验失败时静默丢弃 |
| `conn_id` | `32b` | 连接 ID；`conn_id & 1 == 0` 为 FEC 模式，`1` 为重传模式 |
| `packet_number` | `32b` | 单调递增的包号 |

### 帧类型

包体由一个或多个连续编码的帧组成，变长整数采用 QUIC 风格的 1/2/4/8 字节编码（RFC 9000 §16）．除标注“不触发 ACK”的帧外，其余帧均置位 `FLAG_ACK_ELICITING`；重传模式（`cid & 1 == 1`）拒收仅限 `fec` 模式的帧：

| 编号 | 帧名称 | 适用模式 | 说明 |
| :---: | --- | :---: | --- |
| `0x00` | `PADDING` | 通用 | 零字节填充（如 DPLPMTUD 探测包 `PING + PADDING`），连续 `0x00` 批量跳过；不触发 ACK |
| `0x01` | `PING` | 通用 | 保活探测、单向接收触发 RTT 采样、DPLPMTUD 与断路探活 |
| `0x02` | `STREAM` | 通用 | 多路复用可靠字节流数据与 `FIN`（携带 `fin`、`stream_id`、`offset`、`len`、`data`） |
| `0x03` | `STREAM_RESET` | 通用 | 发送方中止流的发送方向，携带 `stream_id`、`error_code` 与最终偏移 `final_size` 以归还连接级接收窗口额度 |
| `0x04` | `DATAGRAM` | 通用 | 无队头阻塞的不可靠数据报（携带 `len`、`data`），不经 ARQ 重传 |
| `0x05` | `WINDOW_UPDATE` | 通用 | 接收窗口额度更新（`stream_id == 0` 为连接级窗口，`> 0` 为单流窗口，携带 `max_offset`） |
| `0x06` | `PATH_CHALLENGE` | 通用 | 8 字节路径验证质询（用于多套接字建链、端口跳跃与异常 `RST` 后的路径确认） |
| `0x07` | `PATH_RESPONSE` | 通用 | 原样回显 8 字节 `PATH_CHALLENGE` 载荷，完成双向路径验证 |
| `0x08` | `CLOSE` | 通用 | 关闭整条连接，携带 `error_code` 与 UTF-8 `reason` |
| `0x09` | `RETX_ACK` | 仅 `retransmit` | 纯重传模式确认帧（`largest_acked`、`ack_delay_us`、`recv_ranges`）；不触发 ACK |
| `0x0A` | `FEC_ACK` | 仅 `fec` | 确认帧，分别报告物理接收区间 `recv_ranges`、FEC 恢复区间 `fec_ranges`，以及每个未完成条带已收到多少有用的分片；不触发 ACK |
| `0x0B` | `FEC_REPAIR` | 仅 `fec` | GF(2⁸) 随机线性组合修复包，覆盖源序号区间 `first_sn .. first_sn + len`（携带 `seed` 与编码载荷） |
| `0x0C` | `DIAL_UPDATE` | 仅 `fec` | 运行时轻量更新对端 `dial` 旋钮（单调序号 `seq: u32`、`dial: i8`，范围 `-100..=100`） |
| `0x0D` | `STOP_SENDING` | 通用 | 接收方通知对端不再读取 `stream_id`（如本地句柄关闭或拒绝超出 `max-streams` 的新流，携带 `error_code`）；对端中止该流发送并回复带 `final_size` 的 `STREAM_RESET`（`0x03`），避免泄漏连接级流控窗口 |
| `0x0E` | `FEC_FEEDBACK` | 仅 `fec` | 接收方在突发或尾部丢包超出前向修复覆盖时，请求对 `first_sn .. first_sn + len` 补发 `needed` 个新的修复组合；不触发 ACK |
| `0x11` | `FEC_SOURCE` | 仅 `fec` | 标记受 FEC 保护的源数据包，并携带单向递增的源符号序号 `sn`（从 `0` 起算） |
| `0x12` | `STRIPE` | 仅 `fec` | 流数据分片：条带号 `stripe`、条带内序号 `index`、上一条带的长度 `length_before` 与编码前的帧内容 |
| `0x13` | `STRIPE_REPAIR` | 仅 `fec` | 对一个条带内所有分片的 GF(2⁸) 随机线性组合 |
| `0x14` | `STRIPE_SKIP` | 仅 `fec` | 发送方放弃若干条带，接收方不再等待它们 |

### Fake-TCP 外层头与抗 GRO 帧定界

数据阶段的 Fake-TCP 外层头固定为 `Data Offset = 5`，即 20B 的标准 TCP 头．外层头不得携带 TCP Timestamp 选项（Kind=8），否则中间设备可能依据 PAWS 丢弃乱序或延迟到达的数据包．

内核的 NAPI GRO 可能把多个报文合并，因此 `adtp-ftcp` 在 TCP 载荷内使用 `[u16 be_len][adtp_packet]` 长度前缀切分报文；[`adtp-ftcp-tls`](#adtp-ftcp-tls-de-wei-zhuang) 改为 5B 的 TLS 1.3 应用数据记录头 `0x17 0x03 0x03 || u16 be_len`（多占 3B，计入 MTU）．

### 传输载体

| 载体 | 外层协议 | 开销（v4 / v6） | 权限与平台 | 防 RST 机制 |
| --- | --- | :---: | --- | --- |
| `adtp-udp` | UDP（`17`） | `28B / 48B` | 无需特权，全平台双栈 | 不涉及内核 TCP 栈 |
| `adtp-udp-obfs` | UDP（`17`） | `40B / 60B` | 无需特权，全平台双栈 | 不涉及内核 TCP 栈 |
| `adtp-udp-quic` | UDP（`17`） | 上行 `37B / 57B`，下行 `29B / 49B` | 无需特权，全平台双栈 | 不涉及内核 TCP 栈 |
| `adtp-ftcp`，`driver` | Fake-TCP（`6`） | `42B / 62B` | `CAP_BPF` + `CAP_NET_ADMIN`，Linux 5.10+；或 Windows 管理员 | `XDP` / `TCX ingress` 在报文进入 TCP 栈前将其原地改回 UDP．Windows 见 [Windows 驱动](#windows-qu-dong) |
| `adtp-ftcp`，`tun` | Fake-TCP（`6`） | `42B / 62B` | `CAP_NET_ADMIN` + `/dev/net/tun`，Linux | 独立对端 IP + `nf_tables` 状态 NAT |
| `adtp-ftcp`，`raw` | Fake-TCP（`6`） | `42B / 62B` | `CAP_NET_RAW` + `CAP_NET_ADMIN`，Linux 5.12+ | 单条 `nf_tables` 规则，只丢弃从本端口发出的 `RST` |
| `adtp-ftcp-tls` | Fake-TCP（`6`） | `45B / 65B` | 服务端仅 Linux `raw`；客户端同 `adtp-ftcp` 各模式 | 服务端由内核完成三次握手并在认证后以 `SO_ATTACH_FILTER` + `TCP_REPAIR` 接管；客户端同所选 `ftcp-mode` |

## 握手与连接生命周期

![ADTP 握手时序与双模式硬隔离](/diagrams/adtp-lifecycle.svg)

1. Fake-TCP 三次握手，仅用于 `adtp-ftcp`．客户端发送 32B 的 `SYN`，携带 MSS、SACK Permitted 和 Window Scale 选项，不含 Timestamp．服务端以相同的选项回复 `SYN+ACK`．启用 [TCP Fast Open](#tcp-fast-open) 时，选项中另有 cookie，`SYN` 可以携带数据．客户端随后发送 20B 的 `ACK|PSH`，同时捎带 ADTP `CLIENT_HELLO`．
2. 防重放校验．服务端检查 `|server_now_ms - client_ts_ms| <= replay-window-ms`（默认为 `30000 ms`），并对 `client_nonce` 查重．命中重放、时钟超差或查重缓存已满时，服务端返回含 `retry_token` 的无状态 `RETRY`，客户端多用一个 RTT 重试．同一 `CLIENT_HELLO` 因丢包重发时，服务端重发相同的 `SERVER_HELLO`．
3. 保活与异常 RST．连接空闲超过 `keepalive-interval-sec`（默认为 `15s`）时，发送最小的 `PING` 帧以推进 `tcp.seq`/`ack`．收到窗口外的异常 `RST` 时不会立即销毁会话，而是触发 `PATH_CHALLENGE` 探活，或沿用原 `conn_id` 重建外层四元组．
4. 进程被强制终止后的回收．在 Linux 6.6+ 上，`adtp-ftcp` 的 `driver` 通过 `BPF_LINK_CREATE` 将 eBPF 程序绑定到 fd，fd 关闭时自动卸载．`adtp-ftcp` 的 `tun` 使用 `NFT_TABLE_F_OWNER`，Netlink fd 关闭时自动删表．`adtp-ftcp` 的 `raw` 同样如此．

### 失效连接的检测

服务端重启后不再认识旧连接，并静默丢弃其数据包，因为任何回复都会让探测者发现这里有服务．因此由客户端主动确认：

1. 数据包得不到任何回应时，客户端在约 1 秒内补发两次 `PING`．RTT 较高时等待更久，最多 5 秒．
2. 仍无回应时，新的流改用新连接．客户端同时用旧连接 ID 发送一个带 `CHECK_ONLY` 扩展的 `CLIENT_HELLO`．它与普通握手经过相同的认证和防重放检查．服务端认识该 ID 时保持沉默，不认识时才回复，且不建立连接．
3. 收到回复即关闭旧连接，其中的流立即报错．如果新连接可用而旧连接仍无回应，也会关闭旧连接．

服务端完全不可达时不会关闭连接，因此几秒的中断不影响已打开的流，直到 `idle-timeout-sec` 为止．设备的网络发生变化时，客户端立即检查所有连接．

`adtp-ftcp` 的 `tun` 指定了网卡名或地址时只能有一条连接，此时在 10 秒无回应后关闭．

### 首包数据（0-RTT）

需要新建连接时，流不等握手完成就加入该连接，多个流共用同一次握手．部分数据紧跟 `CLIENT_HELLO` 发出，因此首次访问网站与使用已有连接的 RTT 数相同：

| 首次访问，到收到目标的第一个回复 | 无首包数据 | 有首包数据 |
| --- | :---: | :---: |
| `adtp-udp`、`adtp-udp-obfs` | 2 RTT | 1 RTT |
| `adtp-udp-quic`（首包数据默认关闭，且第一条连接不发送） | 2 RTT | 1 RTT |
| `adtp-ftcp`、`adtp-ftcp-tls`（含 Fake-TCP 握手，`adtp-ftcp-tls` 首包数据默认关闭） | 3 RTT | 2 RTT |

`adtp-ftcp` 和 `adtp-ftcp-tls` 可以用 [TCP Fast Open](#tcp-fast-open) 再省一个 RTT．

首包数据可能被录下并重放，因此只有以下内容可以提前发出，总共不超过 10 个包：

- 以 TLS `ClientHello` 开头的流．重放者无法继续该 TLS 握手．
- UDP 数据报．UDP 应用本来就要处理重复的数据报．

其他数据等握手完成后再发送，例如 HTTP 明文请求．等待服务端先说话的协议（SSH、SMTP）不受影响．

服务端按 `client_nonce` 拒绝重放．重启后它不知道之前收到过什么，因此在启动后的 `replay-window-ms` 内不接受首包数据，由客户端在握手后重发，不会丢失或重复．多台服务器共用同一个 PSK 时彼此不知道对方收到的 nonce，录下的首包可以在另一台上重放一次．不能接受时请在服务端关闭 [`allow-zero-rtt`](#fu-wu-duan-pei-zhi)．

客户端在握手完成前就向应用报告连接成功．服务器无法访问时，应用看到的是连接中断；此后的流会等待握手结果，直到恢复．首包数据只用于连接池中的第一条连接．已有其他连接时，需要新连接的流会等待握手，握手失败还能改用已有的连接．

### TCP Fast Open

`adtp-ftcp` 和 `adtp-ftcp-tls` 需要先完成 Fake-TCP 握手．两端都设置 `tfo: true` 时，`CLIENT_HELLO` 和首包数据直接放进 `SYN`．该选项默认关闭．`adtp-ftcp` 由 Calibox 自行实现，与内核的 `tcp_fastopen` 无关；`adtp-ftcp-tls` 的服务端使用内核的实现，见[下文](#adtp-ftcp-tls-de-tfo)．

以下为 `adtp-ftcp` 的 RTT 数：

| 首次访问，到收到目标的第一个回复 | 默认 | `tfo` |
| --- | :---: | :---: |
| UDP 数据报，或 1100 字节以内的 TLS `ClientHello` | 2 RTT | 1 RTT |
| 更大的 TLS `ClientHello` | 2 RTT | 2 RTT |
| 其他数据，例如 HTTP 明文请求和 SSH | 3 RTT | 2 RTT |

现在的浏览器默认使用后量子密钥交换，`ClientHello` 约为 1.5–1.8 KB，放不进一个 `SYN`，因此打开网站的 RTT 数不变．服务端能提前半个多 RTT 得知目标地址并开始连接．

工作方式与 RFC 7413 相同：

- 第一次连接时，客户端在 `SYN` 中索取 cookie，此次不携带数据．cookie 与客户端的 IP 绑定，由服务端用随机密钥计算，因此伪造源地址的人无法让服务端向他人发送数据．
- cookie 保存在内存中．服务端重启或客户端更换 IP 后，旧 cookie 失效，数据在 `SYN+ACK` 之后重发，同时取得新的 cookie．
- `SYN` 没有回应时，客户端在 250 毫秒内改发不带选项的 `SYN`．如果只有后者得到回应，说明路径可能丢弃这种报文，客户端在 1 分钟内不再尝试．连续失败时该时间逐次加倍，最长约 1 小时．设备的网络发生变化后重新尝试．
- `SYN` 最多等待 10 毫秒，以便带上应用的首包数据．

带数据的 `SYN` 在互联网上较少见，部分防火墙会丢弃或记录它．

#### `adtp-ftcp-tls` 的 `tfo`

服务端由内核发放 cookie 并接收带数据的 `SYN`，因此必须允许它，否则启动时打印警告，连接照常建立但不节省 RTT：

```bash
sysctl -w net.ipv4.tcp_fastopen=3
```

该设置对 IPv6 同样有效，只有服务端需要．

| 首次访问，到收到目标的第一个回复 | 默认 | `tfo` |
| --- | :---: | :---: |
| 无首包数据 | 3 RTT | 2 RTT |
| [`send-earlydata: true`](#shou-bao-shu-ju-0-rtt)，首包数据约 600 字节以内 | 2 RTT | 1 RTT |
| `send-earlydata: true`，首包数据更大 | 2 RTT | 2 RTT |

`ClientHello` 必须给数据留出空间，因此放进 `SYN` 时**只用 X25519，没有后量子密钥交换**．会话密钥仍混入 PSK，不知道 PSK 的人即使以后能破解 X25519 也无法解密．这样的 `ClientHello` 约 730 字节，与当前版本的 Chrome 不同，Chrome 也不会在 `SYN` 中携带数据．看重伪装时请保持 `tfo` 关闭．没有 cookie 的连接不受影响，仍使用完整的 `ClientHello`．

## 核心机制

### 双模式硬隔离（`cid & 1`）

FEC 模式（`cid & 1 == 0`）为默认模式．流数据按条带编码，丢失的包由新的修复包补齐，只有成片丢失时才重发原包，见[流的条带编码](#liu-de-tiao-dai-bian-ma)．`DATAGRAM` 由滑动窗口修复包保护，也不重传．确认帧为 `FEC_ACK`．该模式有自己的速率控制，不使用 `congestion` 中的算法．没有丢包时，流数据不发修复包，数据报只带少量．

重传模式（`cid & 1 == 1`）不分配 FEC 编解码内存，也没有 `T_fec_grace` 等待．该模式仅使用 `RETX_ACK` 与 RACK-TLP，可搭配 `bbr3`、`copa`、`brutal-guarded` 或 `brutal`．

### 流的条带编码

发送端把连续的流数据包编成一个条带，每条带约为半个往返时间的包数，在 64 到 255 之间．修复包是条带内所有包的随机线性组合，任何一个都能补上任意一个丢失的包．

- 接收端在 `FEC_ACK` 中报告每个条带已有多少有用的分片．发送端据此计算还缺多少，不需要知道丢的是哪些包．
- 要发多少修复包，由丢包率和二项分布算出．后面还有数据时按平均值发送，不足部分下一轮再补．没有更多数据时多发一些，使补不齐的概率低于 1%．
- 一个条带丢失超过 16 个包时，超出的部分重发原包．重建一个包要处理整个条带，成片重建会拖慢较慢的接收端．
- 数据暂停约八分之一个往返时间后，未满的条带提前结束并补发修复包．

### FEC 模式的速率控制

发送端测量实际送达的带宽，按带宽发送，并把在途数据限制在约两个往返时间以内．随机丢包不会降低速率．

1. 起速：每个往返时间速率约增至 2.8 倍，直到带宽不再增长或出现排队．往返时间超过 100 ms 时，发现排队先放慢到约 1.4 倍，排队一直不消退才结束起速，因为接收端短暂变慢看起来也像排队．出现排队后丢包明显变多则立即结束．
2. 稳定：按测得的带宽发送，每 2.5 秒短暂提高 25% 试探，只要多发的都能送达就继续提高，否则降低以排空队列．如果启动是因排队而结束，过 3 个往返时间就先试探一次：接收端短暂变慢看起来也像排队．
3. 如果提高速率后丢包变多，多出的部分视为拥塞，不用更多的包去补偿．最近 8 个往返时间样本都显示排队时降速．往返时间忽长忽短是抖动，不算排队．迟到的包也不算丢失．

### 接收窗口

窗口限制对端可以发送而尚未被读取的数据量．`perf.conn-window` 和 `perf.stream-window` 是起始值，读得快时会增大，单流最多到 32 MiB，整条连接最多到 64 MiB．起始值较小的档位上限也较小．

1. 连接可以增到 64 MiB 时，打开流的一端立即给它最多 16 MiB 窗口，并把连接窗口增到至少 32 MiB，长距离线路上的下载不必先等窗口增大．另一端在读到一部分数据后才给出同样的窗口，因为大多数请求很小．`sockets` 大于 1 时窗口从起始值逐步增大，因为发送方要先弄清每条路径的速率．
2. 未读的数据计入连接窗口．每个流最多得到其他流留下部分的一定份额，因此暂停读取的流（例如暂停的视频）不会占满窗口而让其他流停住．
3. 超过 2 秒没有新读取的流只按已到达而未读的数据计算，空闲的流不占份额．

### 数据报的编码与 SIMD

每个受保护的包在各自方向上有独立的序号，从 0 开始连续递增，放在加密部分内．修复包是一段连续序号的随机线性组合，并完整写明起始序号和长度，因此乱序、重复或修复包丢失都不会让窗口错位．发送修复包不清空窗口，相邻的修复包互相重叠，一个包补不齐的丢失可以由后面的包补上．窗口长度约为半个往返时间内发送的包数，在 8 到 64 之间．流量暂停时，短定时器会为末尾的包补发修复包，长期占比仍不超过设定的冗余率．

每条连接的发送数据报队列字节上限跟随 `perf.conn-window`（不低于 1 MiB，包数上限按每 256 字节一个包等比缩放，三档预设为 1 / 4 / 16 MiB 与 4096 / 16384 / 65536 个包）；连接建立后开始计时，等待超过 `max(500 ms, 2 × srtt)` 的数据报会被丢弃，握手期间只按字节和包数限制．超出上限时先丢弃最旧的数据报，保留新的．数据报优先于流数据发送；两边同时等待时，流数据保留约 1/8 的带宽份额．

热点算子 `mul_add_slice` 在启动时检测 CPU，支持 AVX2/SSE2/NEON 时通过函数指针选用对应的 SIMD 实现．

### `adtp-udp-obfs` 报文加扰

普通的 `adtp-udp` 报文带有明文的 ADTP 头，容易识别．`adtp-udp-obfs` 用 `obfs-password` 加扰整个报文，里面的 ADTP 和上层协议不变．

| 字段 | 长度 | 说明 |
| --- | :---: | --- |
| `salt` | `8B` | 每个报文随机生成 |
| `check` | `4B` | 加密前为全零，用来判断对方是否知道口令 |
| ADTP 报文 | 不变 | 与 `check` 一起用 AES-128-CTR 加密．密钥由口令派生，初始计数器块为 `salt` 加 8 个零字节 |

每个报文多 12B，可用的 MTU 相应减小．

- 报文中没有固定的字节，不知道口令就看不到 ADTP 头．
- 用随机数据或错误的口令探测端口时，报文被直接丢弃，服务端不回应．
- 如果有人录下真实的握手报文再重放，服务端仍可能回应．
- 报文大小、收发时间、端口和流量都不会隐藏．完全随机的 UDP 流本身也不常见，有的网络会因此限速或拦截．
- 加扰不能发现篡改，口令也由所有用户共用．需要加密时应设置 `cipher`，或使用自带加密的上层协议．

该格式与 Hysteria 2 的 Salamander 不兼容．Salamander 在一个报文内重复使用 32B 的密钥，内容相同的段落仍会显出规律．

### `adtp-udp-quic` 的伪装

该载体把 ADTP 报文放进 UDP，外形是 Chrome 访问网站的 QUIC v1 连接．内层的 ADTP 和代理协议不变．开场有两种形式：

- **完整握手**（默认）：每条连接都像第一次访问该网站．
- **恢复会话**：设置 [`send-earlydata`](#ke-hu-duan-pei-zhi) 为 `true` 后使用．到同一服务器的第一条连接仍是完整握手，此后 12 小时内的连接像浏览器一样恢复会话，并发送 0-RTT 数据．

| 顺序 | 方向 | 完整握手 | 恢复会话 |
| :---: | --- | --- | --- |
| 1 | 客户端 → 服务端 | Initial：ClientHello，其中藏有 ADTP `CLIENT_HELLO` | Initial：ClientHello；0-RTT：ADTP `CLIENT_HELLO` 和首包数据 |
| 2 | 服务端 → 客户端 | Initial：ServerHello；Handshake：证书大小的数据；1-RTT：ADTP `SERVER_HELLO` | Initial：ServerHello；Handshake；1-RTT：ADTP `SERVER_HELLO` |
| 3 | 客户端 → 服务端 | Initial：ACK；独立 Handshake 数据报：ACK、Finished | 同左 |
| 之后 | 双向 | 1-RTT：ADTP 报文 | 同左 |

| 开销 | 完整握手 | 恢复会话 |
| --- | :---: | :---: |
| 建立 ADTP 连接 | 1 RTT | 1 RTT |
| 首次访问，到收到目标的第一个回复 | 2 RTT | 1 RTT（[首包数据](#shou-bao-shu-ju-0-rtt)） |
| 每条路径的开场 | 约 8.5 KB | 约 5.6 KB |

往返次数与 `adtp-udp` 相同．完整握手的 ClientHello 占两个数据报，两个都到达后服务端才能回应；丢失任何一个都会等到约 200 毫秒后的重发．2 秒内仍无回应时，客户端在下次发送时换源端口重新开场．绑定失败时保留原套接字，下次发送再试．

- Initial 按 RFC 9001 加密，任何人都能解开并检查．ClientHello 的内容（含 `0xca34` trust anchors 扩展与恢复会话的 `0x3127` 初始 RTT 传输参数）、1250 字节的数据报以及 CRYPTO 帧的切分和乱序都与 Chrome 相同，与 Hysteria 2 客户端使用同一份代码．客户端设置 `fingerprint: cronet` 时，开场改由 libcronet 写出．
- 完整握手把 `CLIENT_HELLO` 加密后藏进 `X25519MLKEM768` 密钥．该密钥本来就是随机数，藏入数据后长度和分布都不变．
- Handshake 是随机字节，真实的 Handshake 在观察者看来也是如此；客户端的 Handshake ACK 与 Finished 分成独立数据报，长度按连接 ID 与所选密码套件计算．
- 数据报文前只加短头：上行 5–21 字节（1 字节加 4–20 字节服务端连接 ID），下行 1 字节．整个 UDP 载荷上行不超过 1250 字节，下行不超过所测网站的数据报大小（没有 `target` 时为 1250 字节）；用户设置了更小的 `mtu` 时保留更小值．测量结果变化后，下一批数据按新上限发送．单个数据报能发出但没有足够空间加修复信息时，照常发送，不加 FEC．ADTP 的明文头用 AES 掩码遮住，做法与 QUIC 的头保护相同．载荷由 ADTP 加密，不再重复加密，因此 `cipher` 不能为 `none`．
- `sockets`、端口跳跃和地址变化都可以使用．每个新套接字各自完成一次开场，地址变化或服务端重启后，服务端按连接 ID 路由，验证新的 ADTP 数据包后确认地址．密封的握手应答绑定开场 Initial 的连接 ID．

#### 主动探测

客户端第一个数据报中的连接 ID 由 PSK 生成，在他人看来是随机数．服务端凭它立即分辨自己的客户端，其他流量都算陌生人，包括 PSK 错误的客户端和重放的开场．

- 设置 [`target`](#fu-wu-duan-pei-zhi) 后，陌生人的数据报原样转给该网站，网站的回应也原样转回．探测者完成的是与真实网站的握手，看到的是它的证书．
- 设置 [`http-target`](#fu-wu-duan-pei-zhi) 后，服务端用自己的证书以 HTTP/3 回应陌生人，并把请求反向代理到指定的普通 HTTP 网站（两者互斥）．
- 两者都没有设置时，陌生人得不到任何回应．

设置 `target` 或 `http-target` 后，服务端还会以客户端的 `sni` 发起握手，每小时一次，记下 ServerHello 的形式、服务端连接 ID 长度（夹在 4–20 字节，未配置时为 8 字节）以及各数据报的数量和大小，并在自己的握手中照做．未配置时使用一个固定的常见形状．

转发有以下限制：最多同时 512 个陌生地址，每秒最多新增 256 个；闲置 60 秒后结束，地址未经验证时为 10 秒；地址未经验证时，回复不超过所收字节的 3 倍．`target` 不能指向监听端口自身．通向网站的套接字使用入站的 `routing-mark` 和 `interface-name`．网站在本机时不使用 `interface-name`，因为该接口不通向本机．自己的客户端从不经过该网站．

防重放有以下要求：

- 客户端与服务端的时钟相差不能超过 5 分钟，否则客户端会被当成陌生人．服务端日志会提示．
- 服务端重启后，拒绝重启之前生成的开场．客户端时钟偏慢时，要多等相应的时间才能连上．客户端时钟偏快时，它在重启前相应时间内生成的开场仍会通过．例如偏快 20 秒，重启前 20 秒内录下的开场可以再重放一次．重放者会收到外形正常的应答，但得不到证书，连接也无法使用．请让客户端时钟保持准确．
- 多台服务器共用同一个 PSK 时，一台上录下的开场可以在另一台上重放一次．请为每台服务器使用不同的 PSK．

#### 仍有的差别

- 如果 `sni` 指向的网站不在服务器的 IP 上，观察者查询 DNS 就能发现．`target` 应与 `sni` 是同一个网站．
- 所测网站的连接 ID 短于 4 字节时，服务端仍至少使用 4 字节．
- 重放客户端握手之后的数据报时，服务端不回应．真实网站可能回应无状态重置．
- 能拦下开场、不让它到达服务端的人可以从自己的地址首次使用它．对方会收到外形正常的应答，但不能得到证书，连接也不会建立．
- 所测网站的证书每小时只测一次，因此一小时内的握手大小不变．真实网站的 ECDSA 签名长度会有 1 到 2 字节的变化．证书链使应答超过约 7 KB 时，超出的部分不会发送．
- Initial 包号固定编码为 1 字节且不携带地址验证 token；恢复会话时 0-RTT 数据报紧跟 Initial 发出，没有浏览器内部的数毫秒间隔；`0xca34`（trust anchors）内容为固定快照，随 Chrome 版本演进时需更新代码．
- 重传时机、确认包与保活包长度（含 ADTP 内层头）、握手后没有固定的 HTTP/3 `SETTINGS` 短头小包，以及空闲与保活周期（按 ADTP 配置发保活、超时关闭，而非无请求时静默 30 秒关闭）仍与浏览器不同．
- 限速或封锁 QUIC 的网络会同样对待该载体．

### `adtp-ftcp-tls` 的伪装

`adtp-ftcp-tls` 让 Fake-TCP 连接在首包审查和主动探测看来是正常的 Chrome TLS 1.3 连接．服务端只支持 Linux 的 `ftcp-mode: raw`（`auto` 会自动选 `raw`，显式配置其他模式会报错）；客户端支持 Linux 的 `raw`、`driver`、`tun` 和 Windows 的 `driver`．`cipher` 不能为 `none`，客户端必填 [`sni`](#ke-hu-duan-pei-zhi) 和 `psk`，服务端必填 `psks` 且 [`target` 与 `http-target`](#fu-wu-duan-pei-zhi) 必须二选一，不支持 `allow-udp-fallback`．

#### 握手、探测与内核接管

1. **Chrome TLS 1.3 握手**：三次握手完成后，客户端用与 DirTLS 同一份 Chrome 指纹代码构造一条 TLS 1.3 `ClientHello` 记录．ADTP 的 `CLIENT_HELLO` 经 PSK 派生的密钥和 ChaCha20-Poly1305 加密后放入 GREASE ECH（`0xfe0d`）扩展负载，总长度和 ECH 负载长度（`144 / 176 / 208 / 240` 字节）都取自真实 Chrome 会出现的值；完整的 `ClientHello` 头与公钥扩展作为 AEAD 关联数据绑定．同时 `key_share` 中的 `X25519MLKEM768`（`0x11ec`）执行真正的混合后量子密钥交换，生成的 64 字节共享密钥与内层 ADTP 密钥一起混入会话密钥派生．握手段在客户端按对端通告的 MSS 固定切分，一旦丢段或乱序，重传严格复用原 TCP 序号与原字节．
2. **零字节损失的陌生连接转发**：服务端的内核 TCP 监听器完成三次握手后，先以 `MSG_PEEK` 检查首条记录而不消费接收缓冲区字节．凡非 TLS、迟迟收不齐握手、AEAD 标签不匹配、时钟偏差超出 `replay-window-ms` 或命中防重放缓存的连接，都从第 0 字节起交由服务端配置的 `target`（原样转发到该 TLS 1.3 网站）或 `http-target`（用自己的证书完成 TLS 握手并反向代理到普通 HTTP 网站；非 TLS 输入按明文 HTTP 处理），绝不由客户端的 `sni` 决定目标地址，且拒绝指向监听端口自身的循环．并发转发上限为 512 条，空闲超时 60 秒，最长存活 300 秒；满额时新陌生连接立即关闭，不会挂起或做昂贵密码学运算．
3. **目标站记录长度探测与缓存**：服务端定期按客户端的 `sni` 向 `target` 或 `http-target` 发起一次真实的 Chrome TLS 1.3 握手，实测 `ServerHello` 之后、等待客户端 `Finished` 之前服务端发出的 `0x17` 握手记录个数与各条长度，并缓存 15 分钟（探测失败时退避 30 秒）．在首次探测尚未完成或探测失败时，服务端不阻塞握手，回退为发送单条 `2048` 字节的 `0x17` 加密握手记录．
4. **内核到用户态 `raw` 接管**：认证通过后，服务端消费 `ClientHello`，按实测记录长度写回 `ServerHello`、`ChangeCipherSpec` 和包含 ADTP `SERVER_HELLO` 的 `0x17` 加密握手记录序列．此时已到达的首包数据立即交给 ADTP，最先的约 10 KB 应答也经内核发出，不等接管．待内核发送队列全部被对端确认（`TIOCOUTQ == 0`）后，服务端先挂载 `SO_ATTACH_FILTER` 冻结内核入站处理，排空在此期间已到达内核缓冲区的后续记录，再开启 `TCP_REPAIR` 读取精确的 `snd_nxt`/`rcv_nxt` 转入用户态收发，并在连接存续期间保留该修复态文件描述符，使内核不再发出 `RST` 或重传．客户端收到服务端航次后回送 `ChangeCipherSpec` 与 `Finished` 记录．

#### 数据面、关闭与无权限回落

- **单层记录封装**：稳态数据阶段满足“一个 ADTP 包 = 一条 TLS 1.3 `0x17` 记录 ≤ 一个 TCP 段”．5 字节记录头 `0x17 0x03 0x03 || u16 len` 取代 `adtp-ftcp` 的 2 字节长度头，多出的 3 字节计入 MTU，一条记录不会跨两个 TCP 段．载荷只由 ADTP 加密一次，前 6 字节明文 ADTP 基础头用包尾 16 字节认证标签经 `AES-128-ECB` 派生的掩码遮盖．首包数据（0-RTT）默认关闭；显式设 `send-earlydata: true` 时沿用相同的 `EarlyGate` 与防重放规则．
- **关闭外观**：连接关闭时，发送方先发一条 24 字节的加密 `close_notify` 告警记录（5 字节头加 19 字节密文），紧跟 `FIN|ACK`．
- **无权限退回 UDP**：缺少所需权限且 [`config.on-unprivileged.adtp-ftcp`](/docs/config/config/#config-on-unprivileged) 设为 `fallback-udp`（或 `fallback-tcp`）时，`adtp-ftcp-tls` 节点会自动改写为 `adtp-udp`（或 `tcp`）并移除 `sni`、`target`、`http-target` 等专有字段以保证正常启动，打印警告，并**失去 TLS 1.3 线上伪装**（服务端同时失去向 `target` 或 `http-target` 的伪装回应）．

#### 限制与适用场景

数据阶段的 Fake-TCP 为消除队头阻塞，丢包后不在外层 TCP 重传旧序号，而是在 ADTP 层通过前向纠错或流帧重传恢复，因此外层 TCP 字节流会留下**不回填的序号空洞**．只做首包审查、无状态包检查或主动探测的设备看到的是正常的 Chrome TLS 1.3 连接；但**会按序号重组整条 TCP 流、检查长连接序号空洞或 SACK 一致性的状态化设备能够看出异常**．在这类线路上请改用 [DirTLS](/docs/protocols/dirtls/)，或在客户端打开 `fill-holes`．

`fill-holes: true` 时，确认号停在空洞处并附带 SACK，发送方在大约一个往返之后用原来的序号和字节重发．两端在加密的握手内容里商定是否启用，从外面看不出来．仍有的差别：连接关闭时还没补上的空洞不再补；使用 `driver` 时窗口值固定；每个 TCP 段都从一条新的 TLS 记录开始．

### `adtp-ftcp` 的 `driver`：原地改写

用户态 UDP 套接字开启 `SO_NO_CHECK`（IPv6 为 `UDP_NO_CHECK6_TX`/`RX`），并在载荷前写入 12B 控制头（`"MM"` + TCP 头长度 + `flags` + `seq` + `ack_seq`）．由于 `8B udphdr + 12B mimic_hdr == 20B tcphdr`，`tc/egress` 与 `xdp`/`tc/ingress` 可以原地完成 UDP 与 Fake-TCP 的互相转换，无需调用 `bpf_skb_adjust_room`．网卡必须有以太网头，在 TUN、WireGuard 和 PPP 网卡上无法启动，请改用 `raw`．在 Linux 上强制使用 `IP_PMTUDISC_PROBE`（`DF=1`），防止 IP 分片绕过 XDP．

服务端可以设置 `transport.config.allow-udp-fallback: true`（默认为 `false`），在同一 UDP 端口上兼收原生 `adtp-udp` 报文并直接回复．客户端没有特权时的行为由 [`config.on-unprivileged`](/docs/config/config/#config-on-unprivileged) 决定，可选值为 `error`、`fallback-udp`、`fallback-tcp` 和 `disable`，均支持可选的回落端口公式．

### `adtp-ftcp` 的 `tun`：隔离 NAT

该载体通过 `tun-rs` 创建专用的 `/30` 点对点网卡，默认地址为 `100.127.x.1/30`．主机地址 `.1` 分配给内核 TUN，相邻的 `.2` 供用户态 Fake-TCP 栈使用．IPv6 的做法相同，使用随机的 `/126` 唯一本地地址和单独的 `ip6` 规则表．运行期间会开启对应地址族的转发，并把 `accept_ra` 为 `1` 的接口改为 `2`，以保留来自路由通告的 IPv6 默认路由．这些设置在退出时恢复．

NAT 规则由 Rust 代码经 `NETLINK_NETFILTER` 直接下发：服务端使用 `DNAT`，客户端使用 `MASQUERADE`，缺失相应内核模块时自动回退到 `SNAT`．同时设置 `nf_conntrack_tcp_be_liberal = 1`，防止乱序严重的数据包被判为 `INVALID`．

### `adtp-ftcp` 的 `raw`：原始套接字

该载体在用户态收发完整的 TCP 报文，不加载 eBPF 程序，也不创建网卡或修改 sysctl．

- 发送使用自带 IP 头的原始套接字，设置 `DF=1`．接收使用原始套接字和按端口过滤的 BPF 程序，并批量收发．
- 本地端口由一个不监听的 TCP 套接字占用，防止被其他程序使用．
- 内核没有对应的 TCP 连接，会对收到的报文回复 `RST`．一条 `nf_tables` 规则只丢弃从该端口发出的 `RST`，客户端还限定对端地址．现有的防火墙规则不受影响．
- 收到的报文先经过主机的防火墙，因此服务端的 `INPUT` 规则必须放行该 TCP 端口．
- 只有序号与预期完全一致的 `RST` 才会断开连接．序号仅落在窗口内时回复 challenge ACK，其他情况直接忽略．

设置 `interface-name` 时，收发都绑定到该网卡．

### Windows 驱动

Windows 不允许程序自行发送 TCP 报文，因此只支持 `ftcp-mode: driver`，并且需要管理员权限．calibox 在 `calibox-core.exe` 所在的目录中查找驱动，不查找其他目录：

| 顺序 | 文件 | 做法 | 签名 |
| --- | --- | --- | --- |
| 1 | `WinDivert.dll` 和 `WinDivert64.sys` | calibox 直接收发 TCP 报文，在 Windows 处理之前取走对端的报文 | 已签名．Windows 的发布包自带，也可以从 [WinDivert](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) 2.2.2-A 的 `x64` 目录中取得 |
| 2 | `ftcp-win.sys` | 收发 UDP，由驱动改写成 TCP 报文，与 Linux 的 `driver` 相同 | 没有微软签名，只能在[测试模式](https://learn.microsoft.com/windows-hardware/drivers/install/the-testsigning-boot-configuration-option)下加载．从 [`tools/kernel/windows`](https://github.com/jadrens/calibox-core/tree/main/tools/kernel/windows) 编译 |

WinDivert 不存在或无法使用时，才会尝试 `ftcp-win.sys`．

- 加载前会核对文件的 SHA-256，只加载 calibox 编译时已知的版本，核对后到加载完成前文件不能被替换．WinDivert 必须是 2.2.2-A 的原文件．自行编译 `ftcp-win.sys` 后，需要更新哈希并重新编译 calibox，见 `tools/kernel/windows/README.md`．
- `calibox-core.exe` 所在的目录应只允许管理员写入，否则其他程序可以替换 `calibox-core.exe` 本身．
- 驱动在首次使用时自动加载，不需要手动安装．calibox 退出后它仍留在内存中，但不再处理报文．要删除或更新文件，先运行 `sc stop WinDivert` 或 `sc stop CaliboxFtcp`．
- 使用 `ftcp-win.sys` 的服务端要在 Windows 防火墙中放行同号的 UDP 端口．使用 WinDivert 时不经过 Windows 防火墙，无需放行．
- 杀毒软件和游戏的反作弊程序可能会拦截 WinDivert．

三种方式在线路上的格式相同，两端不必一致．`raw` 与 `tun`、`driver` 之间的互通都经过双向测试．

### 启动档位、热启动与单端覆盖

启动策略只在发送端本地生效，不参与协议协商．客户端的配置控制上传，服务端的配置控制下载．

- `startup` 有四档：`conservative`、`normal`（默认）、`aggressive` 和 `insane`．在纯重传模式下，档位决定初始 `cwnd`、初始 `pacing`、ACK 增长斜率和发送热启动上限．在 FEC 模式下，档位只决定首批发送的数据量，见[配置](#pei-zhi)．
- FEC 模式会记住到同一服务器的带宽，新连接确认往返时间相符后，从它的一半开始．
- 在纯重传模式下，`congestion.warm-start: true` 根据本端的发送历史热启动，`congestion.rx-warm-start: true` 根据反向的接收历史给出保守提示．两者默认开启．
- `congestion.ml-startup` 默认为 `false`，仅适用于 `auto`/`bbr3`．
- `startup-overrides` 可单独覆盖 14 项参数，其中 2 项通用，12 项仅用于纯重传．省略的项沿用所选的 `startup` 档位．使用时要求算法为 `auto`/`bbr3` 且 `ml-startup: false`，不能与 `ml-startup` 同时启用．
- `max-rate-bps` 给发送速率设上限，两种模式都适用，由同一节点的所有连接共用．默认不限制．

纯重传模式在起速阶段出现丢包时，发送端看两件事：有没有排队，以及送达速率是否还跟着发送速率增长．两者都正常时按线路自身的随机丢包处理，继续加速并补发．出现排队或送达速率不再增长时才减速．

起速之后，`bbr3` 会定期略微降速．降速期间仍然存在的丢包属于线路本身，发送端按这一比例补足速率，不会因此逐轮降速．

完整参数与校验约束见[配置](#pei-zhi)．

数据报的冗余由 `dial`、丢包率和发送间隔算出：几个数据报共用一个修复包，丢包越多，共用的越少，补得越快．仍补不齐的占比在 `dial: 0` 时约为 1%，`dial` 每减少 25 降为十分之一，每增加 25 增至十倍，最高 50%．流数据末尾的修复包也按这个占比计算．没有丢包时也会发少量修复包，约四分之一个 RTT 一个，使第一次丢包不必等待重发，修复包最多为数据报的 2 倍．出现排队又有丢包时，发送端会短暂地几乎停发修复包：丢包随之减少，说明是修复包挤满了链路，此后只在不造成排队的范围内逐步增加；丢包不变，说明是线路本身在丢，恢复原来的冗余．突发丢包或尾部丢包超出修复能力时，接收端通过 `FEC_FEEDBACK`（`0x0E`）报告缺口，由发送端补发．

### 多套接字与端口跳跃（可选）

客户端可按需设置 `sockets`（`1–8`，默认 `1`）与 `hop-interval-sec`（`0` 关闭，或 `5–3600` 秒；配合可选的 `hop-ports` 切换目的端口），服务端通过 `max-paths`（`1–8`，默认 `8`）控制上限．该能力同时适用于 `adtp-udp`、`adtp-udp-obfs`、`adtp-udp-quic` 与 `adtp-ftcp`：

- **默认零开销**：当 `sockets: 1` 且 `hop-interval-sec: 0` 时不发送额外能力字节，也不启动后台任务，保持单路径与现有 NAT 迁移行为．
- **先建后切（Fake-TCP 零丢包）**：新增或轮换路径在后台绑定独立本地套接字，完成 Fake-TCP 三次握手与加密 `PathChallenge`/`PathResponse` 双向验证（服务端校验前执行 3× 防放大限额）后才开始传数据．被替换的旧五元组再接收 6 秒，在途报文不丢．
- **每条路径独立**：各路径有自己的包号、ACK、RTT、丢包检测、拥塞控制、pacer、FEC 与 MTU，流由所有路径共用．各五元组走不同路由时，吞吐接近各路由之和．路径号放在包号的高 3 位，不增加字节．
- **快路径优先**：较慢的路径只在积压数据多到快路径来不及发送时才参与，交互流量留在最快的路径上．
- **共享瓶颈时只用一条**：几条路径经过同一个瓶颈队列时，只留一条传数据，其余待命并定期复测，占用的带宽与单条连接相近．识别需要持续传输几秒，在此之前会多占一些．
- **断路切换**：一条路径超过一个 PTO 没有回应时停发数据并发一个 PING，仍无回应就把未确认的数据改走其他路径，客户端随后为它换一个新的五元组．

所有五元组都走同一条路由时，多套接字不会更快．各路由分开限速，或按五元组限速时，才值得打开．如果共享瓶颈的缓冲很小，FEC 模式下开四个套接字可能比单条连接多占带宽，重发更多，少数情况下会停顿几秒，建议先用两个．

## 配置

ADTP 不是独立的入站或出站类型，而是 `ss`、`ss2022` 和 `vless` 的一种 `transport`，参数写在 `transport.config` 中．

### 服务端配置

```yaml typical adtp-udp
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-udp-server-typical -->
```

```yaml full adtp-udp
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-udp-server -->
```

```yaml typical adtp-udp-obfs
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-server-typical -->
```

```yaml full adtp-udp-obfs
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-server -->
```

```yaml typical adtp-udp-quic
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-server-typical -->
```

```yaml full adtp-udp-quic
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-server -->
```

```yaml typical adtp-ftcp
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-ftcp-server-typical -->
```

```yaml full adtp-ftcp
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-ftcp-server -->
```

```yaml typical adtp-ftcp-tls
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tls-server-typical -->
```

```yaml full adtp-ftcp-tls
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tls-server -->
```

**`transport.type`**: `string`

<!-- quote: adtp/types -->

<!-- quote: adtp/fields-common -->

<!-- quote: adtp/fields-server -->

<!-- quote: adtp/fields-obfs -->

<!-- quote: adtp/fields-target -->

<!-- quote: adtp/fields-ftcp -->

<!-- quote: adtp/fields-driver -->

<!-- quote: adtp/fields-udp-fallback -->

<!-- quote: adtp/fields-tun -->

### 客户端配置

```yaml typical adtp-udp
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-udp-client-typical -->
```

```yaml full adtp-udp
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-udp-client -->
```

```yaml typical adtp-udp-obfs
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-client-typical -->
```

```yaml full adtp-udp-obfs
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-client -->
```

```yaml typical adtp-udp-quic
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-client-typical -->
```

```yaml full adtp-udp-quic
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-client -->
```

```yaml typical adtp-ftcp
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-ftcp-client-typical -->
```

```yaml full adtp-ftcp
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-ftcp-client -->
```

```yaml typical adtp-ftcp-tls
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tls-client-typical -->
```

```yaml full adtp-ftcp-tls
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tls-client -->
```

ADTP 出站不支持 `dialer-proxy` 和 `allowed-dialer-group`．

<!-- quote: adtp/fields-common -->

<!-- quote: adtp/fields-client -->

<!-- quote: adtp/fields-obfs -->

<!-- quote: adtp/fields-sni -->

<!-- quote: adtp/fields-ftcp -->

<!-- quote: adtp/fields-driver -->

<!-- quote: adtp/fields-tun -->

<!-- quote: adtp/unprivileged -->
