---
title: Shadowsocks
sidebar_position: 4
section: proxy
level: L4UT
---

# Shadowsocks

Shadowsocks 是一种轻量的加密代理协议．它的流量从第一个字节起就像随机数据，没有任何常见协议的特征，这一点反而容易被识别和封锁，因此现在已经不能直接用来过墙．

它配置简单、性能优秀，常被用作流量转发的中间协议，例如连接中转服务器和落地服务器．

## `ss` 与 `ss2022` 的区别

`ss` 是原协议，`ss2022` 是 2022 年重新设计的版本，两者互不兼容．

| | `ss`（SIP004） | `ss2022`（SIP022） |
| --- | --- | --- |
| 密码 | 任意字符串 | 固定长度的随机密钥，用 Base64 编码 |
| 会话密钥派生 | HKDF-SHA1 | BLAKE3 |
| 防重放 | 协议没有强制要求，由各实现自行记录用过的 `Salt` | 协议强制要求，校验时间戳和 `Salt`，UDP 校验包号 |
| 时钟 | 无要求 | 两端相差须小于 `30s` |
| TCP 分块上限 | `16383B` | `65535B` |
| UDP | 每个包独立加密，没有会话 | 有会话 ID 和包号 |
| 兼容性 | 几乎所有客户端都支持 | 需要较新的客户端 |

两端都支持时，优先使用 `ss2022`．需要兼容旧客户端，或无法保证两端时钟准确时，使用 `ss`．`ss2022` 改进的是安全性，流量同样像随机数据，也不能直接用来过墙．

## 协议定义

`calibox-ss` 在进程内实现 Shadowsocks（`ss`，SIP004）与 Shadowsocks-2022（`ss2022`，SIP022）代理协议．除可与其他实现互通的标准 AEAD 套件外，它还为没有硬件 AES 加速的设备提供低 CPU 开销的扩展套件．插件和 ADTP 多流传输都通过 `transport` 配置．

## 报文与封装结构

![Shadowsocks SS2022 chacha8-lite 帧格式](/diagrams/ss-wire.svg)

### 标准 SIP004（`ss`）

每条 TCP 连接以随机 `Salt` 开头，后续每个分块由 `AEAD(Len 2B) + Tag(16B) + AEAD(Payload <= 16383B) + Tag(16B)` 组成．首个分块携带 `ATYP + Addr + Port`．

### 标准 SIP022（`ss2022`）

- TCP 数据依次为 `Salt(16/32B)`、`FixedHeader`、`VarHeader` 和 `AEAD Chunks`．`FixedHeader` 包含 `Type 1B | Timestamp 8B | VarHdrLen 2B` 与 16B Tag．`VarHeader` 包含 `ATYP + Addr + Port + 随机填充` 与 16B Tag．单个 AEAD 分块的上限为 `65535B`．
- UDP 的每个包携带 `SessionID(8B) + PacketID(8B)` 与 AEAD 密文．密文包含 `Type`、`Timestamp`、`Padding`、目标地址与载荷．
- 会话密钥由主密钥经 BLAKE3 派生．双端的 UTC 时钟偏差须 `< 30s`．

### 低 CPU 扩展套件（仅 Calibox 互通）

以下套件用于没有 AES-NI / ARMv8-Crypto / AVX2 的单核云主机与软路由，不兼容任何第三方客户端或服务端：

| 套件 | 帧与密码学机制 |
| --- | --- |
| `none` / `plain`（`ss`） | 裸地址帧直通，不加密（配合 `adtp-*` PSK 或传输层加密使用） |
| `chacha8-lite`（`ss`） | 单条连续 ChaCha8 密钥流 + 8B SipHash-1-3 MAC，每块总开销为 `10B`（上限 `16383B`） |
| `chacha8-ietf-poly1305` / `chacha12-ietf-poly1305` | SIP004 分帧 + 8/12 轮 ChaCha + Poly1305 |
| `2022-blake3-none` | 完整的 SIP022 加密防重放头 + 不加密的数据面（`65535B` 分块） |
| `2022-blake3-chacha8-lite` | 完整的 SIP022 加密防重放头 + 连续 ChaCha8 密钥流 + SipHash-1-3 MAC |
| `2022-blake3-chacha{8,12}-poly1305` | SIP022 分帧：TCP 用 ChaCha{8,12}-IETF-Poly1305，UDP 用 XChaCha{8,12}-Poly1305 |

## 握手与连接生命周期

![Shadowsocks 统一 transport 与 UoT](/diagrams/ss-transport-uot.svg)

1. 建立传输层．按 `transport.type` 建立原生 TCP、内置 `simple-obfs`（HTTP/TLS）、内置 `v2ray-plugin`（WS/WSS）、外部 `SIP003` 子进程或 `adtp-*` 多路复用流．
2. 转发 TCP．支持服务端先发数据与半关闭．启用 `transport.config.tfo` 时，在 Linux/Android 上设置 `TCP_FASTOPEN` / `TCP_FASTOPEN_CONNECT`；设置顶层 `tcp-congestion` 时，为对外 TCP 套接字（`tcp`、`tcp-plug-obfs`、`ws-plug-v2ray`，含 UoT）按连接选择拥塞控制．
3. 转发 UDP，按配置使用原生 UDP 或 UoT v1/v2：
   - `transport.type: tcp` 且未启用 UoT 时，使用原生 UDP 套接字．
   - UoT 在 TCP 或插件通道内复用 UDP．v1 的魔术地址为 `sp.udp-over-tcp.arpa:0`．v2 的魔术地址为 `sp.v2.udp-over-tcp.arpa:0`，含 `is_connect` 标志与带长度前缀的数据报．
   - 使用 `adtp-*` 传输且 `allow-udp: true` 时，默认直接走带自动 MTU 分片的原生 ADTP Datagram；显式设置 `udp-over-tcp: true` 时使用 ADTP 流内的 UoT．

## 核心机制

### 防重放窗口

SS2022 校验握手时间戳（`±30s`），并为每个发送端会话维护大小为 `128` 个包号的滑动窗口．窗口允许乱序到达，重复的包会被丢弃．

### 运行期资源边界

| 限制项 | 默认值 |
| --- | --- |
| 入站最大并发 TCP 连接 | `1024` |
| 入站最大并发 UDP 会话 | `512`（每会话排队 `256` 包，UoT 为 `8` 包，队列满时丢弃新包） |
| 密文 UDP 数据报上限 | `65507B` |
| 握手 / 建连 / UDP 发送 / 单次交换超时 | `10s` |
| 空闲回收 | TCP `600s` / UDP `120s` |

### 逐连接 TCP 拥塞控制

入站与出站均可在节点顶层配置 `tcp-congestion`，只作用于当前对外 TCP 连接的套接字（`tcp`、`tcp-plug-obfs`、`ws-plug-v2ray`，含 UoT），不修改全局 `sysctl`，也不影响原生 UDP．省略该字段时保留系统默认值．字段写法与 `direct` 出站一致，支持四档 eBPF / 内核 BBR（含按节点名隔离的热启动与 `bbr-overrides`）及固定速率 Brutal；完整参数见 [Shadowsocks 入站](/docs/config/inbounds/shadowsocks/#tcp-congestion) 与 [Shadowsocks 出站](/docs/config/outbounds/shadowsocks/#tcp-congestion)．外部 `tcp-plug-sip003` 与本机仅走回环连接，`adtp-*` 不使用普通内核 TCP 套接字，与 `tcp-congestion` 同时出现时会直接报错．

### 互通边界

- 标准套件 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305` 和 `2022-blake3-{aes-128-gcm,aes-256-gcm,chacha20-poly1305}` 已通过与 `shadowsocks-rust` 1.24.0 的互通验证．
- 外部 `tcp-plug-sip003` 不支持 `interface-name`、`bind-address`、`routing-mark`、`dialer-proxy` 与 `tcp-congestion`．

完整 YAML 参数见 [配置概览](/docs/config/overview/) 与 [inbounds](/docs/config/inbounds/) / [outbounds](/docs/config/outbounds/)．
