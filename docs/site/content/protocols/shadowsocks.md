---
title: Shadowsocks
sidebar_position: 4
---

# Shadowsocks

## 协议定义

`calibox-ss` 实现进程内 Shadowsocks（`ss`，SIP004）与 Shadowsocks-2022（`ss2022`，SIP022）代理协议，提供标准 AEAD 互通套件、面向无硬件 AES 加速设备的低 CPU 扩展套件，以及统一的 `transport` 插件与 ADTP 多流传输抽象。

## 报文与封装结构

![Shadowsocks SS2022 chacha8-lite 帧格式](/diagrams/ss-wire.svg)

### 标准 SIP004（`ss`）

每条 TCP 连接以随机 `Salt` 起始，后续每个分块由 `AEAD(Len 2B) + Tag(16B) + AEAD(Payload <= 16383B) + Tag(16B)` 组成；首个分块携带 `ATYP + Addr + Port`。

### 标准 SIP022（`ss2022`）

- **TCP**：`Salt(16/32B)` → `FixedHeader`（`Type 1B | Timestamp 8B | VarHdrLen 2B` + 16B Tag）→ `VarHeader`（`ATYP + Addr + Port + 随机填充` + 16B Tag）→ `AEAD Chunks`（单块上限 `65535B`）。
- **UDP**：每包携带 `SessionID(8B) + PacketID(8B)` + AEAD 密文（含 `Type`、`Timestamp`、`Padding`、目标地址与载荷）。
- 密钥由主密钥经 BLAKE3 派生，要求双端 UTC 时钟偏差 `< 30s`。

### 低 CPU 扩展套件（仅 Calibox 互通）

面向无 AES-NI / ARMv8-Crypto / AVX2 的单核云主机与软路由，**不兼容任何第三方客户端/服务端**：

| 套件 | 帧与密码学机制 |
| --- | --- |
| `none` / `plain`（`ss`） | 零加密裸地址帧直通（配合 `adtp-*` PSK 或传输层加密） |
| `chacha8-lite`（`ss`） | 单连续 ChaCha8 密钥流 + 8B SipHash-1-3 MAC，每块总开销仅 `10B`（上限 `16383B`） |
| `chacha8-ietf-poly1305` / `chacha12-ietf-poly1305` | SIP004 分帧 + 8/12 轮 ChaCha + Poly1305 |
| `2022-blake3-none` | 完整 SIP022 加密防重放头 + 数据面零加密直通（`65535B` 分块） |
| `2022-blake3-chacha8-lite` | 完整 SIP022 加密防重放头 + 连续 ChaCha8 密钥流 + SipHash-1-3 MAC |
| `2022-blake3-chacha{8,12}-poly1305` | SIP022 分帧：TCP 用 ChaCha{8,12}-IETF-Poly1305，UDP 用 XChaCha{8,12}-Poly1305 |

## 握手与连接生命周期

![Shadowsocks 统一 transport 与 UoT](/diagrams/ss-transport-uot.svg)

1. **传输层建立**：按 `transport.type` 建立原生 TCP、内置 `simple-obfs`（HTTP/TLS）、内置 `v2ray-plugin`（WS/WSS）、外部 `SIP003` 子进程，或 `adtp-*` 多路复用流。
2. **TCP 转发**：支持服务端先发数据与半关闭；启用 `enable-tfo` 时在 Linux/Android 设置 `TCP_FASTOPEN` / `TCP_FASTOPEN_CONNECT`。
3. **UDP 与 UoT v1/v2**：
   - `transport.type: tcp` 且未启用 UoT 时使用原生 UDP 套接字。
   - UoT v1（魔术地址 `sp.udp-over-tcp.arpa:0`）与 v2（`sp.v2.udp-over-tcp.arpa:0`，含 `is_connect` 标志与长度前缀数据报）将 UDP 复用在 TCP / 插件通道内。
   - 使用 `adtp-*` 传输且 `enable-udp: true` 时自动启用 **UoT v2**。

## 核心机制

### 防重放窗口

SS2022 校验握手时间戳（`±30s`），并对每个发送端会话维护 **`128` 包号滑动窗口**，允许乱序到达并丢弃重复包。

### 运行期资源边界

| 限制项 | 默认值 |
| --- | --- |
| 入站最大并发 TCP 连接 | `1024` |
| 入站最大并发 UDP 会话 | `512`（每会话排队 `8` 包，满时丢新包） |
| 密文 UDP 数据报上限 | `65507B` |
| 握手 / 建连 / UDP 发送 / 单次交换超时 | `10s` |
| 空闲回收 | TCP `600s` / UDP `120s` |

### 互通边界

- 标准套件（`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`、`2022-blake3-{aes-128-gcm,aes-256-gcm,chacha20-poly1305}`）已通过 `shadowsocks-rust` 1.24.0 互通验证。
- 外部 `tcp-plug-sip003` 不支持 `interface-name`、`bind-address` 与 `dialer-proxy`。

完整 YAML 配置参数见 [配置概览](/docs/config/overview/) 与 [inbounds](/docs/config/inbounds/) / [outbounds](/docs/config/outbounds/)。
