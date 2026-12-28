---
title: VLESS
sidebar_position: 2
section: proxy
level: L4UT
description: 请求和应答的格式、内层加密和 UDP 复用．
---

# VLESS

VLESS 是轻量的无状态代理协议．它只用 UUID 识别用户，并告诉服务端要连接的目标，自身不加密，也不做伪装，这些由外层的 `transport` 负责．

协议没有额外的握手往返，也不校验时间，因此不要求两端时钟一致．它与 Xray 的 VLESS 互通．

> 注意：不要在不可信的网络上直接使用裸 `tcp` 传输的 VLESS．UUID 和目标地址都是明文，应选择带加密的传输，或启用[内层加密](#nei-ceng-jia-mi)．

## 报文格式

![VLESS 请求和应答的格式](/diagrams/vless-wire.svg)

客户端在连接开头发送一次请求，后面直接是业务数据．服务端应答一次，后面是目标返回的数据．

附加区是 Protobuf，字段 1 为 `Flow`，字段 2 为 `Seed`．没有附加区时长度为 `0`，合法的未知字段会被跳过．

UUID 未知或请求无效时，服务端转到匹配的 `fallbacks`，没有设置时断开连接．

## 传输方式

由 `transport.type` 选择，两端必须一致：

| `type` | 加密 | 说明 |
| --- | --- | --- |
| `tcp` | 无 | 裸 TCP，省略 `transport` 时的默认值 |
| `tls` | TLS | 需要自己的证书 |
| `reality` | TLS 1.3 | 借用真实网站的握手，见 [REALITY / Vision / DirTLS](/docs/protocols/dirtls/)．DirTLS 也在这里打开，见[启用 DirTLS](/docs/protocols/dirtls/#qi-yong-dirtls) |
| `ws` / `wss` | 无 / TLS | WebSocket |
| `xhttp` | 可选 TLS | 用普通 HTTP 请求承载 |
| `adtp-*` | 可选 | 用于丢包高的线路，见 [ADTP](/docs/protocols/adtp/) |

## 内层加密

[`encryption`](/docs/config/outbounds/vless/#encryption) 在 VLESS 内部增加一层抗量子加密，适用于全部传输方式．格式为 `mlkem768x25519plus.<native|xorpub|random>`，支持 X25519 与 FIPS 203 ML-KEM-768 级联密钥．

启用后不再使用 DirTLS 的连接拼接和内核 `splice(2)`．

## UDP 与 XUDP

UDP 默认通过 XUDP 传输，它使用 Mux 命令，在一条连接中承载多个目标的数据包．由 [`xudp-reuse-mode`](/docs/config/outbounds/vless/#xudp-reuse-mode) 选择复用方式：

- `source` 为默认模式．入站、用户和源地址都相同的 IP 目标与首个活跃域名目标共用一条带 8B `GlobalID` 的隧道．并发出现第二个域名目标时，为其单独新建隧道，避免回包归属冲突．
- `multi-session` 是基于 16-bit `SessionID` 的多会话池，不同域名或源端口可以复用同一条底层隧道．关闭会话时发送 `End` 帧以释放槽位．

完整 YAML 参数见 [VLESS 入站](/docs/config/inbounds/vless/)和 [VLESS 出站](/docs/config/outbounds/vless/)．
