---
title: Hysteria 2
sidebar_position: 3
section: proxy
level: L4UT
---

# Hysteria 2

Hysteria 2 是基于 QUIC 的抗丢包代理协议，通常用于优化丢包高、质量差的线路．两端都设置带宽后，它使用 [Brutal 拥塞控制](#brutal-yong-se-kong-zhi-yu-diu-bao-bu-chang)，按设定的速率发送，不会像传统算法那样一遇到丢包就大幅降速．

它的流量全部经 UDP 传输，而中国大陆的网络对 UDP 的 QoS 较为严重，常常表现为间歇性断联．此外，持续的大流量 UDP 有时会被服务器商误判为 DDoS 攻击，触发风控，导致服务器被限速或暂时断网．因此它常被当作备用协议，与基于 TCP 的协议搭配使用．

## 协议定义

Hysteria 2（`calibox-hy2`）是基于 QUIC / HTTP/3（`xray-quinn`、`xray-h3`、`shaped-rustls`）的代理协议，全部业务流量由 UDP 承载．控制与认证使用标准的 HTTP/3 `POST /auth` 请求．未认证的请求由 `masque` 伪装处理器应答，因此从外部看是一个普通的 HTTP/3 站点．

## 报文与封装结构

![Hysteria 2 封装结构与混淆层](/diagrams/hy2-wire.svg)

协议封装自外向内为：

- 外层 UDP 与端口跳跃．可以使用单个端口或端口集合．客户端按 `hop-interval` 切换目标端口，服务端的 `hop-ports` 最多展开为 `256` 个套接字．
- Salamander 混淆层，可选．每个 UDP 包的格式为 `8B 随机盐 + (载荷 XOR BLAKE2b-256(password || salt))`．启用后端口不再符合 HTTP/3 特征，QUIC `udp-mtu` 的上限减少 8B，并强制关闭 UDP GSO．
- 包头，可选．在每个包前面加上 SRTP、微信视频通话、DTLS、µTP 或 WireGuard 的包头．接收端只去掉它，不检查内容．可以单独使用，也可以加在 Salamander 外面．上限按包头长度再减少 4B 或 13B．
- QUIC v1 / TLS 1.3，ALPN 为 `h3`．客户端默认模拟 Chrome 的传输参数（Chrome Parrot）．支持 mTLS、自定义 CA、叶证书 SHA-256 钉扎与标准 `ECHConfigList`．
- HTTP/3 业务复用，分为以下三类：
  - TCP：认证通过后，在 QUIC 双向流上发送首帧，类型为 `0x401`，后接 VarInt 编码的地址、端口和 Padding．
  - UDP：使用无队头阻塞的 QUIC `DATAGRAM` 帧，以 `SessionID + PacketID` 分片与重组．支持 Fullcone，回包保留真实来源．
  - 未认证请求：交由 `masque` 伪装处理，可选 `404`、`string`、`file` 和 `proxy`．其中 `proxy` 反向代理至 HTTP/1.1 或 Unix 套接字源站．

## 握手与连接生命周期

![Hysteria 2 生命周期与 Brutal 协商](/diagrams/hy2-cc-lifecycle.svg)

1. 建立连接．认证之前，连接使用标准 BBR 发送控制器完成 QUIC / TLS 1.3 握手．
2. 认证与带宽交换．客户端发送 `POST /auth`，携带 `Hysteria-Auth` 与接收上限 `Hysteria-CC-RX`．服务端验证通过后返回状态码 `233`、`Hysteria-CC-RX` 与 `Hysteria-UDP`．
3. 0-RTT 早期数据，可选．客户端持有会话票据时，认证请求、`0x401` TCP 请求帧与首包业务数据随 `ClientHello` 一同发出．服务端暂存早于流 `0` 到达的 `0x401` 流，每个连接最多 `64` 条．若早期数据被拒绝，客户端在完整握手后重新认证，并重发一次不超过 `64 KiB` 的流数据．
4. 清理未认证连接．未认证的连接若 `10s` 内没有在途请求，则被关闭．同一 QUIC 连接最多并行处理 `32` 个伪装请求．

## 核心机制

### Brutal 拥塞控制与丢包补偿

比特率按 SI 1000 进制换算（`1 Mbps = 125000 B/s`，1024 进制用 `kibps` / `mibps` / `gibps`），下限为 `65536 B/s`（约 `525 kbps`）．

- `brutal`：发送速率取 `min(本端 up, 对端通告 down)`．任一值缺失，或对端通告 `auto`/`0` 时，该方向回落到标准 BBR．
- `force-brutal`：忽略对端的下行通告，始终按本端 `up` 发送．
- 丢包补偿：默认开启．统计最近 5 个 1 秒桶的丢包（要求 `>= 50` 样本），最多将发送速率提高到 `2.5` 倍，对应 `60%` 的丢包．
- 发送窗口：取 `max(2 × BDP, 4 ms 发包量, 4 × MTU)`．

### Chrome Parrot 模拟

客户端默认通告 Chrome 的 QUIC 传输参数：单流 `6 MiB`、连接 `15 MiB`、空闲 `30s`、双向流 `100`、单向流 `103`、Initial `1250B`、初始 CID `8B`．满足以下任一条件时自动关闭：

- 设置了 `send-earlydata: true`．
- 配置了 `ech-config`．
- 设置了 `disable-chrome-parrot: true`．

### Fullcone UDP 与票据语义

出站通过 `Datagram::reply_peer()` 保留真实来源地址．同一本地端点发往数字 IP 的流共享一个 HY2 `session`，每个域名目标则使用独立的会话．服务端 TLS 使用无状态的内存 `Ticketer`，会话票据不会跨进程持久化．

完整 YAML 参数见 [配置概览](/docs/config/overview/) 与 [inbounds](/docs/config/inbounds/) / [outbounds](/docs/config/outbounds/)．
