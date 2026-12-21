---
title: Hysteria 2
sidebar_position: 3
---

# Hysteria 2

## 协议定义

Hysteria 2（`calibox-hy2`）是基于 QUIC / HTTP/3（`xray-quinn`、`xray-h3`、`shaped-rustls`）的代理协议。全部业务流量通过 UDP 承载，控制与认证通过标准 HTTP/3 `POST /auth` 完成，未认证请求直接由 `masque` 伪装处理器应答，在外观上表现为普通 HTTP/3 站点。

## 报文与封装结构

![Hysteria 2 封装结构与混淆层](/diagrams/hy2-wire.svg)

协议封装自外向内为：

- **外层 UDP 与端口跳跃**：单端口或端口集合（客户端按 `hop-interval` 切换目标端口，服务端 `hop-ports` 最多展开 `256` 个套接字）。
- **Salamander 混淆层（可选）**：每个 UDP 包格式为 `8B 随机盐 + (载荷 XOR BLAKE2b-256(password || salt))`。启用后端口不再符合 HTTP/3 特征，QUIC `udp-mtu` 上限减 8B 且强制关闭 UDP GSO。
- **QUIC v1 / TLS 1.3（ALPN `h3`）**：客户端默认启用 Chrome Parrot 传输参数模拟；支持 mTLS、自定义 CA、叶证书 SHA-256 钉扎与标准 `ECHConfigList`。
- **HTTP/3 业务复用**：
  - **TCP**：认证通过后在 QUIC 双向流上发送首帧类型 `0x401` + VarInt 地址/端口/Padding。
  - **UDP**：通过无队头阻塞的 QUIC `DATAGRAM` 帧携带 `SessionID + PacketID` 分片与重组，支持 Fullcone 回包真实来源透传。
  - **未认证请求**：交由 `masque` 伪装（`404` / `string` / `file` / `proxy` 反向代理至 HTTP/1.1 或 Unix 套接字源站）。

## 握手与连接生命周期

![Hysteria 2 生命周期与 Brutal 协商](/diagrams/hy2-cc-lifecycle.svg)

1. **建连与认证前**：连接使用标准 BBR 发送控制器完成 QUIC / TLS 1.3 握手。
2. **认证与带宽交换**：客户端发送 `POST /auth`（携带 `Hysteria-Auth` 与接收上限 `Hysteria-CC-RX`）；服务端验证通过后返回状态码 **`233`**、`Hysteria-CC-RX` 与 `Hysteria-UDP`。
3. **0-RTT 早期数据（可选）**：客户端持有会话票据时，认证请求、`0x401` TCP 请求帧与首包业务数据随 `ClientHello` 发出；服务端暂存早于流 `0` 到达的 `0x401` 流（每连接最多 `64` 条）。若早期数据被拒，客户端在完整握手后重认证并**单次重发**不超过 `64 KiB` 的流数据。
4. **未认证清理**：未认证连接 `10s` 内无在途请求即关闭；同一 QUIC 连接最多并行 `32` 个伪装请求。

## 核心机制

### Brutal 拥塞控制与丢包补偿

速率单位沿用 Xray **1024 进制**（`1 Mbps = 131072 B/s`，下限 `0.5 Mbps`）：

- **`brutal`**：发送速率取 `min(本端 up, 对端通告 down)`；任一缺失或对端通告 `auto`/`0` 时该方向回落标准 BBR。
- **`force-brutal`**：忽略对端下行通告，恒定按本端 `up` 发送。
- **丢包补偿**：默认开启最近 5 个 1 秒桶丢包统计（`>= 50` 样本），最高补偿 **`+25%`** 目标发送速率。
- **发送窗口**：取 `max(2 × BDP, 4 ms 发包量, 4 × MTU)`。

### Chrome Parrot 模拟

客户端默认通告 Chrome QUIC 传输参数（单流 `6 MiB`、连接 `15 MiB`、空闲 `30s`、双向流 `100`、单向流 `103`、Initial `1250B`、初始 CID `8B`）。满足以下任一条件时**自动关闭**：

- 开启 `enable-zero-rtt: true`
- 配置了 `ech-config`
- 显式设置 `disable-chrome-parrot: true`

### Fullcone UDP 与票据语义

出站通过 `Datagram::reply_peer()` 保留真实来源地址；同一本地端点发往数字 IP 的流共享同一个 HY2 `session`，域名目标各自独立会话。服务端 TLS 使用无状态内存 `Ticketer`，不持久化跨进程会话票据。

完整 YAML 配置参数见 [配置概览](/docs/config/overview/) 与 [inbounds](/docs/config/inbounds/) / [outbounds](/docs/config/outbounds/)。
