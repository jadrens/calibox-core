---
title: NaiveProxy
sidebar_position: 8.5
section: proxy
level: L4UT
description: 通过 HTTP/2 或 HTTP/3 的 CONNECT 隧道转发流量，并把陌生访问者引到普通网站．
---

# NaiveProxy

NaiveProxy 在 TLS 上的 HTTP/2 或 HTTP/3 连接里，用 `CONNECT` 请求建立隧道．Calibox 自行实现了客户端和服务端，与官方 `naive` 客户端互通．

## 工作方式

- **传输**：客户端默认使用 HTTP/2；设置 `quic: true` 后使用 HTTP/3．多个请求共用一条连接．
- **认证**：使用 HTTP Basic 用户名和密码，由 TLS 加密．
- **填充**：双方协商后，为请求头和每个方向的前 8 次读写加入随机长度的填充，之后的数据原样传输．
- **UDP**：通过 UDP over TCP（`sing-uot` v1 / v2）转发．官方 NaiveProxy 服务端不支持 UDP，连接它时请设置 `allow-udp: false`．
- **伪装网站**：没有正确密码的访问者只会看到 `masquerade` 指定的网站，不会收到 `407`．默认的 `404` 页面过于简单，建议配置真实网站．

> 注意：HTTP/2 出站的 TLS 握手不是 Chrome 的握手，可以和官方客户端区分．

完整参数见 [NaiveProxy 入站](/docs/config/inbounds/naive/)和 [NaiveProxy 出站](/docs/config/outbounds/naive/)．
