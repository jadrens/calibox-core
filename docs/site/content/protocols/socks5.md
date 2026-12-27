---
title: SOCKS5
sidebar_position: 8
section: proxy
level: L4UT
description: 支持 TCP 和 UDP 的通用本地代理协议．
---

# SOCKS5

SOCKS5 是通用的代理协议，不关心传输的内容，支持 TCP 和 UDP．和 [HTTP 代理](/docs/protocols/http/)一样，它通常用在本机或局域网内，作为应用和 Calibox 之间的接口．

## 两种命令

| 命令 | 用途 | 做法 |
| --- | --- | --- |
| `CONNECT` | TCP | 代理连接目标后，原样转发数据 |
| `UDP ASSOCIATE` | UDP | 代理另外提供一个 UDP 端口，每个数据包前带有目标地址．原来的 TCP 连接关闭后，转发随之结束 |

许多应用只实现了 `CONNECT`，它们的 UDP 流量不会经过代理．需要代理全部流量时，使用 [TUN](/docs/config/tun/)．

## 由谁解析域名

SOCKS5 可以发送域名，也可以发送 IP．应用先在本机解析再发送 IP 时，DNS 查询不经过代理，按域名匹配的规则也可能失效．

在 `curl` 等工具中，`socks5h://` 表示由代理解析域名，`socks5://` 表示由本机解析．建议使用 `socks5h://`．

> 注意：SOCKS5 不加密，用户名和口令也是明文．不要直接开放到公网．

不确定应用支持 SOCKS5 还是 HTTP 时，使用 [`mixed`](/docs/config/inbounds/mixed/) 入站，同一个端口同时接受两种协议．

完整 YAML 参数见 [SOCKS5 入站](/docs/config/inbounds/socks5/)和 [SOCKS5 出站](/docs/config/outbounds/socks5/)．
