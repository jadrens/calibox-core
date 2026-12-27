---
title: HTTP
sidebar_position: 7
section: proxy
level: L4T
description: 最通用的本地代理协议，只支持 TCP．
---

# HTTP

HTTP 代理是支持最广泛的代理协议，浏览器、操作系统和大多数命令行工具都可以直接使用．它只能传输 TCP，因此标签是 `L4T`．

它通常用在本机或局域网内，让应用把流量交给 Calibox，再由 Calibox 通过其他协议转发．

## 两种请求

| 访问 | 应用发送 | 代理的做法 |
| --- | --- | --- |
| `https://` 网站 | `CONNECT example.com:443` | 建立连接后原样转发，看不到网页内容 |
| `http://` 网站 | `GET http://example.com/` | 读取请求并代为访问，可以看到全部内容 |

应用发送的是域名，由代理解析，因此本机不需要先查询 DNS．

## HTTP 与 HTTPS 代理

HTTP 代理本身不加密，目标地址、用户名和口令都是明文．`https` 类型在应用和代理之间加上了 TLS，但需要证书，支持它的应用也较少．

> 注意：不要把 HTTP 代理直接开放到公网．没有设置 `users` 时，任何人都可以使用它．

## 与 SOCKS5 的区别

[SOCKS5](/docs/protocols/socks5/) 还支持 UDP．不确定应用支持哪一种时，使用 [`mixed`](/docs/config/inbounds/mixed/) 入站，同一个端口同时接受两种协议．

完整 YAML 参数见 [HTTP 入站](/docs/config/inbounds/http/)、[HTTP 出站](/docs/config/outbounds/http/)、[HTTPS 入站](/docs/config/inbounds/https/)和 [HTTPS 出站](/docs/config/outbounds/https/)．
