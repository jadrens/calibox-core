---
title: HTTP
sidebar_position: 7
section: proxy
level: L4T
description: The most common local proxy protocol, for TCP only.
---

# HTTP

HTTP is the most widely supported proxy protocol. Browsers, operating systems and most command line tools can use it directly. It only carries TCP, so its label is `L4T`.

It is mostly used on one computer or in a local network: applications hand their traffic to Calibox, which forwards it with another protocol.

## Two kinds of request

| Visiting | The application sends | What the proxy does |
| --- | --- | --- |
| An `https://` website | `CONNECT example.com:443` | Connects, then forwards everything unchanged. It cannot see the page |
| An `http://` website | `GET http://example.com/` | Reads the request and makes it for the application. It sees everything |

The application sends the domain and the proxy resolves it, so the computer does not have to query DNS first.

## HTTP and HTTPS proxies

An HTTP proxy does not encrypt anything itself: the target, username and password are sent as plain text. The `https` type adds TLS between the application and the proxy, but it needs a certificate, and fewer applications support it.

> Warning: Do not open an HTTP proxy to the internet. Without `users`, anyone can use it.

## Compared with SOCKS5

[SOCKS5](/docs/protocols/socks5/) also carries UDP. If you are not sure which one an application supports, use the [`mixed`](/docs/config/inbounds/mixed/) inbound, which accepts both on the same port.

For all YAML options, see [HTTP inbound](/docs/config/inbounds/http/), [HTTP outbound](/docs/config/outbounds/http/), [HTTPS inbound](/docs/config/inbounds/https/) and [HTTPS outbound](/docs/config/outbounds/https/).
