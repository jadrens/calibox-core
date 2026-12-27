---
title: SOCKS5
sidebar_position: 8
section: proxy
level: L4UT
description: A general local proxy protocol for TCP and UDP.
---

# SOCKS5

SOCKS5 is a general proxy protocol. It does not care what it carries, and supports TCP and UDP. Like an [HTTP proxy](/docs/protocols/http/), it is mostly used on one computer or in a local network, between applications and Calibox.

## Two commands

| Command | For | How it works |
| --- | --- | --- |
| `CONNECT` | TCP | The proxy connects to the target, then forwards the data unchanged |
| `UDP ASSOCIATE` | UDP | The proxy offers a separate UDP port, and each packet starts with its target. It ends when the original TCP connection closes |

Many applications only support `CONNECT`, so their UDP traffic does not go through the proxy. To proxy all traffic, use [TUN](/docs/config/tun/).

## Who resolves domains

An application can send a domain or an IP address over SOCKS5. If it resolves the domain itself and sends the IP address, the DNS query does not go through the proxy, and rules that match domains may not work.

In tools such as `curl`, `socks5h://` lets the proxy resolve domains, while `socks5://` resolves them on the computer. `socks5h://` is recommended.

> Warning: SOCKS5 does not encrypt anything, not even the username and password. Do not open it to the internet.

If you are not sure whether an application supports SOCKS5 or HTTP, use the [`mixed`](/docs/config/inbounds/mixed/) inbound, which accepts both on the same port.

For all YAML options, see [SOCKS5 inbound](/docs/config/inbounds/socks5/) and [SOCKS5 outbound](/docs/config/outbounds/socks5/).
