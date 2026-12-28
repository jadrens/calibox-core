---
title: NaiveProxy
sidebar_position: 8.5
section: proxy
level: L4UT
description: Forwards traffic through HTTP/2 or HTTP/3 CONNECT tunnels and shows strangers an ordinary website.
---

# NaiveProxy

NaiveProxy opens tunnels with `CONNECT` requests inside an HTTP/2 or HTTP/3 connection over TLS. Calibox has its own client and server, which work with the official `naive` client.

## How it works

- **Transport**: the client uses HTTP/2 by default and HTTP/3 with `quic: true`. Requests share one connection.
- **Authentication**: an HTTP Basic username and password, encrypted by TLS.
- **Padding**: once negotiated, headers and the first 8 reads and writes in each direction get padding of random length. Later data is sent as it is.
- **UDP**: forwarded with UDP over TCP (`sing-uot` v1 / v2). Official NaiveProxy servers do not support UDP; set `allow-udp: false` for them.
- **Decoy website**: visitors without a valid password only see the site set in `masquerade`, never a `407`. The default `404` page is very plain, so a real site is recommended.

> Note: the TLS handshake of the HTTP/2 outbound is not that of Chrome and can be told apart from the official client.

For all options, see [NaiveProxy inbound](/docs/config/inbounds/naive/) and [NaiveProxy outbound](/docs/config/outbounds/naive/).
