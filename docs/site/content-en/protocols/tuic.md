---
title: TUIC
sidebar_position: 3.5
section: proxy
level: L4UT
description: A light proxy protocol on QUIC, and how it differs from Hysteria 2.
---

# TUIC

TUIC is a proxy protocol on top of QUIC. It is simple and connects quickly: after sending its credentials, the client starts sending requests without waiting for an answer. Requests share one QUIC connection, and a lost packet of one request does not hold up the others.

Like [Hysteria 2](/docs/protocols/hysteria2/), it uses UDP, so the QoS on UDP in mainland China affects it too. It usually serves as a backup.

Calibox supports TUIC v5, but not v4, which uses a token.

## Compared with Hysteria 2

| | TUIC | Hysteria 2 |
| --- | --- | --- |
| Congestion control | Standard: `cubic`, `bbr` or `new_reno` | Brutal if both ends set a bandwidth, which sends at that speed |
| Lines with high packet loss | Fair, `bbr` can help | Better |
| Effect on other traffic on the line | Small | Brutal takes bandwidth from it |
| Authentication | UUID and password | Password |

Choose TUIC on a good line, or if you do not want to set a bandwidth. Choose Hysteria 2 on a line that loses many packets.

## UDP relay modes

| Mode | How it works | Good for |
| --- | --- | --- |
| `native` | Sent as QUIC datagrams, not sent again if lost. The default | Games, voice |
| `quic` | One QUIC stream for each packet, sent again if lost | Applications that cannot lose packets |
| `udp-over-stream` | All in one bidirectional stream. Lost data is sent again, and later packets wait for it | Only if you need it. The server must support it |

The server accepts any mode that the client uses.

For all YAML options, see [TUIC inbound](/docs/config/inbounds/tuic/) and [TUIC outbound](/docs/config/outbounds/tuic/).
