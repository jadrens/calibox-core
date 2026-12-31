---
title: Hysteria 2
sidebar_position: 3
section: proxy
level: L4UT
---

# Hysteria 2

Hysteria 2 is a loss-tolerant proxy protocol based on QUIC, usually used to get more out of poor links with high packet loss. When both ends set their bandwidth, it uses Brutal congestion control, which sends at the configured rate instead of slowing down sharply on loss as traditional algorithms do.

All of its traffic runs over UDP. Networks in mainland China often apply heavy QoS limits to UDP, which often shows up as connections that drop from time to time. Sustained heavy UDP traffic can also be mistaken for a DDoS attack by the server provider, whose protection may then throttle the server or cut it off for a while. For these reasons it is often kept as a backup, next to a protocol based on TCP.

## Definition

Hysteria 2 (`calibox-hy2`) is a proxy protocol over QUIC / HTTP/3, built on `xray-quinn`, `xray-h3`, and `shaped-rustls`. All traffic runs over UDP. Clients authenticate with an HTTP/3 `POST /auth` request. Unauthenticated requests are answered by the configured `masque` handler.

## Wire Format & Encapsulation

![Hysteria 2 wire encapsulation and obfuscation](/diagrams/en/hy2-wire.svg)

- **UDP port**: a single port or a hopping range. The client requires `hop-interval >= 5s`. The server opens up to `256` sockets for `hop-ports`.
- **Salamander** (optional): packets are sent as `8B random salt + (payload XOR BLAKE2b-256(password || salt))`. This lowers the maximum QUIC `udp-mtu` by 8B and disables UDP GSO.
- **Packet header** (optional): each packet starts with a header of SRTP, WeChat video calls, DTLS, µTP or WireGuard. The receiver removes it without checking it. It works on its own or outside Salamander, and lowers the maximum by another 4B or 13B.
- **QUIC v1 / TLS 1.3 (`h3`)**: Chrome Parrot is enabled by default on the client. mTLS, custom CA, SHA-256 leaf pinning, and `ECHConfigList` are supported.
- **HTTP/3 multiplexing**: TCP streams open with frame type `0x401`. UDP uses QUIC `DATAGRAM`, with fragmentation and reassembly by `SessionID + PacketID`. Unauthenticated requests go to `masque` (`404`, `string`, `file`, or `proxy`).

## Handshake & Lifecycle

![Hysteria 2 lifecycle and Brutal negotiation](/diagrams/en/hy2-cc-lifecycle.svg)

1. The handshake runs under standard BBR until authentication completes.
2. The client sends `POST /auth` with `Hysteria-Auth` and `Hysteria-CC-RX`. The server replies with HTTP `233`, `Hysteria-CC-RX`, and `Hysteria-UDP`.
3. With 0-RTT (optional), up to `64` early `0x401` streams are buffered per connection. Rejected early data is resent once, up to `64 KiB` per stream.
4. Unauthenticated connections are closed after `10s` idle. Each connection can have at most `32` concurrent disguise requests.

## Core Mechanisms

**Brutal congestion control** uses SI 1000-base bit rates (`1 Mbps = 125000 B/s`, or `kibps` / `mibps` / `gibps` for 1024-base) with a minimum of `65536 B/s` (about `525 kbps`).

- `brutal` paces at `min(local up, peer down)`. If a rate is missing, auto, or 0, it falls back to BBR.
- `force-brutal` ignores the peer `down`.
- Loss compensation uses 5×1s buckets. It needs `>= 50` samples and raises the rate to at most `2.5x`, which makes up for `60%` loss.

**Chrome Parrot** advertises the transport parameters of Chrome: `6 MiB` stream window, `15 MiB` connection window, `30s` idle timeout, `100` bidi / `103` uni streams, `1250B` Initial, and `8B` CID. It is disabled automatically when `send-earlydata: true`, `ech-config`, or `disable-chrome-parrot: true` is set.

**Fullcone UDP** keeps the real sender IP. `Datagram::reply_peer()` returns it for numeric IP flows that share a `session`.

**Session tickets** on the server are handled by a stateless in-memory `Ticketer`.

See [Overview](/docs/config/overview/), [inbounds](/docs/config/inbounds/), and [outbounds](/docs/config/outbounds/) for YAML syntax.
