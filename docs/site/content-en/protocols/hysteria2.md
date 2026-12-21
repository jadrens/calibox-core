---
title: Hysteria 2
sidebar_position: 3
---

# Hysteria 2

## Definition

Hysteria 2 (`calibox-hy2`) is a QUIC / HTTP/3 proxy protocol (`xray-quinn`, `xray-h3`, `shaped-rustls`). All traffic runs over UDP, authentication uses HTTP/3 `POST /auth`, and unauthenticated requests are answered by the configured `masque` disguise handler.

## Wire Format & Encapsulation

![Hysteria 2 wire encapsulation and obfuscation](/diagrams/en/hy2-wire.svg)

- **Outer UDP & port hopping**: single port or hopping range (`hop-interval >= 5s`; server `hop-ports` up to `256` sockets).
- **Salamander (optional)**: `8B random salt + (payload XOR BLAKE2b-256(password || salt))`; reduces max QUIC `udp-mtu` by 8B and disables UDP GSO.
- **QUIC v1 / TLS 1.3 (`h3`)**: client Chrome Parrot enabled by default; supports mTLS, custom CA, SHA-256 leaf pinning, and `ECHConfigList`.
- **HTTP/3 multiplexing**: TCP streams open with frame type `0x401`; UDP uses QUIC `DATAGRAM` with `SessionID + PacketID` fragmentation/reassembly; unauthenticated requests hit `masque` (`404`, `string`, `file`, or `proxy`).

## Handshake & Lifecycle

![Hysteria 2 lifecycle and Brutal negotiation](/diagrams/en/hy2-cc-lifecycle.svg)

1. Pre-auth handshake runs under standard BBR.
2. Client sends `POST /auth` with `Hysteria-Auth` and `Hysteria-CC-RX`; server replies HTTP **`233`** with `Hysteria-CC-RX` and `Hysteria-UDP`.
3. Optional 0-RTT buffers up to `64` early `0x401` streams per connection; rejected early data resends once up to `64 KiB` per stream.
4. Unauthenticated connections close after `10s` idle; max `32` concurrent disguise requests per connection.

## Core Mechanisms

- **Brutal congestion control** (1024-base rates, min `0.5 Mbps`): `brutal` paces at `min(local up, peer down)` (falls back to BBR if missing/auto/0); `force-brutal` ignores peer `down`. Loss compensation uses 5×1s buckets (`>= 50` samples, capped at `+25%`).
- **Chrome Parrot**: advertises Chrome transport parameters (`6 MiB` stream, `15 MiB` conn, `30s` idle, `100` bidi / `103` uni streams, `1250B` Initial, `8B` CID). Automatically disabled when `enable-zero-rtt: true`, `ech-config` is set, or `disable-chrome-parrot: true`.
- **Fullcone UDP & tickets**: `Datagram::reply_peer()` preserves real sender IPs for numeric IP flows sharing a `session`. Server TLS uses a stateless in-memory `Ticketer`.

See [Overview](/docs/config/overview/), [inbounds](/docs/config/inbounds/), and [outbounds](/docs/config/outbounds/) for YAML syntax.
