---
title: Shadowsocks
sidebar_position: 4
---

# Shadowsocks

## Definition

`calibox-ss` implements Shadowsocks (`ss`, SIP004) and Shadowsocks-2022 (`ss2022`, SIP022) with standard AEAD suites, low-CPU Calibox extensions for devices without hardware AES, and unified `transport` encapsulation.

## Wire Format & Encapsulation

![Shadowsocks SS2022 chacha8-lite framing](/diagrams/en/ss-wire.svg)

- **SIP004 (`ss`)**: random `Salt` + `AEAD(Len 2B) + Tag(16B) + AEAD(Payload <= 16383B) + Tag(16B)`.
- **SIP022 (`ss2022`)**: TCP uses `Salt` → `FixedHeader` (`Type | Timestamp | Len`) → `VarHeader` (`ATYP + Addr + Port + Pad`) → `AEAD Chunks (<= 65535B)`; UDP uses `SessionID(8B) + PacketID(8B) + AEAD(...)`. Keys derive via BLAKE3 (`±30s` UTC skew limit).
- **Low-CPU extensions (Calibox-only, non-interoperable)**: `none`/`plain`, `chacha8-lite` (continuous ChaCha8 stream + 8B SipHash-1-3 MAC, `10B` overhead/chunk), `chacha{8,12}-ietf-poly1305`, `2022-blake3-none`, `2022-blake3-chacha8-lite`, and `2022-blake3-chacha{8,12}-poly1305`.

## Handshake & Lifecycle

![Shadowsocks unified transport and UoT](/diagrams/en/ss-transport-uot.svg)

1. Establish `transport.type`: `tcp` (default), `tcp-plug-obfs`, `ws-plug-v2ray`, external `tcp-plug-sip003`, or `adtp-*`.
2. TCP supports server-first data, half-close, and Linux/Android TFO (`enable-tfo`).
3. UDP uses native sockets on `transport.type: tcp`, or UoT v1 (`sp.udp-over-tcp.arpa:0`) / v2 (`sp.v2.udp-over-tcp.arpa:0`). Enabling `enable-udp: true` over `adtp-*` automatically forces **UoT v2**.

## Core Mechanisms

- **Anti-replay**: SS2022 checks `±30s` timestamps and maintains a **`128`-packet sliding window** per sender session.
- **Default limits**: inbound max `1024` TCP connections, `512` UDP sessions (`8` queued packets each), `65507B` max ciphertext datagram, `10s` handshake/dial/send timeout, `600s` TCP / `120s` UDP idle eviction.
- **Interoperability**: standard SIP004/SIP022 ciphers are verified against `shadowsocks-rust` 1.24.0. External `tcp-plug-sip003` does not support `interface-name`, `bind-address`, or `dialer-proxy`.

See [Overview](/docs/config/overview/), [inbounds](/docs/config/inbounds/), and [outbounds](/docs/config/outbounds/) for YAML syntax.
