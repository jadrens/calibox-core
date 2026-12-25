---
title: Shadowsocks
sidebar_position: 4
---

# Shadowsocks

## Definition

`calibox-ss` implements Shadowsocks (`ss`, SIP004) and Shadowsocks-2022 (`ss2022`, SIP022) with the standard AEAD ciphers. It also adds Calibox-only ciphers that use less CPU on devices without hardware AES. Both protocols share the same `transport` settings.

## Wire Format & Encapsulation

![Shadowsocks SS2022 chacha8-lite framing](/diagrams/en/ss-wire.svg)

- **SIP004 (`ss`)**: a random `Salt`, followed by `AEAD(Len 2B) + Tag(16B) + AEAD(Payload <= 16383B) + Tag(16B)`.
- **SIP022 (`ss2022`) over TCP**: `Salt`, `FixedHeader` (`Type | Timestamp | Len`), `VarHeader` (`ATYP + Addr + Port + Pad`), then `AEAD Chunks (<= 65535B)`.
- **SIP022 (`ss2022`) over UDP**: `SessionID(8B) + PacketID(8B) + AEAD(...)`.

SIP022 keys are derived with BLAKE3. The clock skew limit is `±30s` in UTC.

Calibox also provides the following low-CPU ciphers:

- `none`/`plain`
- `chacha8-lite`, a continuous ChaCha8 stream with an 8B SipHash-1-3 MAC and `10B` of overhead per chunk
- `chacha{8,12}-ietf-poly1305`
- `2022-blake3-none`, `2022-blake3-chacha8-lite`, and `2022-blake3-chacha{8,12}-poly1305`

> Warning: The low-CPU ciphers only work between Calibox peers. They do not interoperate with other implementations.

## Handshake & Lifecycle

![Shadowsocks unified transport and UoT](/diagrams/en/ss-transport-uot.svg)

1. The connection is established over `transport.type`: `tcp` (default), `tcp-plug-obfs`, `ws-plug-v2ray`, the external `tcp-plug-sip003`, or `adtp-*`.
2. TCP supports server-first data, half-close, and TFO on Linux/Android (`transport.config.enable-tfo`).
3. When `transport.type: tcp` is used, UDP goes through native sockets or UoT. UoT v1 uses `sp.udp-over-tcp.arpa:0` and v2 uses `sp.v2.udp-over-tcp.arpa:0`. Over `adtp-*`, `enable-udp: true` uses native ADTP datagrams by default (with automatic MTU fragmentation), while explicit `udp-over-tcp: true` selects UoT over ADTP streams.

## Core Mechanisms

**Anti-replay**: SS2022 checks that timestamps are within `±30s`. It also keeps a `128`-packet sliding window for each sender session.

**Default limits** are as follows:

- An inbound accepts at most `1024` TCP connections and `512` UDP sessions. Each UDP session queues up to `256` packets, or `8` with UoT. New packets are dropped when the queue is full.
- The largest ciphertext datagram is `65507B`.
- Handshake, dial, and send time out after `10s`.
- Idle TCP connections are evicted after `600s`, and idle UDP sessions after `120s`.

**Interoperability**: the standard SIP004/SIP022 ciphers are verified against `shadowsocks-rust` 1.24.0. The external `tcp-plug-sip003` does not support `interface-name`, `bind-address`, `routing-mark`, or `dialer-proxy`.

See [Overview](/docs/config/overview/), [inbounds](/docs/config/inbounds/), and [outbounds](/docs/config/outbounds/) for YAML syntax.
