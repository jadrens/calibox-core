---
title: Shadowsocks
sidebar_position: 4
section: proxy
level: L4UT
---

# Shadowsocks

Shadowsocks is a lightweight encrypted proxy protocol. Its traffic looks like random data from the first byte and resembles no common protocol. That makes it easy to detect and block, so it no longer works for getting through the Great Firewall directly.

It is simple to configure and fast, so it is often used to forward traffic between servers, such as from a relay to an exit server.

## `ss` and `ss2022` compared

`ss` is the original protocol. `ss2022` is a redesign from 2022. They are not compatible with each other.

| | `ss` (SIP004) | `ss2022` (SIP022) |
| --- | --- | --- |
| Password | Any string | A random key of a fixed length, in Base64 |
| Session key derivation | HKDF-SHA1 | BLAKE3 |
| Replay protection | Not required by the protocol; implementations may remember used `Salt` values | Required: checks the timestamp and `Salt`, and packet numbers for UDP |
| Clock | No requirement | Both ends must be within `30s` |
| TCP chunk limit | `16383B` | `65535B` |
| UDP | Each packet is encrypted on its own, without sessions | Has session IDs and packet numbers |
| Compatibility | Almost every client | Needs a newer client |

Prefer `ss2022` when both ends support it. Use `ss` for older clients, or when you cannot keep both clocks accurate. `ss2022` improves security, but its traffic looks just as random, so it does not get through the firewall directly either.

## Definition

`calibox-ss` implements Shadowsocks (`ss`, SIP004) and Shadowsocks-2022 (`ss2022`, SIP022) with the standard AEAD ciphers. It also adds Calibox-only ciphers that use less CPU on devices without hardware AES. Both protocols share the same `transport` settings.

## Wire Format & Encapsulation

![Shadowsocks SS2022 chacha8-lite framing](/diagrams/en/ss-wire.svg)

### Standard SIP004 (`ss`)

Each TCP connection starts with a random `Salt`, followed by chunks of `AEAD(Len 2B) + Tag(16B) + AEAD(Payload <= 16383B) + Tag(16B)`. The first chunk carries `ATYP + Addr + Port`.

### Standard SIP022 (`ss2022`)

- **TCP**: `Salt(16/32B)`, `FixedHeader` (`Type 1B | Timestamp 8B | VarHdrLen 2B` + 16B Tag), `VarHeader` (`ATYP + Addr + Port + random padding` + 16B Tag), then `AEAD Chunks (<= 65535B)`.
- **UDP**: `SessionID(8B) + PacketID(8B)` followed by AEAD ciphertext containing `Type`, `Timestamp`, `Padding`, target address, and payload.
- Session keys are derived with BLAKE3. The clock skew limit is `±30s` in UTC.

### Low-CPU Extended Ciphers (Calibox Only)

Calibox also provides the following low-CPU ciphers:

- `none`/`plain`
- `chacha8-lite`, a continuous ChaCha8 stream with an 8B SipHash-1-3 MAC and `10B` of overhead per chunk
- `chacha{8,12}-ietf-poly1305`
- `2022-blake3-none`, `2022-blake3-chacha8-lite`, and `2022-blake3-chacha{8,12}-poly1305`

> Warning: The low-CPU ciphers only work between Calibox peers. They do not interoperate with other implementations.

## Handshake & Lifecycle

![Shadowsocks unified transport and UoT](/diagrams/en/ss-transport-uot.svg)

1. The connection is established over `transport.type`: `tcp` (default), `tcp-plug-obfs`, `ws-plug-v2ray`, the external `tcp-plug-sip003`, or `adtp-*`.
2. TCP supports server-first data, half-close, TFO on Linux/Android (`transport.config.tfo`), and per-socket congestion control via top-level `tcp-congestion` on outer TCP sockets (`tcp`, `tcp-plug-obfs`, `ws-plug-v2ray`, including UoT).
3. When `transport.type: tcp` is used, UDP goes through native sockets or UoT. UoT v1 uses `sp.udp-over-tcp.arpa:0` and v2 uses `sp.v2.udp-over-tcp.arpa:0`. Over `adtp-*`, `allow-udp: true` uses native ADTP datagrams by default (with automatic MTU fragmentation), while explicit `udp-over-tcp: true` selects UoT over ADTP streams.

## Core Mechanisms

### Anti-Replay Window

SS2022 checks that timestamps are within `±30s`. It also keeps a `128`-packet sliding window for each sender session.

### Default Resource Limits

- An inbound accepts at most `1024` TCP connections and `512` UDP sessions. Each UDP session queues up to `256` packets, or `8` with UoT. New packets are dropped when the queue is full.
- The largest ciphertext datagram is `65507B`.
- Handshake, dial, and send time out after `10s`.
- Idle TCP connections are evicted after `600s`, and idle UDP sessions after `120s`.

### Per-Connection TCP Congestion Control

Both inbounds and outbounds accept top-level `tcp-congestion`, which applies only to the outer TCP socket (`tcp`, `tcp-plug-obfs`, `ws-plug-v2ray`, including UoT), leaves native UDP unchanged, and does not modify the global `sysctl`. Omitting it keeps the OS default. It shares the same schema as the `direct` outbound, supporting four eBPF / kernel BBR profiles (with per-node warm-start history and `bbr-overrides`) and fixed-rate Brutal; see [Shadowsocks inbound](/docs/config/inbounds/shadowsocks/#tcp-congestion) and [Shadowsocks outbound](/docs/config/outbounds/shadowsocks/#tcp-congestion). Combining `tcp-congestion` with external `tcp-plug-sip003` (which only talks to calibox over loopback) or `adtp-*` (which does not use ordinary kernel TCP sockets) is rejected as a configuration error.

### Interoperability

- The standard SIP004/SIP022 ciphers are verified against `shadowsocks-rust` 1.24.0.
- The external `tcp-plug-sip003` does not support `interface-name`, `bind-address`, `routing-mark`, `dialer-proxy`, or `tcp-congestion`.

See [Overview](/docs/config/overview/), [inbounds](/docs/config/inbounds/), and [outbounds](/docs/config/outbounds/) for YAML syntax.
