---
title: VLESS
sidebar_position: 2
section: proxy
level: L4UT
description: Request and response format, inner encryption and UDP multiplexing.
---

# VLESS

VLESS is a lightweight, stateless proxy protocol. It identifies the user by a UUID and tells the server which target to connect to. It does not encrypt or disguise anything itself, and leaves that to the `transport` around it.

The protocol adds no handshake round trip and does not check the time, so the clocks of the two ends need not match. It works with VLESS in Xray.

> Warning: Do not use VLESS over the raw `tcp` transport on an untrusted network. The UUID and the target address are in plain text. Choose a transport with encryption, or turn on [inner encryption](#inner-encryption).

## Message format

![VLESS request and response format](/diagrams/en/vless-wire.svg)

The client sends one request at the start of a connection, directly followed by the data. The server answers once, followed by the data from the target.

The addons are Protobuf: field 1 is `Flow` and field 2 is `Seed`. Without addons the length is `0`. Valid unknown fields are skipped.

If the UUID is unknown or the request is invalid, the server passes the connection to a matching entry in `fallbacks`, or closes it if there is none.

## Transports

`transport.type` selects one. Both ends must use the same:

| `type` | Encryption | Description |
| --- | --- | --- |
| `tcp` | None | Raw TCP, the default without `transport` |
| `tls` | TLS | Needs your own certificate |
| `reality` | TLS 1.3 | Borrows the handshake of a real website, see [REALITY / Vision / DirTLS](/docs/protocols/dirtls/). DirTLS is a switch of it, see [Turn on DirTLS](/docs/protocols/dirtls/#turn-on-dirtls) |
| `ws` / `wss` | None / TLS | WebSocket |
| `xhttp` | Optional TLS | Carried in ordinary HTTP requests |
| `adtp-*` | Optional | For links with high packet loss, see [ADTP](/docs/protocols/adtp/) |

## Inner encryption

[`encryption`](/docs/config/outbounds/vless/#encryption) adds a layer of post-quantum encryption inside VLESS, for all transports. The format is `mlkem768x25519plus.<native|xorpub|random>`, with chained X25519 and FIPS 203 ML-KEM-768 keys.

DirTLS splicing and the kernel's `splice(2)` are not used with it.

## UDP and XUDP

UDP goes through XUDP by default. It uses the Mux command and carries packets for several targets in one connection. [`xudp-reuse-mode`](/docs/config/outbounds/vless/#xudp-reuse-mode) selects how connections are shared:

- `source` is the default. IP targets and the first active domain target of the same inbound, user and source address share one tunnel with an 8B `GlobalID`. A second domain target at the same time gets its own tunnel, so that replies cannot be mixed up.
- `multi-session` is a pool of tunnels with 16-bit `SessionID` values. Different domains and source ports can share a tunnel. Closing a session sends an `End` frame to free its slot.

For all YAML options, see [VLESS inbound](/docs/config/inbounds/vless/) and [VLESS outbound](/docs/config/outbounds/vless/).
