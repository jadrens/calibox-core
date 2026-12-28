---
title: Sudoku
sidebar_position: 9
section: proxy
level: L4UT
description: Proxy protocol encoding wire traffic as 4x4 Sudoku clues with a 0-RTT X25519 handshake.
---

# Sudoku

Sudoku (v2, protocol identifier `tsudoku/1`) encodes wire traffic as clues of 4x4 Sudoku grids with mutual X25519 authentication, replay protection, and stream multiplexing. Calibox implements Sudoku v2 only; legacy Sudoku v1 and reverse-proxy `expose` streams are not supported.

It interoperates with official `tsudoku` and Mihomo's Sudoku v2 implementation.

## How It Works

- **Public-key authentication**: Uses a Noise-style 0-RTT X25519 handshake without shared passwords. A client holds its own `private-key` and the server's `server-key` (public key); the server holds its own `private-key` and each user's `credential` (8-byte UID plus 32-byte public key).
- **4x4 Sudoku clue codecs**: There are 288 valid 4x4 Sudoku grids. Each session derives per-direction byte-to-grid tables and rotates 5-cell universal templates every 16,384 symbols (`4/5` base coding rate), inserting non-data symbols randomly according to `padding-rate`. `table-type` selects either `prefer-ascii` (ASCII handshake followed by 10-bit packed symbols) or `prefer-entropy` (low-entropy ASCII throughout the session).
- **Session multiplexing (`tsumux`)**: TCP streams multiplex over a small session pool (`conns`) without an extra round trip per stream.
- **UDP modes (`udp-mode`)**: `on` (default) serves native UDP (QUIC inside Sudoku datagrams) alongside TCP on the same port; `off` carries UDP over the TCP session; `force` carries both TCP and UDP over native UDP (or HTTP/3 when `httpmask` is enabled).
- **HTTP mask (`httpmask`)**: Tunnels sessions over HTTP/1.1, HTTP/2, or HTTP/3 requests when traversing reverse proxies or CDNs.
- **Silent probe fallback (`fallback`)**: When a connection fails authentication, clock-skew checks, or replay detection, the server sends no bytes of its own and relays the buffered prefix and remaining stream directly to `fallback`.

> Note: Sudoku clue encoding and padding add fixed bandwidth and CPU overhead (at least `1.25x` on session data before `padding-rate`). Keep system clocks on both ends within 120 seconds. No encoding scheme can guarantee resistance against every network censor.

## Generating Keys

Generate separate key pairs for the server and for each user:

```sh
# Server: put private-key in the inbound, and share public-key as the client's server-key
calibox-core keygen sudoku

# User: keep private-key on the client, and put credential in the server's users list
calibox-core keygen sudoku
```

See [Sudoku Inbound](/docs/config/inbounds/sudoku/) and [Sudoku Outbound](/docs/config/outbounds/sudoku/) for full YAML parameters.
