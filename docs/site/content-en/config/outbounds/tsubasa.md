---
title: Tsubasa outbound
sidebar_label: Tsubasa
sidebar_position: 15.082
description: Tsubasa v2 client with UDP, Linux/Windows FakeTCP, adaptive switching, and QUIC / TLS 1.3 mimicry.
tag: outbounds
---

# Tsubasa outbound

```yaml typical
outbounds:
  - name: upstream-tsubasa
    type: tsubasa
    server: edge.example.org
    port: 443
    password: '<password>'
    transport: auto
    look: quic
    look-name: cover.example.org
```

```yaml full
outbounds:
  - name: upstream-tsubasa                      # Unique name. Required
    type: tsubasa                               # Required (needs --features tsubasa at build time)
    server: edge.example.org                    # Domain or IP. Required
    port: 443                                   # 1-65535. Required
    # servers: ['edge2.example.org:443']        # Fallback server addresses (host:port)
    password: '<password>'                      # Shared password. Required without user
    # user: alice                               # Instead of password, refers to the top-level users
    # transport: udp                            # udp | faketcp | auto (faketcp is Linux and Windows x86_64 only). Default: udp
    # allow-udp: true                           # Relay inner UDP. Default: true
    # pq: true                                  # ML-KEM-768 post-quantum upgrade. Default: true
    # obfs: false                               # Outer AES-256-CTR obfuscation. Default: false
    # obfs-prefix: auto                         # auto | none | tls. Default: auto
    # autotune: 0                               # UDP obfs prefix autotune period in seconds (0 = off)
    # look: none                                # none | quic | tls. Default: none
    # look-name: cover.example.org              # SNI sent in mimic handshakes, several by commas. Default: a site the core picks
    # hello: browser                            # Send two-key browser ClientHello on first contact (server >= 313)
    # paths: 1                                  # Concurrent multi-path sockets (1..=16). Default: 1
    # hop: 0                                    # Seamless session rotation interval in seconds (0 = off)
    # calibrate: false                          # Probe drop-size window after handshake. Default: false
    # pmtu: false                               # Also discover Path MTU during calibration. Default: false
    # mtu: 1320                                 # Max outer wire payload in bytes. Default: 1320
    # window: 'none'                            # none | auto | lo-hi
    # policy: auto                              # auto | pad-up | split | pad-only. Default: auto
    # tail-repair: true                         # Proactive stripe tail repair. Default: true
    # stream-window: 8388608                    # Per-stream receive window in bytes (0 = starts at a quarter of conn-window and grows to half for a fast reader)
    # conn-window: 33554432                     # Connection receive window in bytes (0 = 32 MiB)
    # send-buffer: 8388608                      # Send buffer in bytes, shared by all streams of a connection (0 = 8 MiB)
    # max-streams: 1024                         # Max concurrent streams (0 = 1024)
    # max-rate: '500Mbps'                       # Outbound stream pacing cap
    # idle-timeout: 120                         # Idle timeout in seconds. Default: 120
    # keepalive: 20                             # Keepalive seconds (0 = off; defaults: plain 20, quic 27, tls 45)
    # report-interval: 0                        # Scorecard log interval in seconds (0 = off)
    # via: 'relay.example.org:15443'            # Carry-relay hop address (requires via-password)
    # via-password: '<carry-password>'          # Carry-relay shared password
    # interface-name: eth0                      # Bind outbound physical NIC to bypass local TUN
    # bind-address: '192.0.2.10'                # Bind outbound source IP
    # routing-mark: 255                         # Outbound SO_MARK routing mark
    # ext:                                      # Settings beyond the Tsubasa protocol. Default: none
    #   send-earlydata: false                   # Send data in the first packet when reconnecting. Default: false
```

A Tsubasa v2 outbound (experimental; only in packages with `-noncommercial` in the name and builds compiled with `--features tsubasa`, not for commercial use). Uses rateless GF(256) stripe streams without single-packet retransmission. Does not support `dialer-proxy`.

**`name`**: `string`

The name of the node. Required. Must be unique.

**`type`**: `string`

Required. Must be `tsubasa`.

**`server` / `port` / `servers`**: `string` / `integer` / `list of strings`

Primary server host or IP, port (`1–65535`), and optional fallback `host:port` list. When the server advertises extra ports via `FIELD_PORTS`, the client automatically prefers the alive port with the lowest observed loss.

**`password`**: `string`

Shared password (session keys derived via Argon2id). Required unless `user` is set, and must not be empty.

**`user`**: `string` | `object`

Refers to a user of the top-level [`users`](/docs/config/users/) and uses their `password`. Optional. Cannot be combined with `password`.

**`transport`**: `string`

Outer carrier transport: `udp`, `faketcp`, or `auto`. Default is `udp`.

- `udp`: sends over UDP sockets marked Don't-Fragment and clamped to the route MTU.
- `faketcp`: sends over a userspace FakeTCP state machine. Supported on Linux (`SOCK_RAW` with `CAP_NET_RAW`) and Windows x86_64 (requires Administrator and SHA-256 verified `WinDivert.dll` / `WinDivert64.sys`). Fails at config validation time on unsupported platforms.
- `auto`: starts on UDP without opening raw sockets or loading WinDivert while UDP works; if UDP fails, stalls, or loses throughput, automatically trials a FakeTCP path over 4 ticks and switches traffic to whichever carrier delivers more, returning to UDP when it recovers. Pins to `udp` with a warning when running unprivileged.

**`interface-name` / `bind-address` / `routing-mark`**: `string` / `string | list of strings` / `integer`

Outbound interface binding, source IP, and routing mark. Both UDP sockets and FakeTCP (Linux raw sockets and Windows WinDivert outbound interface indices) honor these options so tunnel packets are never recaptured by a local TUN device.

**`allow-udp`**: `boolean`

Whether inner UDP traffic is relayed. Default is `true`.

**`pq`**: `boolean`

Whether ML-KEM-768 post-quantum key upgrade is enabled. Default is `true`.

**`obfs` / `obfs-prefix` / `autotune`**: `boolean` / `string` / `integer`

Outer AES-256-CTR obfuscation, 5-byte prefix mode (`auto`, `none`, `tls`; default `auto`), and UDP prefix autotune interval in seconds. Cannot be combined with `look: quic` or `look: tls`.

**`look` / `look-name` / `hello`**: `string` / `string` / `string`

Browser handshake mimicry:

- `look: quic`: Chrome QUIC Initial / Handshake mimicry over UDP (multi-range ACKs, post-handshake completion flight, and zeroed `ShortHeader` spin bit), and browser TLS 1.3 segment mimicry on FakeTCP paths.
- `look: tls`: browser TLS 1.3 handshake and ApplicationData record mimicry, only for `transport: faketcp` (rewritten to `look: quic` with a warning when falling back to `udp` under unprivileged policy). Use `look: quic` with `transport: auto`.
- `look-name`: SNI domain sent in the ClientHello. Several can be given, separated by commas (`a.example.com,b.example.com`). When omitted, the core picks one from a built-in list of common sites, always the same one first for a given password and server; a name that the network seems to block is replaced by the next for a while. If the server uses `http-target`, set this to a domain its certificate covers.
- With `look: quic`, the handshake and the first packets of a connection are at most 1250 bytes, as in a browser's QUIC connection.
- `hello: browser`: optional. Sends two distinct X25519 key shares on the very first handshake instead of probing first contact in 310/312 one-key compatibility mode (once a server announces `CAP_TWO_KEYS`, two-key mode is remembered automatically).

**`paths` / `hop`**: `integer` / `integer`

Concurrent paths per session (`1..=16`, default `1`) and seamless make-before-break session rotation period in seconds (default off; jitters by `± hop/3`).

When streams are open and the server stops answering over UDP (a lost port mapping, a flow cut by the network), the core moves to a new session and source port after about 2 seconds. Open streams go on; `hop` is not needed for this.

**`calibrate` / `pmtu` / `mtu` / `window` / `policy`**: `boolean` / `boolean` / `integer` / `string` / `string`

Post-handshake drop-window calibration toggle, PMTU discovery toggle, max outer payload (default `1320`, trimmed by 20 B on IPv6 and 12 B on FakeTCP), drop window (`'none'`, `'auto'`, or `'lo-hi'`), and shaping policy (`auto`, `pad-up`, `split`, `pad-only`).

**`tail-repair` / `stream-window` / `conn-window` / `send-buffer` / `max-streams` / `max-rate`**: `boolean` / `integer` / `string`

Proactive stripe tail repair, receive windows, send buffer, max concurrent streams, and rate cap (same semantics as [Tsubasa inbound](/docs/config/inbounds/tsubasa/)).

**`idle-timeout` / `keepalive` / `report-interval`**: `integer`

Idle timeout in seconds (default `120`), keepalive interval in seconds (`0` disables; defaults to `20` plain, `27` under `look: quic`, and `45` under `look: tls`), and scorecard log interval in seconds.

**`via` / `via-password`**: `string`

Upstream Tsubasa carry-relay `host:port` and password, matching a relay server's `carry-listen` and `carry-password`.

**`ext`**: [`object`](#ext)

Settings beyond the Tsubasa protocol. Optional.

## `ext`

```yaml
ext:
  send-earlydata: false                   # Send data in the first packet when reconnecting. Default: false
```

Settings beyond the Tsubasa protocol, which the official Tsubasa does not support. Both ends must enable them. If only one does, the connection works as normal Tsubasa.

**`send-earlydata`**: `boolean`

Whether to skip the handshake when reconnecting and send data in the first packet. Default: `false`. The first connection still uses a normal handshake. On later ones, the first reply arrives after about one round trip with `transport: udp`. `faketcp` still needs its TCP handshake first.

If the server does not know the ticket, for example after a restart, the client falls back to a normal handshake and sends the data again. Nothing is lost or duplicated, but this one connection is slower.

A normal handshake is still used through a `via` relay, and for `look: quic` or `look: tls` over FakeTCP, because a TLS connection has to begin with a `ClientHello`.

With `look: quic`, such a connection has no QUIC handshake. It looks like an existing QUIC connection that moved to another port.
