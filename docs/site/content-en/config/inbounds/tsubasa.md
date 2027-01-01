---
title: Tsubasa inbound
sidebar_label: Tsubasa
sidebar_position: 14.082
description: Tsubasa v2 listener with UDP, Linux FakeTCP, and browser QUIC / TLS 1.3 mimicry.
tag: inbounds
---

# Tsubasa inbound

```yaml typical
inbounds:
  - name: local-tsubasa
    type: tsubasa
    listen: '0.0.0.0:443'
    password: '<password>'
    transport: auto
    look: quic
    look-site: 'cover.example.org:443'
```

```yaml full
inbounds:
  - name: local-tsubasa                         # Unique name. Required
    type: tsubasa                               # Required (needs --features tsubasa at build time)
    listen: '0.0.0.0:443'                       # IP:port or a list. Required
    # interface-name: eth0                      # Bind to an interface. Default: not bound
    password: '<password>'                      # Required unless users is set
    # users:                                    # Multi-user credential list
    #   - name: alice
    #     password: '<password>'
    #   - user: bob                             # Or refer to the top-level users
    # transport: udp                            # udp | faketcp | auto (faketcp/auto are Linux-only). Default: udp
    # ports: '15300-15310'                      # Extra ports or ranges (up to 64 total ports)
    # workers: 1                                # Linux SO_REUSEPORT receive loops per port. Default: 1
    # allow-udp: true                           # Relay inner UDP. Default: true
    # pq: true                                  # ML-KEM-768 post-quantum upgrade. Default: true
    # obfs: false                               # Outer AES-256-CTR obfuscation. Default: false
    # obfs-prefix: auto                         # auto | none | tls. Default: auto
    # look: none                                # none | quic | tls. Default: none
    # look-site: 'cover.example.org:443'        # Cover target for unauthenticated UDP/TCP probes, or http-target
    # http-target:                              # Instead of look-site: own certificate, HTTP site behind it (requires look: quic or tls)
    #   dest: '127.0.0.1:8080'                  # The HTTP site: host:port, local port, or Unix socket. Required
    #   cert-file: /etc/ssl/cover.crt           # Certificate chain PEM, or inline PEM lines in cert. Required
    #   key-file: /etc/ssl/cover.key            # Private key PEM, or inline PEM lines in key. Required
    #   host: www.example.org                   # Host of every request. Default: the visitor's
    #   alpn: [h2, http/1.1]                    # ALPN for FakeTCP TLS, only h2 and http/1.1. Default: [h2, http/1.1]
    # mtu: 1320                                 # Max outer wire payload in bytes. Default: 1320
    # window: '300-600'                         # Drop-size window (lo-hi or none)
    # policy: auto                              # auto | pad-up | split | pad-only. Default: auto
    # tail-repair: true                         # Proactive stripe tail repair. Default: true
    # stream-window: 8388608                    # Per-stream receive window in bytes (0 = starts at a quarter of conn-window and grows to half for a fast reader)
    # conn-window: 33554432                     # Connection receive window in bytes (0 = 32 MiB)
    # send-buffer: 8388608                      # Send buffer in bytes, shared by all streams of a connection (0 = 8 MiB)
    # max-streams: 1024                         # Max concurrent streams (0 = 1024)
    # max-rate: '500Mbps'                       # Shared outbound stream pacing cap (e.g. 100M, 1Gbps)
    # idle-timeout: 120                         # Stream idle timeout in seconds. Default: 120
    # report-interval: 0                        # Scorecard log interval in seconds (0 = off)
    # carry-listen: '0.0.0.0:15443'             # Carry-relay UDP ingress address (requires carry-password)
    # carry-password: '<carry-password>'        # Carry-relay shared password
    # ext:                                      # Settings beyond the Tsubasa protocol. Default: none
    #   send-earlydata: false                   # Give out one-time tickets and accept data in the first packet. Default: false
```

A Tsubasa v2 inbound (experimental; only in packages with `-noncommercial` in the name and builds compiled with `--features tsubasa`, not for commercial use). The server automatically detects whether each client speaks plain, obfuscated, QUIC mimicry, or FakeTCP TLS 1.3 record mimicry and answers in the same framing.

**`name`**: `string`

The name of the inbound. Required. Must be unique. Referenced by `IN-NAME` and `proxy.tun.inbound`.

**`type`**: `string`

Required. Must be `tsubasa`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to via `SO_BINDTODEVICE` (`1–15` bytes). Optional. Requires `CAP_NET_RAW`.

**`password` / `users`**: `string` / `list of objects`

Shared password or multi-user list. At least one must be configured and every password must be non-empty. Each entry in `users` accepts `password` and an optional `name`, or refers to a user of the top-level [`users`](/docs/config/users/) with `user` and uses their `password`. The shared `password` cannot be set together with such references.

**`transport`**: `string`

Outer carrier transport: `udp`, `faketcp`, or `auto`. Default is `udp`.

- `udp`: listens on UDP sockets only.
- `faketcp`: listens on Linux FakeTCP (a kernel TCP listener paired with `SO_ATTACH_FILTER` and `TCP_REPAIR` connection takeover, adding zero host firewall rules). Requires Linux with `CAP_NET_RAW` and `CAP_NET_ADMIN`; configuring it on non-Linux platforms fails during config validation.
- `auto`: listens on both UDP and Linux FakeTCP on the same ports so `transport: auto` clients can switch seamlessly. If the TCP port is already in use by another program, the inbound logs a warning and serves over UDP alone; when privileges are missing it falls back to `udp` per [`config.on-unprivileged`](/docs/config/config/#on-unprivileged) (whenever falling back to `udp`, `look: tls` is rewritten to `look: quic` with a warning).

**`ports`**: `string`

Additional listen ports or ranges besides `listen` (such as `'15300-15310'` or `'15300,15310-15312'`), up to `64` unique ports in total. Announced to authenticated clients via `FIELD_PORTS`.

**`workers`**: `integer`

Number of `SO_REUSEPORT` UDP receive workers per port on Linux. Optional. Default is `1`.

**`allow-udp`**: `boolean`

Whether inner UDP relay associations are permitted. Default is `true`.

**`pq`**: `boolean`

Whether ML-KEM-768 post-quantum key upgrade is enabled. Default is `true` (always active inline in 1 RTT under `look: quic` or `look: tls`).

**`obfs` / `obfs-prefix`**: `boolean` / `string`

Outer AES-256-CTR obfuscation and its 5-byte prefix mode (`auto`, `none`, `tls`; default `auto` selects `none` on UDP and `0x17 0x03 0x03` TLS record headers on FakeTCP). Cannot be combined with `look: quic`.

**`look`**: `string`

Outer protocol mimicry mode: `none`, `quic`, or `tls`. Default is `none`. `look: tls` requires `transport` to be `faketcp` or `auto`.

**`look-site`**: `string`

Cover target (`host:port`) for unauthenticated traffic, mutually exclusive with `http-target`. Over UDP, stranger QUIC long-header and short-header packets are relayed within a 3× amplification limit (late short-header packets belonging to an expired authenticated session are dropped locally and never forwarded to `look-site`); over FakeTCP, unauthenticated kernel TCP connections are handed off intact from byte 0 without exposing proxy identity. When configured as a domain name, it must resolve to a public internet IP (private, loopback, and special-purpose ranges are rejected); explicit IP literals configured directly by the administrator (including `127.0.0.1:8443` or `[::1]:8443` for a local web server) remain allowed. When neither `look-site` nor `http-target` is set, the server falls back to `<client-SNI>:443` learned from authenticated client handshakes when it resolves to a public internet IP (cached with a TTL; stranger UDP short-header packets reuse only non-expired cached entries and never trigger DNS lookups on the receive path).

**`http-target`**: `object`

Answers unauthenticated traffic instead of `look-site`. Mutually exclusive with `look-site`, and requires `look: quic` or `look: tls` (`look: none` is rejected). The server answers strangers with its own certificate and private key (HTTP/3 over UDP; `h2` or `http/1.1` over TLS on FakeTCP, while connections that do not start with TLS are handled as plain HTTP; both UDP and TCP answer when `transport: auto`) and reverse-proxies their requests to an ordinary HTTP site:

- `dest`: the HTTP site, as `host:port`, a local port, or a Unix socket. Required.
- `cert-file` / `cert`: the certificate chain. `cert-file` is a PEM file path (resolved relative to the configuration file's directory), `cert` a list of inline PEM lines. Required; set exactly one.
- `key-file` / `key`: the private key, written the same way. Required; set exactly one.
- `host`: replaces the `Host` of every request. Optional. By default the visitor's `Host` (`:authority` on HTTP/2 and HTTP/3) is kept.
- `alpn`: TLS ALPN offered on FakeTCP, only `h2` and `http/1.1`. Default value is `[h2, http/1.1]`. Requests to `dest` always use HTTP/1.1.

Set the clients' `look-name` to a domain covered by the certificate. If `dest` cannot be reached, visitors receive `502`.

**`mtu` / `window` / `policy`**: `integer` / `string` / `string`

Maximum outer payload size (default `1320`, range `256..=1472`), drop-size evasion window (e.g. `'300-600'`), and shaping policy (`auto`, `pad-up`, `split`, `pad-only`; default `auto`).

**`tail-repair`**: `boolean`

Whether proactive forward-erasure repair packets are sent at the end of stripes. Default is `true`.

**`stream-window` / `conn-window` / `send-buffer` / `max-streams`**: `integer`

Per-stream receive window (by default it begins at a quarter of `conn-window` and grows to half of it for a stream that is read fast; a value given here stays fixed), connection receive window (default `32 MiB`), send buffer shared by all streams of a connection (default `8 MiB`), and max concurrent streams (default `1024`). `0` or omitted keeps the defaults.

**`max-rate`**: `string`

Shared wire pacing cap across streams in bits per second (such as `'100M'`, `'500Mbps'`, `'1G'`). Optional.

**`idle-timeout` / `report-interval`**: `integer`

Stream idle timeout in seconds (default `120`) and periodic scorecard log interval in seconds (default off).

**`carry-listen` / `carry-password`**: `string`

UDP ingress address (`IP:port`) and outer password for multi-hop carry-relay chains. Both must be set together.

**`ext`**: [`object`](#ext)

Settings beyond the Tsubasa protocol. Optional.

## `ext`

```yaml
ext:
  send-earlydata: false                   # Give out one-time tickets and accept data in the first packet. Default: false
```

Settings beyond the Tsubasa protocol, which the official Tsubasa does not support. Both ends must enable them. If only one does, the connection works as normal Tsubasa.

**`send-earlydata`**: `boolean`

Whether to accept data that clients send in the first packet. Default: `false`. When enabled, the server gives clients one-time tickets over sessions that are up. With one, the next connection needs no handshake, and its first packet can carry data. Each ticket is good for one session, so recorded packets cannot be replayed. Tickets are kept only in memory, for up to 24 hours, and are lost when the server restarts.
