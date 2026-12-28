---
title: NaiveProxy outbound
sidebar_position: 9.5
---

# NaiveProxy outbound

Connects to a [NaiveProxy](/docs/protocols/naive/) server.

```yaml
outbounds:
  - name: naive-out
    type: naive
    server: example.com
    port: 443
    username: alice
    password: '<password>'
    tls:
      server-name: example.com
    # quic: false
    # insecure-concurrency: 1
    # padding: true
    # allow-udp: true
```

## Options

**`server`**: `string` / **`port`**: `integer`

Address and port of the server. Required.

**`username`** / **`password`**: `string`

Login credentials; when set, both are required and must be non-empty. `auth: { username, password }` or `user` (referring to top-level [`users`](/docs/config/users/)) works too, and cannot be combined.

**`quic`**: `boolean`

Uses HTTP/3. Default: `false`, which means HTTP/2.

**`quic-congestion-control`**: `'cubic'` | `'bbr'` | `'reno'`

Congestion control for HTTP/3. Default: `'cubic'`.

**`insecure-concurrency`**: `integer`

Number of connections used at the same time, from `1` to `64`. Default: `1`. More connections make the traffic easier to recognize.

**`connection-rotation-interval`**: `integer` | `string`

Replaces a connection after this time, such as `30m`. Optional. Default: never.

**`padding`**: `boolean`

Whether to negotiate padding. Default: `true`.

**`extra-headers`**: `object`

HTTP headers added to `CONNECT` requests. Optional.

**`allow-udp`**: `boolean`

Whether to forward UDP. Default: `true`. The server must support UDP over TCP.

**`udp-over-tcp`**: `boolean` | `{ enabled, version }`

UDP over TCP settings. `version` is `1` or `2`. Default: enabled with version `2`.

**`stream-receive-window`** / **`connection-receive-window`**: `integer` | `string`

Receive windows of one request and of the whole connection. Defaults: 6 MiB and 15 MiB.

**`tls`**: `object`

TLS client options: `server-name`, `alpn`, `ca-file`, `ca`, `pin-sha256`, `client-cert-file`, `client-key-file`, `client-cert`, `client-key`, `ech-config`, `disable-sni`, `disable-cert-verify`.

**`tfo`**: `boolean | 'auto'`

Whether to enable TCP Fast Open. Effective on Linux and Android. Default: `false`.

**`happy-eyeballs`**: [`object`](/docs/config/outbounds/direct/#happy-eyeballs)

Dual-stack concurrent dialing options (`enable`, `try-delay-ms`, `ipver-prefer`, `interleave`, `max-concurrent-try`). Optional, enabled by default.

**`tcp-congestion`**: [`object`](/docs/config/outbounds/vless/#transport-config-tcp-congestion)

TCP congestion control of outbound TCP connections. Optional. Keeps the system default when omitted.
