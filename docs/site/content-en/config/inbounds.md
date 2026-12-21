---
title: inbounds
sidebar_position: 14
---

# inbounds

```yaml
inbounds:
  - name: local-mixed
    type: mixed
    listen: '127.0.0.1:17897'
    interface-name: eth0
    users:
      - username: my-username
        password: my-password
```

Required non-empty list of inbound listeners. All inbounds enforce `deny_unknown_fields` and forbid `bind-address`.

| `type` | Reference |
| --- | --- |
| `http` / `https` / `socks5` / `mixed` / `tproxy` | Sections below |
| `ss` / `ss2022` | [Shadowsocks](/docs/protocols/shadowsocks/) |
| `hy2` | [Hysteria 2](/docs/protocols/hysteria2/) |
| `vless` | [VLESS / DirTLS](/docs/protocols/dirtls/) |
| `adtp-*` | [ADTP](/docs/protocols/adtp/) |

## Common Fields

**`name`**: `string`

Required unique identifier referenced by `IN-NAME`, `proxy.tun.inbound`, and `proxy.system-proxy.inbound`.

**`type`**: `string`

Required protocol: `http` | `https` | `socks5` | `mixed` | `tproxy` | `ss` | `ss2022` | `hy2` | `vless`.

**`listen`**: `string`

Required `IP:port`. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

Optional `1..=15` byte interface name for `SO_BINDTODEVICE` (`CAP_NET_RAW`). Distinct interfaces may share the same port.

**`users`**: \[[UserObject](#userobject)\]

Optional authentication list; unauthenticated when omitted.

### UserObject

```yaml
inbounds:
  - # ...
    users:
      - username: my-username
        password: my-password
      - user: alice
      - user: { id: 7 }
```

**`username`**: `string`

Inline username (mutually exclusive with `user`).

**`password`**: `string`

Inline password (mutually exclusive with `user`).

**`user`**: `string` | `{ name: string }` | `{ id: string | uint64 }`

Reference to a top-level `users` entry.

## HTTP

```yaml
inbounds:
  - name: local-http
    type: http
    listen: '127.0.0.1:17890'
    users:
      - username: my-username
        password: my-password
```

HTTP/1.1 and `CONNECT` proxy (TCP only). Returns `407` on auth failure and `502` on dial failure (never falls back to direct).

**`users`**: \[[UserObject](#userobject)\]

Optional Basic auth list (`username` cannot contain `:`).

## HTTPS

```yaml
inbounds:
  - name: local-https
    type: https
    listen: '127.0.0.1:17892'
    tls:
      cert: ./certs/fullchain.pem
      key: ./certs/key.pem
    users:
      - username: my-username
        password: my-password
```

TLS-wrapped HTTP/1.1 and `CONNECT` proxy (TCP only). Only `type: https` accepts `tls`.

**`tls`**: [TlsObject](#tlsobject)

Required server certificate and private key.

**`users`**: \[[UserObject](#userobject)\]

Optional Basic auth list.

### TlsObject

```yaml
tls:
  cert: ./certs/fullchain.pem
  key: ./certs/key.pem
```

**`cert`**: `string`

Required PEM certificate chain path (relative to YAML directory).

**`key`**: `string`

Required PEM private key path (relative to YAML directory).

## SOCKS5

```yaml
inbounds:
  - name: local-socks
    type: socks5
    listen: '127.0.0.1:17891'
    users:
      - username: my-username
        password: my-password
```

Supports TCP `CONNECT` and `UDP ASSOCIATE`. Handshake timeout `30s`; max `64` UDP target sessions per control connection; `60s` idle timeout.

**`users`**: \[[UserObject](#userobject)\]

Optional RFC 1929 auth list (`username` and `password` must be `1..=255` bytes).

## Mixed

```yaml
inbounds:
  - name: local-mixed
    type: mixed
    listen: '127.0.0.1:17897'
    users:
      - username: my-username
        password: my-password
```

Detects SOCKS5 on first byte `0x05`; otherwise handles HTTP/1.1.

**`users`**: \[[UserObject](#userobject)\]

Optional auth list (`username` excludes `:` and is `1..=255` bytes).

## TPROXY

```yaml
inbounds:
  - name: local-tproxy
    type: tproxy
    listen: '127.0.0.1:17899'
    enable-tcp: true
    enable-udp: true
    max-udp-sessions: 2048
    enable-endpoint-independent-nat: false
```

Linux / Android only (`IP_TRANSPARENT` / `IPV6_TRANSPARENT` and `IP_RECVORIGDSTADDR`). Requires `CAP_NET_ADMIN`.

> Note: Maintain matching `ip rule`, `ip route local 0.0.0.0/0 dev lo`, and `nftables` `tproxy` rules externally while bypassing `routing-mark`.

**`enable-tcp`**: `bool`

Default `true`. At least one of `enable-tcp` or `enable-udp` must be enabled.

**`enable-udp`**: `bool`

Default `true`. Reply sockets automatically apply `SO_MARK` (pool limit `256`).

**`max-udp-sessions`**: `usize`

Default `2048` (`>= 1`).

**`enable-endpoint-independent-nat`**: `bool`

Default `false`. Enables Fullcone NAT for direct-IP UDP sessions.
