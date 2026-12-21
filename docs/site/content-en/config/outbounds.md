---
title: outbounds
sidebar_position: 15
---

# outbounds

```yaml
outbounds:
  - name: corp-socks
    type: socks5
    server: proxy.example.org
    port: 1080
    interface-name: eth0
    bind-address: ['198.51.100.2', '2001:db8::2']
    routing-mark: 2026
    dialer-proxy: DIRECT
    allowed-dialer-group: [pool]
```

Outbound node list. `DIRECT` and `REJECT` are always built-in and may be overridden by name.

| `type` | Reference |
| --- | --- |
| `direct` / `reject` / `http` / `https` / `socks5` | Sections below |
| `ss` / `ss2022` | [Shadowsocks](/docs/protocols/shadowsocks/) |
| `hy2` | [Hysteria 2](/docs/protocols/hysteria2/) |
| `vless` | [VLESS / DirTLS](/docs/protocols/dirtls/) |
| `adtp-*` | [ADTP](/docs/protocols/adtp/) |

## Common Fields

**`name`**: `string`

Required unique node name.

**`type`**: `string`

Required protocol: `direct` | `reject` | `http` | `https` | `socks5` | `ss` | `ss2022` | `hy2` | `vless`.

**`server`**: `string`

Required for proxy outbounds. Hostname or unbracketed IP.

**`port`**: `u16`

Required for proxy outbounds (`1..=65535`).

**`interface-name`**: `string`

Optional (except `reject`). `1..=15` byte interface name for `SO_BINDTODEVICE` (`CAP_NET_RAW`).

**`bind-address`**: `string` | `[string]`

Optional (except `reject`). Single unicast IP or `[ipv4, ipv6]`; single-stack strictly filters target family (`AddrNotAvailable` on mismatch).

**`routing-mark`**: `u32`

Optional (except `reject`). Overrides process-level `SO_MARK` (`1..=2147483647`).

**`dialer-proxy`**: `string`

Optional upstream outbound or `dialer` group name (`null` forbidden). Forbidden on `direct`, `reject`, and `adtp-*`. See [groups](/docs/config/group/#dialer-proxy--allowed-dialer-group).

**`allowed-dialer-group`**: `[string]`

Optional whitelist for `PUT /dialers/{name}`; `[]` forbids runtime overrides (`null` forbidden).

## Direct

```yaml
outbounds:
  - name: DIRECT
    type: direct
    enable-tfo: false
    happy-eyeballs:
      enable: true
      try-delay-ms: 250
      enable-prioritize-ipv6: true
      interleave: 1
      max-concurrent-try: 4
```

Connects directly via physical sockets. Resolves `dns.hosts` → `dns.ns` (or system resolver), filtering out Fake-IP ranges.

**`enable-tfo`**: `bool`

Default `false`. Enables `TCP_FASTOPEN_CONNECT` on Linux/Android.

**`happy-eyeballs`**: [HappyEyeballsObject](#happyeyeballsobject)

Optional RFC 8305 dual-stack racing settings.

### HappyEyeballsObject

```yaml
happy-eyeballs:
  enable: true
  try-delay-ms: 250
  enable-prioritize-ipv6: true
  interleave: 1
  max-concurrent-try: 4
```

**`enable`**: `bool`

Default `true` (`false` dials serially and ignores remaining fields).

**`try-delay-ms`**: `u64`

Default `250` (`10..=5000` ms).

**`enable-prioritize-ipv6`**: `bool`

Optional; defaults to `dns.prefer`.

**`interleave`**: `usize`

Default `1` (`1..=8`).

**`max-concurrent-try`**: `usize`

Default `4` (`1..=16`).

## Reject

```yaml
outbounds:
  - name: REJECT
    type: reject
```

Drops all TCP/UDP flows with `route rejected`. Accepts no binding or private fields.

## HTTP

```yaml
outbounds:
  - name: corp-http
    type: http
    server: proxy.example.org
    port: 8080
    auth:
      username: app
      password: '<password>'
```

Upstream HTTP/1.1 `CONNECT` proxy (TCP only).

**`auth`**: [AuthObject](#authobject)

Optional Basic credentials (mutually exclusive with `user`).

**`user`**: `string` | `object`

Optional reference to top-level `users`.

### AuthObject

```yaml
auth:
  username: app
  password: '<password>'
```

**`username`**: `string`

Required username.

**`password`**: `string`

Required password.

## HTTPS

```yaml
outbounds:
  - name: corp-https
    type: https
    server: proxy.example.org
    port: 8443
    auth:
      username: app
      password: '<password>'
    tls:
      server-name: proxy.example.org
      ca-file: ./certs/ca.pem
```

TLS-wrapped upstream HTTP/1.1 `CONNECT` proxy (TCP only).

**`auth`**: [AuthObject](#authobject)

Optional Basic credentials.

**`user`**: `string` | `object`

Optional reference to top-level `users`.

**`tls`**: [TlsObject](#tlsobject)

Optional client TLS settings.

### TlsObject

```yaml
tls:
  server-name: proxy.example.org
  ca-file: ./certs/ca.pem
```

**`server-name`**: `string`

Optional SNI and verification hostname; defaults to `server`.

**`ca-file`**: `string`

Optional PEM CA path added to built-in WebPKI roots.

## SOCKS5

```yaml
outbounds:
  - name: corp-socks
    type: socks5
    server: proxy.example.org
    port: 1080
    auth:
      username: app
      password: '<password>'
```

Upstream SOCKS5 proxy supporting TCP `CONNECT` and `UDP ASSOCIATE`.

**`auth`**: [AuthObject](#authobject)

Optional RFC 1929 credentials.

**`user`**: `string` | `object`

Optional reference to top-level `users`.
