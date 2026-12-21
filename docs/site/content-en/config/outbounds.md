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
| `ss` / `ss2022` | [Shadowsocks](#shadowsocks) |
| `hy2` | [Hysteria 2](#hysteria-2) |
| `vless` | [VLESS](#vless) |
| `adtp-*` | [ADTP](#adtp) |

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

## Shadowsocks

```yaml
outbounds:
  - name: upstream-ss
    type: ss
    server: ss.example.org
    port: 8388
    cipher: chacha20-ietf-poly1305
    password: '<password>'
    enable-udp: true
    udp-over-tcp: false

  - name: upstream-ss2022
    type: ss2022
    server: ss2022.example.org
    port: 8389
    cipher: 2022-blake3-aes-256-gcm
    password: '<Base64 key>'
```

`ss` is SIP004 AEAD and `ss2022` is SIP022; fields are shared. Protocol details: [Shadowsocks](/docs/protocols/shadowsocks/).

**`cipher`**: `string`

Required. Same values as the inbound:

- `ss`: standard `aes-128-gcm` | `aes-256-gcm` | `chacha20-ietf-poly1305`; Calibox-only `none` | `plain` | `chacha8-lite` | `chacha8-ietf-poly1305` | `chacha12-ietf-poly1305`.
- `ss2022`: standard `2022-blake3-aes-128-gcm` | `2022-blake3-aes-256-gcm` | `2022-blake3-chacha20-poly1305`; Calibox-only `2022-blake3-none` | `2022-blake3-chacha8-lite` | `2022-blake3-chacha8-poly1305` | `2022-blake3-chacha12-poly1305`.

> Note: Calibox-only suites only work between two Calibox endpoints; `ss2022` requires synchronized clocks.

**`password`**: `string`

Shared password for `ss`; Base64 master key for `ss2022`. Mutually exclusive with `user`.

**`user`**: `string` | `object`

Optional. References top-level `users`. Mutually exclusive with `password`.

**`enable-udp`**: `bool`

Default `true`.

**`enable-tfo`**: `bool`

Default `false`.

**`udp-over-tcp`**: `bool` | `u8` | `object`

Default `false`. `true` | `1` | `2` | `{ enabled: true, version: 2 }`. `adtp-*` transports always use UoT v2.

**`udp-over-tcp-version`**: `u8`

Optional. With `udp-over-tcp: true`: `1` | `2` (default `2`).

**`transport`**: [SsClientTransportObject](#ssclienttransportobject)

Optional. Defaults to `tcp`.

### SsClientTransportObject

```yaml
transport:
  type: ws-plug-v2ray
  config:
    host: ws.example.org
    path: /ws
    tls: true
```

**`type`**: `string`

- `tcp`: default.
- `tcp-plug-obfs`: simple-obfs. `config`: `mode` (`http` | `tls`), `host`, `uri`.
- `ws-plug-v2ray`: v2ray-plugin. `config`: `host`, `path`, `tls`, `headers`, `skip-cert-verify`, `mux` (`false` only).
- `tcp-plug-sip003`: external plugin. `config`: `plugin`, `opts`. Does not support `interface-name`, `bind-address`, or `dialer-proxy`.
- `adtp-udp` | `adtp-ftcp-mimic` | `adtp-ftcp-tun`: see [ADTP](#adtp); no `dialer-proxy`.

## Hysteria 2

```yaml
outbounds:
  - name: upstream-hy2
    type: hy2
    server: hy2.example.org
    port: 443
    password: '<auth password>'
    sni: hy2.example.org
    ports: '443,20000-20010'
    hop-interval: 30
    enable-zero-rtt: false
    quic:
      congestion: bbr
      bbr-profile: aggressive
```

Hysteria 2 outbound. Protocol details: [Hysteria 2](/docs/protocols/hysteria2/).

**`password`**: `string`

Required (or use `user`). Auth password.

**`sni`**: `string`

Optional. TLS SNI; defaults to `server`.

**`alpn`**: `[string]`

Default `[h3]`.

**`ca`**: `string`

Optional. Custom root CA PEM path; mutually exclusive with `disable-cert-verify: true`.

**`disable-cert-verify`**: `bool`

Default `false`.

**`pin-sha256`**: `string`

Optional. Extra check against the server leaf certificate SHA-256 fingerprint (hex).

**`client-cert-file` / `client-key-file`**: `string`

Optional, as a pair. mTLS client certificate; inline `client-cert` / `client-key` also work.

**`ech-config`**: `string`

Optional. Base64 ECHConfigList; disables Chrome Parrot.

**`security`**: `object`

Default `{ type: none }`. Or `{ type: obfs, config: { type: salamander, password, max-packet-size } }`, matching the server.

**`ports`**: `string`

Optional. Port hopping targets, e.g. `'443,20000-20010'`.

**`hop-interval`**: `u64`

Default `30`. Hop interval in seconds (`>= 5`); requires `ports`.

**`enable-udp`**: `bool`

Default `true`.

**`enable-zero-rtt`**: `bool`

Default `false`. With a session ticket, the auth request and first-packet data are sent with the `ClientHello`; if early data is rejected, it is resent once (up to `64 KiB`) after the full handshake. Disables Chrome Parrot.

**`quic`**: `object`

Optional. Same fields as the inbound [QuicObject](/docs/config/inbounds/#quicobject). On the client, `disable-chrome-parrot` defaults to `false` (Chrome QUIC fingerprinting on).

## VLESS

```yaml
outbounds:
  - name: upstream-vless
    type: vless
    server: vless.example.org
    port: 443
    uuid: '<UUID>'
    transport:
      type: dirtls-reality-vision
      config:
        server-name: cover.example.org
        public-key: '<X25519 public key>'
        short-id: '<short id>'
        splice-secret: '<shared splice secret>'
```

VLESS outbound. Protocol details: [VLESS / DirTLS](/docs/protocols/dirtls/).

**`uuid`**: `string`

Required (or use `user`).

**`encryption`**: `string`

Default `none`. Or `mlkem768x25519plus.<native|xorpub|random>....` post-quantum inner encryption.

**`xudp-reuse-mode`**: `string`

Default `source`. `source` (reuse by source) | `multi-session` (pooled sessions).

**`xudp-max-sessions`**: `u16`

Default `16`. `multi-session` only, `1..=65535`.

**`enable-udp`**: `bool`

Default `true`.

**`enable-tfo`**: `bool`

Default `false`.

**`transport`**: `object`

Optional; defaults to raw `tcp`. `type` values match the inbound: `dirtls-reality-vision` | `reality-vision` | `tls` | `ws` | `wss` | `xhttp` | `tcp` | `adtp-*`.

- `dirtls-reality-vision` / `reality-vision`: see [RealityClientObject](#realityclientobject).
- `tls`: `server-name`, `ca-file` / `ca`, `alpn`, `ech-config`, `client-cert-file`, `client-key-file`, `disable-cert-verify`.
- `ws` / `wss`: `path`, `headers`, `max-early-data`, `early-data-header-name`; `wss` adds `tls` (same fields as above).
- `xhttp`: `host`, `path`, `mode`, `x-padding-bytes`, `xmux`, `download-settings` (split up/down), `tls`.
- `adtp-*`: see [ADTP](#adtp).

### RealityClientObject

```yaml
config:
  flow: xtls-rprx-vision-udp443
  server-name: cover.example.org
  public-key: '<X25519 public key>'
  short-id: '<short id>'
  splice-secret: '<shared splice secret>'
  enable-x25519mlkem768: true
  vision-seed:
    packets: 2
    scheme: ['0=128-256', 'stop=2']
  tcp-congestion:
    algorithm: bbr
    prefer: ebpf
    bbr-profile: standard
    warm-start: true
```

`transport.config` for `dirtls-reality-vision` / `reality-vision`.

**`server-name`**: `string`

Required. Borrowed target SNI.

**`public-key`**: `string`

Required. Server X25519 public key (Base64URL).

**`short-id`**: `string`

Even-length hex, `0..=16` chars.

**`splice-secret`**: `string`

Required for `dirtls-reality-vision`; must be omitted for `reality-vision`.

**`flow`**: `string`

Default `xtls-rprx-vision-udp443` (allows UDP/443) | `xtls-rprx-vision` (blocks UDP/443).

**`enable-x25519mlkem768`**: `bool`

Default `false`. Offers X25519MLKEM768 hybrid key exchange first in the ClientHello.

**`mldsa65-verify`**: `string`

Optional. ML-DSA-65 public key (Base64URL) for verifying the server's post-quantum signature.

**`client-fingerprint`**: `string`

Default `chrome` (only `chrome` is supported).

**`client-ver`**: `string`

Optional. Written into the SessionId for the server's `ver-limit` check.

**`vision-seed`**: `object`

Optional. Same fields as the inbound [VisionSeedObject](/docs/config/inbounds/#visionseedobject).

**`tcp-congestion`**: [TcpCongestionObject](/docs/config/inbounds/#tcpcongestionobject)

Optional. Outbound per-connection TCP congestion control (supported on both `dirtls-reality-vision` and `reality-vision`; same fields and 20 `bbr-overrides` as inbound): omitted defaults to `algorithm: bbr` on `dirtls-reality-vision` and keeps the OS default on `reality-vision`.

## ADTP

```yaml
outbounds:
  - name: vless-adtp
    type: vless
    server: relay.example.org
    port: 8443
    uuid: '<UUID>'
    transport:
      type: adtp-ftcp-mimic
      config:
        cipher: none
        mode: fec
        dial: 0
        startup: normal
```

ADTP is a `transport` for `ss` / `ss2022` / `vless` outbounds and does not support `dialer-proxy`. This section covers the client-side `transport.config`. Fields shared with the server (`cipher`, `mode`, `dial`, `startup`, `startup-overrides`, `fec`, `congestion` including `warm-start`/`rx-warm-start`/`ml-startup`, `mtu`, `ebpf-*`, `tun-*`, `max-streams`, `keepalive-interval-sec`, `idle-timeout-sec`, `path-cache-capacity`, `path-cache-ttl-secs`, `algo-switch-caps`, `supported-versions`, `perf`, etc.) are described in the inbound [ADTP](/docs/config/inbounds/#adtp) section. Protocol details: [ADTP](/docs/protocols/adtp/).

**`psk`**: `string`

Optional. 32-byte pre-shared key; required when `cipher` is not `none`.

**`bind-addr`**: `string`

Optional. Local bind address and source port.

**`enable-zero-rtt`**: `bool`

Default `true`. Sends 0-RTT first packets.

**`max-pool-connections`**: `u32`

Default `1`. Number of underlying ADTP connections in the pool.

**`handshake-timeout-ms`**: `u64`

Default `5000` (`>= 100`).

**`protocol-version`**: `u8`

Default `1`.

> Tip: without privileges, [`config.on-unprivileged`](/docs/config/config/#onunprivilegedobject) chooses between failing, falling back to `adtp-udp`, falling back to TCP, or disabling the node.
