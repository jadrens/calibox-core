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

A list of outbound nodes. `DIRECT` and `REJECT` are always built in and can be overridden by name.

| `type` | Reference |
| --- | --- |
| `direct` / `reject` / `http` / `https` / `socks5` | Sections below |
| `ss` / `ss2022` | [Shadowsocks](#shadowsocks) |
| `hy2` | [Hysteria 2](#hysteria-2) |
| `vless` | [VLESS](#vless) |
| `adtp-*` | [ADTP](#adtp) |

## Common Fields

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

The protocol of the outbound. Required. Available values: `direct`, `reject`, `http`, `https`, `socks5`, `ss`, `ss2022`, `hy2`, `vless`.

**`server`**: `string`

The hostname or IP address of the server. IPv6 addresses are written without brackets. Required for proxy outbounds.

**`port`**: `u16`

The port of the server. Required for proxy outbounds. The valid range is `1..=65535`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1..=15` bytes long. Optional. Requires `CAP_NET_RAW`. Not available for `reject`.

**`bind-address`**: `string` | `[string]`

The local address to bind to. Accepts one unicast IP or `[ipv4, ipv6]`. Optional. Not available for `reject`.

When only one address family is configured, targets of the other family fail with `AddrNotAvailable`.

**`routing-mark`**: `u32`

The `SO_MARK` of this outbound, which overrides the process-level mark. Optional. The valid range is `1..=2147483647`. Not available for `reject`.

**`dialer-proxy`**: `string`

The upstream outbound or `dialer` group used to reach this outbound. Optional. `null` is not allowed. Not available for `direct`, `reject` and `adtp-*`. See [groups](/docs/config/group/#dialer-proxy--allowed-dialer-group).

**`allowed-dialer-group`**: `[string]`

The `dialer` groups that `PUT /dialers/{name}` may select for this outbound. Optional. `[]` forbids runtime overrides, and `null` is not allowed.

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

Connects to the target directly through physical sockets. Domains are looked up in `dns.hosts` first, then resolved with `dns.ns` or the system resolver. Addresses in the Fake-IP ranges are filtered out.

**`enable-tfo`**: `bool`

Whether to enable `TCP_FASTOPEN_CONNECT`. Default value is `false`. Linux and Android only.

**`happy-eyeballs`**: [HappyEyeballsObject](#happyeyeballsobject)

Dual-stack connection racing as described in RFC 8305. Optional.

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

Whether to enable Happy Eyeballs. Default value is `true`. When set to `false`, addresses are dialed one by one and the other fields are ignored.

**`try-delay-ms`**: `u64`

The delay between connection attempts, in milliseconds. Default value is `250`. The valid range is `10..=5000`.

**`enable-prioritize-ipv6`**: `bool`

Whether to try IPv6 first. If not specified, `dns.prefer` is followed.

**`interleave`**: `usize`

The number of addresses of the preferred family tried before each address of the other family. Default value is `1`. The valid range is `1..=8`.

**`max-concurrent-try`**: `usize`

The maximum number of concurrent connection attempts. Default value is `4`. The valid range is `1..=16`.

## Reject

```yaml
outbounds:
  - name: REJECT
    type: reject
```

Drops all TCP and UDP flows with the error `route rejected`. Binding options and protocol-specific fields are not accepted.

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

Connects through an upstream HTTP/1.1 `CONNECT` proxy. TCP only.

**`auth`**: [AuthObject](#authobject)

The credentials for Basic authentication. Optional. Cannot be used with `user`.

**`user`**: `string` | `object`

A reference to an entry in the top-level `users`. Optional.

### AuthObject

```yaml
auth:
  username: app
  password: '<password>'
```

**`username`**: `string`

The username. Required.

**`password`**: `string`

The password. Required.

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

Connects through an upstream HTTP/1.1 `CONNECT` proxy over TLS. TCP only.

**`auth`**: [AuthObject](#authobject)

The credentials for Basic authentication. Optional.

**`user`**: `string` | `object`

A reference to an entry in the top-level `users`. Optional.

**`tls`**: [TlsObject](#tlsobject)

The TLS settings of the client. Optional.

### TlsObject

```yaml
tls:
  server-name: proxy.example.org
  ca-file: ./certs/ca.pem
```

**`server-name`**: `string`

The hostname used for SNI and certificate verification. If not specified, the default is `server`.

**`ca-file`**: `string`

The path of a PEM CA file. It is added to the built-in WebPKI roots. Optional.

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

Connects through an upstream SOCKS5 proxy. Supports TCP `CONNECT` and `UDP ASSOCIATE`.

**`auth`**: [AuthObject](#authobject)

The credentials for RFC 1929 authentication. Optional.

**`user`**: `string` | `object`

A reference to an entry in the top-level `users`. Optional.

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

`ss` is SIP004 AEAD and `ss2022` is SIP022. Both use the same fields. See [Shadowsocks](/docs/protocols/shadowsocks/) for protocol details.

**`cipher`**: `string`

The encryption method. Required. The available values are the same as for the inbound:

- `ss` standard ciphers: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`.
- `ss` ciphers specific to Calibox: `none`, `plain`, `chacha8-lite`, `chacha8-ietf-poly1305`, `chacha12-ietf-poly1305`.
- `ss2022` standard ciphers: `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`.
- `ss2022` ciphers specific to Calibox: `2022-blake3-none`, `2022-blake3-chacha8-lite`, `2022-blake3-chacha8-poly1305`, `2022-blake3-chacha12-poly1305`.

> Note: Ciphers specific to Calibox only work between two Calibox endpoints. `ss2022` requires synchronized clocks on both sides.

**`password`**: `string`

The shared password for `ss`, or the Base64 master key for `ss2022`. Cannot be used with `user`.

**`user`**: `string` | `object`

A reference to an entry in the top-level `users`. Optional. Cannot be used with `password`.

**`enable-udp`**: `bool`

Whether to enable UDP. Default value is `true`.

**`enable-tfo`**: `bool`

Whether to enable TCP Fast Open. Default value is `false`.

**`udp-over-tcp`**: `bool` | `u8` | `object`

Whether to carry UDP over TCP (UoT). Default value is `false`. Accepts `true`, `1`, `2` or `{ enabled: true, version: 2 }`. `adtp-*` transports always use UoT v2.

**`udp-over-tcp-version`**: `u8`

The UoT version. This option is only valid with `udp-over-tcp: true`. Available values: `1`, `2`. Default value is `2`.

**`transport`**: [SsClientTransportObject](#ssclienttransportobject)

The transport of the connection. If not specified, the default is `tcp`.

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

The type of the transport. Available values:

- `tcp`: native TCP. This is the default.
- `tcp-plug-obfs`: simple-obfs. `config` accepts `mode` (`http` or `tls`), `host` and `uri`.
- `ws-plug-v2ray`: v2ray-plugin. `config` accepts `host`, `path`, `tls`, `headers`, `skip-cert-verify` and `mux`. `mux` can only be `false`.
- `tcp-plug-sip003`: an external plugin. `config` accepts `plugin` and `opts`. It does not support `interface-name`, `bind-address` or `dialer-proxy`.
- `adtp-udp`, `adtp-ftcp-mimic`, `adtp-ftcp-tun`: see [ADTP](#adtp). They do not support `dialer-proxy`.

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

Connects to a Hysteria 2 server. See [Hysteria 2](/docs/protocols/hysteria2/) for protocol details.

**`password`**: `string`

The authentication password. Required unless `user` is set.

**`sni`**: `string`

The TLS SNI. If not specified, the default is `server`.

**`alpn`**: `[string]`

The TLS ALPN list. Default value is `[h3]`.

**`ca`**: `string`

The path of a custom root CA in PEM format. Optional. Cannot be used with `disable-cert-verify: true`.

**`disable-cert-verify`**: `bool`

Whether to skip verification of the server certificate. Default value is `false`.

**`pin-sha256`**: `string`

The SHA-256 fingerprint of the server leaf certificate, in hex. It is checked in addition to the normal verification. Optional.

**`client-cert-file` / `client-key-file`**: `string`

The client certificate and key for mTLS. Optional. They must be set together. The inline forms `client-cert` and `client-key` are also accepted.

**`ech-config`**: `string`

The ECHConfigList in Base64. Optional. Setting it disables Chrome Parrot.

**`security`**: `object`

The obfuscation settings, which must match the server. Default value is `{ type: none }`. The other accepted form is `{ type: obfs, config: { type: salamander, password, max-packet-size } }`.

**`ports`**: `string`

The target ports for port hopping, such as `'443,20000-20010'`. Optional.

**`hop-interval`**: `u64`

The interval between hops, in seconds. Default value is `30`. Must be `>= 5`. This option is only valid when `ports` is set.

**`enable-udp`**: `bool`

Whether to enable UDP. Default value is `true`.

**`enable-zero-rtt`**: `bool`

Whether to enable 0-RTT. Default value is `false`. Enabling it disables Chrome Parrot.

With a session ticket, the client sends the authentication request and the first data together with the `ClientHello`. If the server rejects the early data, up to `64 KiB` is sent again once after the full handshake.

**`quic`**: `object`

The QUIC settings. Optional. The fields are the same as in the inbound [QuicObject](/docs/config/inbounds/#quicobject). On the client, `disable-chrome-parrot` defaults to `false`, so the Chrome QUIC fingerprint is used.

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

Connects to a VLESS server. See [VLESS / DirTLS](/docs/protocols/dirtls/) for protocol details.

**`uuid`**: `string`

The user ID. Required unless `user` is set.

**`encryption`**: `string`

The inner encryption. Default value is `none`. Set it to `mlkem768x25519plus.<native|xorpub|random>....` for post-quantum encryption.

**`xudp-reuse-mode`**: `string`

How XUDP sessions are reused. Default value is `source`. Available values:

- `source`: reuses a session for the same source.
- `multi-session`: uses a pool of sessions.

**`xudp-max-sessions`**: `u16`

The maximum number of XUDP sessions. Default value is `16`. The valid range is `1..=65535`. This option is only valid when `xudp-reuse-mode` is set to `multi-session`.

**`enable-udp`**: `bool`

Whether to enable UDP. Default value is `true`.

**`enable-tfo`**: `bool`

Whether to enable TCP Fast Open. Default value is `false`.

**`transport`**: `object`

The transport of the connection. If not specified, the default is raw `tcp`. The values of `type` are the same as for the inbound: `dirtls-reality-vision`, `reality-vision`, `tls`, `ws`, `wss`, `xhttp`, `tcp`, `adtp-*`.

The fields of `config` depend on `type`:

- `dirtls-reality-vision` and `reality-vision`: see [RealityClientObject](#realityclientobject).
- `tls`: `server-name`, `ca-file` / `ca`, `alpn`, `ech-config`, `client-cert-file`, `client-key-file`, `disable-cert-verify`.
- `ws` and `wss`: `path`, `headers`, `max-early-data`, `early-data-header-name`. `wss` also accepts `tls`, with the fields listed above.
- `xhttp`: `host`, `path`, `mode`, `x-padding-bytes`, `xmux`, `download-settings`, `tls`. `download-settings` separates the download connection from the upload connection.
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

The `transport.config` of `dirtls-reality-vision` and `reality-vision`.

**`server-name`**: `string`

The SNI borrowed from the target site. Required.

**`public-key`**: `string`

The X25519 public key of the server, in Base64URL. Required.

**`short-id`**: `string`

A hex string of even length with `0..=16` characters.

**`splice-secret`**: `string`

The shared splice secret. Required for `dirtls-reality-vision`. It must be omitted for `reality-vision`.

**`flow`**: `string`

The flow control mode. Default value is `xtls-rprx-vision-udp443`. Available values:

- `xtls-rprx-vision-udp443`: allows UDP/443.
- `xtls-rprx-vision`: blocks UDP/443.

**`enable-x25519mlkem768`**: `bool`

Whether to offer the X25519MLKEM768 hybrid key exchange first in the ClientHello. Default value is `false`.

**`mldsa65-verify`**: `string`

The ML-DSA-65 public key used to verify the post-quantum signature of the server, in Base64URL. Optional.

**`client-fingerprint`**: `string`

The TLS fingerprint of the client. The only available value is `chrome`, which is also the default.

**`client-ver`**: `string`

The client version written into the SessionId. The server checks it against `ver-limit`. Optional.

**`vision-seed`**: `object`

The Vision padding settings. Optional. The fields are the same as in the inbound [VisionSeedObject](/docs/config/inbounds/#visionseedobject).

**`tcp-congestion`**: [TcpCongestionObject](/docs/config/inbounds/#tcpcongestionobject)

TCP congestion control for each connection of this outbound. Optional. If not specified, `dirtls-reality-vision` uses `algorithm: bbr` and `reality-vision` keeps the OS default.

Both transports support this option. The fields are the same as for the inbound, including the 20 keys of `bbr-overrides`.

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

ADTP is a `transport` for `ss`, `ss2022` and `vless` outbounds. It does not support `dialer-proxy`. See [ADTP](/docs/protocols/adtp/) for protocol details.

This section describes the client side of `transport.config`. The following fields are shared with the server and are described in the inbound [ADTP](/docs/config/inbounds/#adtp) section:

- `cipher`, `mode`, `dial`, `startup`, `startup-overrides` and `fec`.
- `congestion`, including `warm-start`, `rx-warm-start` and `ml-startup`.
- `mtu`, `ebpf-*`, `tun-*`, `max-streams`, `keepalive-interval-sec` and `idle-timeout-sec`.
- `path-cache-capacity`, `path-cache-ttl-secs`, `algo-switch-caps`, `supported-versions` and `perf`.

**`psk`**: `string`

The 32-byte pre-shared key. Required when `cipher` is not `none`, and optional otherwise.

**`bind-addr`**: `string`

The local address and source port to bind to. Optional.

**`enable-zero-rtt`**: `bool`

Whether to send data in 0-RTT first packets. Default value is `true`.

**`max-pool-connections`**: `u32`

The number of underlying ADTP connections in the pool. Default value is `1`.

**`handshake-timeout-ms`**: `u64`

The handshake timeout, in milliseconds. Default value is `5000`. Must be `>= 100`.

**`protocol-version`**: `u8`

The ADTP protocol version. Default value is `1`.

> Tip: [`config.on-unprivileged`](/docs/config/config/#onunprivilegedobject) controls what happens without privileges. The node can fail, fall back to `adtp-udp`, fall back to TCP, or be disabled.
