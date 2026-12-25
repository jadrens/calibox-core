---
title: VLESS outbound
sidebar_label: VLESS
sidebar_position: 15.08
description: VLESS client, with DirTLS, REALITY and other transports.
tag: outbounds
---

# VLESS outbound

```yaml
outbounds:
  - name: upstream-vless                        # Unique name. Required
    type: vless                                 # Required
    server: vless.example.org                   # Domain or IP. Required
    port: 443                                   # 1-65535. Required
    uuid: '<UUID>'                              # Required without user
    # user: alice                               # Instead of uuid, refers to the top-level users
    # encryption: none                          # none | mlkem768x25519plus string. Default: none
    # enable-udp: true                          # Default: true
    # xudp-reuse-mode: source                   # source | multi-session. Default: source
    # xudp-max-sessions: 16                     # Only with multi-session, 1-65535. Default: 16
    <!-- quote: yaml-dial -->

    transport:                                  # Only one transport is possible. Default: type tcp
      type: dirtls-reality-vision               # Or reality-vision, without splice-secret
      config:
        server-name: cover.example.org          # One of the server-names of the server. Required
        public-key: '<X25519 public key>'       # Of the server. Required
        splice-secret: '<splice secret>'        # Same as on the server
        short-id: '<short id>'                  # One of the short-ids of the server. Default: empty
        # flow: xtls-rprx-vision-udp443         # Or xtls-rprx-vision, blocks UDP 443. Default: xtls-rprx-vision-udp443
        # enable-x25519mlkem768: true           # Post-quantum key exchange. Default: true
        # mldsa65-verify: '<ML-DSA-65 key>'     # Check the post-quantum signature. Default: none
        # client-fingerprint: chrome            # The only value. Default: chrome
        # client-ver: '26.3.27'                 # Checked by ver-limit of the server. Default: 26.3.27
        <!-- quote: yaml-vision-seed -->
        # enable-tfo: false                     # TCP Fast Open, Linux and Android. Default: false
        # tcp-congestion:                       # Default: these values with dirtls-reality-vision, else the OS setting
        #   algorithm: bbr                      # bbr | brutal | system. Default: bbr
        <!-- quote: yaml-tcp-congestion -->

    # transport:                                      # TLS
    #   type: tls
    #   config:
    #     <!-- quote: yaml-tls-client -->
    #     # alpn: [h2, http/1.1]                      # Default: none
    #     # enable-tfo: false                         # TCP Fast Open, Linux and Android. Default: false

    # transport:                                        # WebSocket
    #   type: wss                                       # Or ws, without the tls block
    #   config:
    #     <!-- quote: yaml-ws -->
    #     # enable-tfo: false                           # TCP Fast Open, Linux and Android. Default: false
    #     tls:                                          # Default: {}
    #       <!-- quote: yaml-tls-client -->
    #       # alpn: [http/1.1]                          # Default: none

    # transport:                                        # XHTTP
    #   type: xhttp
    #   config:
    #     <!-- quote: yaml-xhttp-common -->
    #     <!-- quote: yaml-xhttp-client -->
    #     # enable-tfo: false                           # TCP Fast Open, Linux and Android. Default: false
    #     tls:                                          # Default: none, plain HTTP
    #       <!-- quote: yaml-tls-client -->
    #       alpn: [h2, http/1.1]                        # Default: [h2, http/1.1]

    # transport:                                # ADTP, for lossy links. Not with dialer-proxy
    #   type: adtp-udp                          # adtp-udp | adtp-udp-obfs | adtp-udp-quic | adtp-ftcp-driver | adtp-ftcp-tun | adtp-ftcp-raw
    #   config:
    #     cipher: none                          # none | auto | auto-fast | other ciphers. Default: none
    #     <!-- quote: yaml-adtp-common -->
    #     <!-- quote: yaml-adtp-client -->

    # transport:                                # Raw TCP. The default
    #   type: tcp
    #   config:
    #     # enable-tfo: false                   # TCP Fast Open, Linux and Android. Default: false
```

Connects to a VLESS server. See [VLESS / DirTLS](/docs/protocols/dirtls/) for protocol details.

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

Required. Must be `vless`.

**`server`**: `string`

The hostname or IP address of the server. IPv6 addresses are written without brackets. Required.

**`port`**: `integer`

The port of the server. Required. The valid range is `1–65535`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`.

**`bind-address`**: `string` | `list of strings`

The local address to bind to. Accepts one unicast IP or `[ipv4, ipv6]`. Optional.

When only one address family is configured, targets of the other family fail with `AddrNotAvailable`.

**`routing-mark`**: `integer`

The `SO_MARK` of this outbound, which overrides the process-level mark. Optional. The valid range is `1–2147483647`.

**`dialer-proxy`**: `string`

The upstream outbound or `dialer` group used to reach this outbound. Optional. `null` is not allowed. Not available with `adtp-*` transports. See [groups](/docs/config/group/#dialer-proxy-allowed-dialer-group).

**`allowed-dialer-group`**: `list of strings`

The `dialer` groups that `PUT /dialers/{name}` may select for this outbound. If not specified, all `dialer` groups are allowed. `[]` forbids runtime overrides, and `null` is not allowed. Not available with `adtp-*` transports.

**`uuid`**: `string`

The user ID. Required unless `user` is set.

**`user`**: `string` | `object`

A reference to an entry in the top-level [`users`](/docs/config/users/), whose `uuid` is used. Optional. Cannot be used with `uuid`.

**`encryption`**: `string`

The inner encryption. Default value is `none`. For post-quantum encryption, set it to `mlkem768x25519plus.<mode>.<rtt>.<key>`.

- `<mode>`: `native`, `xorpub` or `random`. Same as on the server.
- `<rtt>`: `1rtt`, or `0rtt` to resume with 0-RTT.
- `<key>`: the X25519 public key or the ML-KEM-768 encapsulation key of the server, in Base64URL. Several keys are separated by `.`.

**`xudp-reuse-mode`**: `string`

How XUDP sessions are reused. Default value is `source`. Available values:

- `source`: reuses a session for the same source.
- `multi-session`: uses a pool of sessions.

**`xudp-max-sessions`**: `integer`

The maximum number of XUDP sessions. Default value is `16`. The valid range is `1–65535`. This option is only valid when `xudp-reuse-mode` is set to `multi-session`.

**`enable-udp`**: `boolean`

Whether to enable UDP. Default value is `true`.

**`transport`**: [`object`](#transport)

How the connection is carried. Optional. If not specified, the default is raw `tcp`.

## `transport`

```yaml
transport:
  type: ws       # pick one transport
  config: {}     # settings of that transport
```

Pick a `type`, then fill in `config` from its section below. Both ends must use the same `type`.

| `type` | Use |
| --- | --- |
| [`dirtls-reality-vision`](#type-dirtls-reality-vision) | Borrows a real site's TLS handshake, so no certificate is needed. Use it when both ends run Calibox |
| [`reality-vision`](#type-reality-vision) | Standard REALITY with Vision. Works with Xray |
| [`tls`](#type-tls) | Ordinary TLS |
| [`ws`](#type-ws) | WebSocket without TLS |
| [`wss`](#type-wss) | WebSocket over TLS |
| [`xhttp`](#type-xhttp) | Carried in ordinary HTTP requests, like XHTTP in Xray |
| `tcp` | Raw TCP. The default when `transport` is omitted |
| [`adtp-*`](#type-adtp) | ADTP, for lossy links or links that throttle UDP |

This field goes into the `config` of every type except `adtp-*`:

**`enable-tfo`**: `boolean`

Whether to enable TCP Fast Open. Only supported on Linux and Android. Default value is `false`.

### `type: dirtls-reality-vision`

```yaml
transport:
  type: dirtls-reality-vision
  config:
    server-name: cover.example.org
    public-key: '<X25519 public key>'
    splice-secret: '<shared splice secret>'
    short-id: '<short id>'
```

**`server-name`**: `string`

The SNI borrowed from the target site. Required.

**`public-key`**: `string`

The X25519 public key of the server, in Base64URL. Required.

**`short-id`**: `string`

A hex string of even length with `0–16` characters. The default is empty.

**`splice-secret`**: `string`

The shared splice secret. It must be the same as on the server. Without it, connections use ordinary REALITY and are not spliced. It must be omitted for `reality-vision`.

**`flow`**: `string`

The flow control mode. Default value is `xtls-rprx-vision-udp443`. Available values:

- `xtls-rprx-vision-udp443`: allows UDP/443.
- `xtls-rprx-vision`: blocks UDP/443.

**`enable-x25519mlkem768`**: `boolean`

Whether to offer the X25519MLKEM768 hybrid key exchange first in the ClientHello. Default value is `true`.

**`mldsa65-verify`**: `string`

The ML-DSA-65 public key used to verify the post-quantum signature of the server, in Base64URL. Optional.

**`client-fingerprint`**: `string`

The TLS fingerprint of the client. The only available value is `chrome`, which is also the default.

**`client-ver`**: `string`

The client version written into the SessionId. The server checks it against `ver-limit`. Default value is `26.3.27`.

**`vision-seed`**: [`object`](#transport-config-vision-seed)

The Vision padding settings. Optional.

**`tcp-congestion`**: [`object`](#transport-config-tcp-congestion)

TCP congestion control for each connection of this outbound. Optional. If not specified, `dirtls-reality-vision` uses `algorithm: bbr` and `reality-vision` keeps the OS default.

### `type: reality-vision`

```yaml
transport:
  type: reality-vision
  config:
    server-name: cover.example.org
    public-key: '<X25519 public key>'
    short-id: '<short id>'
```

`config` takes the same fields as [`dirtls-reality-vision`](#type-dirtls-reality-vision), with two differences:

- `splice-secret` must not be set.
- Without `tcp-congestion`, the OS default congestion control is kept.

### `type: tls`

```yaml
transport:
  type: tls
  config:
    server-name: vless.example.org
```

**`server-name`**: `string`

The SNI, also used to verify the certificate. If not specified, the default is `server`.

**`ca-file` / `ca`**: `string` / `list of strings`

A custom CA, as a file path or as inline PEM lines. It replaces the built-in roots. Optional. Only one of the two fields can be set, and not with `disable-cert-verify: true`.

**`disable-cert-verify`**: `boolean`

Whether to skip certificate verification. Default value is `false`.

**`alpn`**: `list of strings`

The TLS ALPN list. Optional.

**`client-cert-file` / `client-key-file`**: `string`

The client certificate and key for mTLS. Optional. They must be set together. `client-cert` and `client-key` take inline PEM lines instead.

**`ech-config`**: `string`

The ECHConfigList in Base64. Optional.

### `type: ws`

```yaml
transport:
  type: ws
  config:
    path: /ws
```

**`path`**: `string`

The request path. It must start with `/` and match on both ends. Default value is `/`.

**`headers`**: `object`

Extra HTTP headers. Optional.

**`max-early-data`**: `integer`

The maximum early data sent with the handshake request, in bytes. The valid range is `1–65536`. Off if not specified.

**`early-data-header-name`**: `string`

The HTTP header that carries early data. Default value is `Sec-WebSocket-Protocol`. With `max-early-data`, it cannot also be in `headers`.

### `type: wss`

```yaml
transport:
  type: wss
  config:
    path: /ws
    tls:
      server-name: vless.example.org
```

Takes every field of [`ws`](#type-ws), plus:

**`tls`**: [`object`](#type-tls)

The TLS settings. Optional. The fields are the same as `config` of [`type: tls`](#type-tls).

### `type: xhttp`

```yaml
transport:
  type: xhttp
  config:
    path: /xhttp
    mode: auto
    tls:
      server-name: vless.example.org
```

**`path`**: `string`

The request path. It must match on both ends. Default value is `/`.

**`host`**: `string`

The `Host` of the requests. If not specified, the TLS `server-name` is used, or `server` without TLS.

**`mode`**: `string`

How uploads are sent. Available values: `auto`, `packet-up`, `stream-up`, `stream-one`. Default value is `auto`, which means `packet-up`.

**`tls`**: [`object`](#type-tls)

The TLS settings. Optional. The fields are the same as `config` of [`type: tls`](#type-tls). `alpn` defaults to `[h2, http/1.1]`. HTTP/2 is used unless `alpn` is only `[http/1.1]`, and `h3` is not supported. Without `tls`, plain HTTP/1.1 is used.

<!-- quote: xhttp-common -->

<!-- quote: xhttp-client -->

### `type: adtp-*`

```yaml
transport:
  type: adtp-udp
  config:
    mode: fec
    startup: normal
```

- `adtp-udp`: plain UDP. No privileges are required.
- `adtp-udp-obfs`: UDP with every datagram scrambled by `obfs-password`. No privileges are required.
- `adtp-udp-quic`: UDP that looks like QUIC. No privileges are required. Requires `sni`, `psk` and a `cipher` other than `none`.
- `adtp-ftcp-driver`: Fake-TCP with eBPF TCX/XDP. Requires `CAP_BPF`, `CAP_NET_ADMIN` and Linux 5.10+.
- `adtp-ftcp-tun`: Fake-TCP with a userspace TUN and `nf_tables` NAT. Requires `CAP_NET_ADMIN`.
- `adtp-ftcp-raw`: Fake-TCP over raw sockets, for IPv4 and IPv6. Requires `CAP_NET_RAW`, `CAP_NET_ADMIN` and Linux 5.12+.

All of them take the same `config`. See [ADTP](/docs/protocols/adtp/) for protocol details. They support neither `dialer-proxy` nor `allowed-dialer-group`.

<!-- quote: adtp-common -->

<!-- quote: adtp-client -->

<!-- quote: vision-seed -->

## `transport.config.tcp-congestion`

<!-- quote: tcp-congestion -->
