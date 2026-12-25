---
title: VLESS outbound
sidebar_label: VLESS
sidebar_position: 15.08
description: VLESS client, with DirTLS, REALITY and other transports.
tag: outbounds
---

# VLESS outbound

```yaml typical dirtls-reality-vision
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      type: dirtls-reality-vision
      config:
        server-name: cover.example.org
        public-key: '<X25519 public key>'
        splice-secret: '<splice secret>'
        short-id: '<short id>'
```

```yaml full dirtls-reality-vision
<!-- quote: yaml-vless-outbound -->

    transport:
      type: dirtls-reality-vision
      config:
        splice-secret: '<splice secret>'        # Same as on the server
        <!-- quote: yaml-reality-client -->
```

```yaml typical reality-vision
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      type: reality-vision
      config:
        server-name: cover.example.org
        public-key: '<X25519 public key>'
        short-id: '<short id>'
```

```yaml full reality-vision
<!-- quote: yaml-vless-outbound -->

    transport:
      type: reality-vision
      config:
        <!-- quote: yaml-reality-client -->
```

```yaml typical tls
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      type: tls
      config:
        server-name: vless.example.org
```

```yaml full tls
<!-- quote: yaml-vless-outbound -->

    transport:
      type: tls
      config:
        <!-- quote: yaml-tls-client -->
        # alpn: [h2, http/1.1]                      # Default: none
        # enable-tfo: false                         # TCP Fast Open, Linux and Android. Default: false
```

```yaml typical ws
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      type: ws
      config:
        path: /ws
```

```yaml full ws
<!-- quote: yaml-vless-outbound -->

    transport:
      type: ws
      config:
        <!-- quote: yaml-ws -->
        # enable-tfo: false                           # TCP Fast Open, Linux and Android. Default: false
```

```yaml typical wss
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      type: wss
      config:
        path: /ws
        tls:
          server-name: vless.example.org
```

```yaml full wss
<!-- quote: yaml-vless-outbound -->

    transport:
      type: wss
      config:
        <!-- quote: yaml-ws -->
        # enable-tfo: false                           # TCP Fast Open, Linux and Android. Default: false
        tls:                                          # Default: {}
          <!-- quote: yaml-tls-client -->
          # alpn: [http/1.1]                          # Default: none
```

```yaml typical xhttp
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      type: xhttp
      config:
        path: /xhttp
        tls:
          server-name: vless.example.org
```

```yaml full xhttp
<!-- quote: yaml-vless-outbound -->

    transport:
      type: xhttp
      config:
        <!-- quote: yaml-xhttp-common -->
        <!-- quote: yaml-xhttp-client -->
        # enable-tfo: false                           # TCP Fast Open, Linux and Android. Default: false
        tls:                                          # Default: none, plain HTTP
          <!-- quote: yaml-tls-client -->
          alpn: [h2, http/1.1]                        # Default: [h2, http/1.1]
```

```yaml typical adtp-udp
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-client-typical -->
```

```yaml full adtp-udp
<!-- quote: yaml-vless-outbound -->

    transport:                              # Not with dialer-proxy
      <!-- quote: adtp/yaml-udp-client -->
```

```yaml typical adtp-udp-obfs
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-client-typical -->
```

```yaml full adtp-udp-obfs
<!-- quote: yaml-vless-outbound -->

    transport:                              # Not with dialer-proxy
      <!-- quote: adtp/yaml-udp-obfs-client -->
```

```yaml typical adtp-udp-quic
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-client-typical -->
```

```yaml full adtp-udp-quic
<!-- quote: yaml-vless-outbound -->

    transport:                              # Not with dialer-proxy
      <!-- quote: adtp/yaml-udp-quic-client -->
```

```yaml typical adtp-ftcp-raw
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-raw-client-typical -->
```

```yaml full adtp-ftcp-raw
<!-- quote: yaml-vless-outbound -->

    transport:                              # Not with dialer-proxy
      <!-- quote: adtp/yaml-ftcp-raw-client -->
```

```yaml typical adtp-ftcp-driver
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-driver-client-typical -->
```

```yaml full adtp-ftcp-driver
<!-- quote: yaml-vless-outbound -->

    transport:                              # Not with dialer-proxy
      <!-- quote: adtp/yaml-ftcp-driver-client -->
```

```yaml typical adtp-ftcp-tun
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tun-client-typical -->
```

```yaml full adtp-ftcp-tun
<!-- quote: yaml-vless-outbound -->

    transport:                              # Not with dialer-proxy
      <!-- quote: adtp/yaml-ftcp-tun-client -->
```

```yaml typical tcp
<!-- quote: yaml-vless-outbound-typical -->
    transport:      # The default, so transport can be left out
      type: tcp
```

```yaml full tcp
<!-- quote: yaml-vless-outbound -->

    transport:
      type: tcp
      config:
        enable-tfo: false                     # TCP Fast Open, Linux and Android. Default: false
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
<!-- quote: adtp/table -->

This field goes into the `config` of every type except `adtp-*`:

**`enable-tfo`**: `boolean`

Whether to enable TCP Fast Open. Only supported on Linux and Android. Default value is `false`.

### `type: dirtls-reality-vision`

```yaml typical
transport:
  type: dirtls-reality-vision
  config:
    server-name: cover.example.org
    public-key: '<X25519 public key>'
    splice-secret: '<splice secret>'
    short-id: '<short id>'
```

```yaml full
transport:
  type: dirtls-reality-vision
  config:
    splice-secret: '<splice secret>'        # Same as on the server
    <!-- quote: yaml-reality-client -->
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

```yaml typical
transport:
  type: reality-vision
  config:
    server-name: cover.example.org
    public-key: '<X25519 public key>'
    short-id: '<short id>'
```

```yaml full
transport:
  type: reality-vision
  config:
    <!-- quote: yaml-reality-client -->
```

`config` takes the same fields as [`dirtls-reality-vision`](#type-dirtls-reality-vision), with two differences:

- `splice-secret` must not be set.
- Without `tcp-congestion`, the OS default congestion control is kept.

### `type: tls`

```yaml typical
transport:
  type: tls
  config:
    server-name: vless.example.org
```

```yaml full
transport:
  type: tls
  config:
    <!-- quote: yaml-tls-client -->
    # alpn: [h2, http/1.1]                      # Default: none
    # enable-tfo: false                         # TCP Fast Open, Linux and Android. Default: false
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

```yaml typical
transport:
  type: ws
  config:
    path: /ws
```

```yaml full
transport:
  type: ws
  config:
    <!-- quote: yaml-ws -->
    # enable-tfo: false                           # TCP Fast Open, Linux and Android. Default: false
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

```yaml typical
transport:
  type: wss
  config:
    path: /ws
    tls:
      server-name: vless.example.org
```

```yaml full
transport:
  type: wss
  config:
    <!-- quote: yaml-ws -->
    # enable-tfo: false                           # TCP Fast Open, Linux and Android. Default: false
    tls:                                          # Default: {}
      <!-- quote: yaml-tls-client -->
      # alpn: [http/1.1]                          # Default: none
```

Takes every field of [`ws`](#type-ws), plus:

**`tls`**: [`object`](#type-tls)

The TLS settings. Optional. The fields are the same as `config` of [`type: tls`](#type-tls).

### `type: xhttp`

```yaml typical
transport:
  type: xhttp
  config:
    path: /xhttp
    tls:
      server-name: vless.example.org
```

```yaml full
transport:
  type: xhttp
  config:
    <!-- quote: yaml-xhttp-common -->
    <!-- quote: yaml-xhttp-client -->
    # enable-tfo: false                           # TCP Fast Open, Linux and Android. Default: false
    tls:                                          # Default: none, plain HTTP
      <!-- quote: yaml-tls-client -->
      alpn: [h2, http/1.1]                        # Default: [h2, http/1.1]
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

<!-- quote: adtp/sections-client -->

<!-- quote: vision-seed -->

## `transport.config.tcp-congestion`

<!-- quote: tcp-congestion -->
