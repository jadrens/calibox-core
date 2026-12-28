---
title: VLESS inbound
sidebar_label: VLESS
sidebar_position: 14.08
description: VLESS listener, with DirTLS, REALITY and other transports.
tag: inbounds
---

# VLESS inbound

```yaml typical dirtls
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      type: reality
      config:
        server-names: [cover.example.org]
        target: 'cover.example.org:443'       # Website shown to others
        private-key: '<X25519 private key>'
        short-ids: ['<short id>']
        flow: xtls-rprx-vision
        ext:                                    # DirTLS, on both ends. Leave ext out to work with Xray
          dirtls:
            enable: true
            secret: '<DirTLS secret>'           # Same as on the client
```

```yaml full dirtls
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      type: reality
      config:
        # Other options are those of reality
        server-names: [cover.example.org]
        target: 'cover.example.org:443'       # Website shown to others
        private-key: '<X25519 private key>'
        short-ids: ['<short id>']
        flow: xtls-rprx-vision
        ext:                                    # DirTLS, on both ends. Leave ext out to work with Xray
          dirtls:
            enable: true
            secret: '<DirTLS secret>'           # Same as on the client
```

```yaml typical reality
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      type: reality
      config:
        server-names: [cover.example.org]
        target: 'cover.example.org:443'       # Website shown to others
        private-key: '<X25519 private key>'
        short-ids: ['<short id>']
        flow: xtls-rprx-vision
```

```yaml full reality
<!-- quote: yaml-vless-inbound -->

    transport:
      type: reality
      config:
        <!-- quote: yaml-reality-server -->
```

```yaml typical tls
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      type: tls
      config:
        certs:
          - cert-file: ./certs/fullchain.pem
            key-file: ./certs/key.pem
```

```yaml full tls
<!-- quote: yaml-vless-inbound -->

    transport:
      type: tls
      config:
        <!-- quote: yaml-tls-server -->
        # alpn: [h2, http/1.1]                      # Default: none
        # tfo: false                                # TCP Fast Open (true / false / auto), Linux and Android. Default: false
```

```yaml typical ws
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      type: ws
      config:
        path: /ws
```

```yaml full ws
<!-- quote: yaml-vless-inbound -->

    transport:
      type: ws
      config:
        <!-- quote: yaml-ws -->
        # tfo: false                                  # TCP Fast Open (true / false / auto), Linux and Android. Default: false
```

```yaml typical wss
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      type: wss
      config:
        path: /ws
        tls:
          certs:
            - cert-file: ./certs/fullchain.pem
              key-file: ./certs/key.pem
```

```yaml full wss
<!-- quote: yaml-vless-inbound -->

    transport:
      type: wss
      config:
        <!-- quote: yaml-ws -->
        # tfo: false                                  # TCP Fast Open (true / false / auto), Linux and Android. Default: false
        tls:                                          # Required with wss
          <!-- quote: yaml-tls-server -->
          # alpn: [http/1.1]                          # Default: none
```

```yaml typical xhttp
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      type: xhttp
      config:
        path: /xhttp
        tls:
          certs:
            - cert-file: ./certs/fullchain.pem
              key-file: ./certs/key.pem
```

```yaml full xhttp
<!-- quote: yaml-vless-inbound -->

    transport:
      type: xhttp
      config:
        <!-- quote: yaml-xhttp-common -->
        <!-- quote: yaml-xhttp-server -->
        # tfo: false                                  # TCP Fast Open (true / false / auto), Linux and Android. Default: false
        tls:                                          # Default: none, plain HTTP
          <!-- quote: yaml-tls-server -->
          alpn: [h2, http/1.1]                        # Default: [h2, http/1.1]
```

```yaml typical adtp-udp
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-server-typical -->
```

```yaml full adtp-udp
<!-- quote: yaml-vless-inbound -->

    transport:
      <!-- quote: adtp/yaml-udp-server -->
```

```yaml typical adtp-udp-obfs
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-server-typical -->
```

```yaml full adtp-udp-obfs
<!-- quote: yaml-vless-inbound -->

    transport:
      <!-- quote: adtp/yaml-udp-obfs-server -->
```

```yaml typical adtp-udp-quic
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-server-typical -->
```

```yaml full adtp-udp-quic
<!-- quote: yaml-vless-inbound -->

    transport:
      <!-- quote: adtp/yaml-udp-quic-server -->
```

```yaml typical adtp-ftcp
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-server-typical -->
```

```yaml full adtp-ftcp
<!-- quote: yaml-vless-inbound -->

    transport:
      <!-- quote: adtp/yaml-ftcp-server -->
```

```yaml typical adtp-ftcp-tls
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tls-server-typical -->
```

```yaml full adtp-ftcp-tls
<!-- quote: yaml-vless-inbound -->

    transport:
      <!-- quote: adtp/yaml-ftcp-tls-server -->
```

```yaml typical tcp
<!-- quote: yaml-vless-inbound-typical -->
    transport:      # The default, so transport can be left out
      type: tcp
```

```yaml full tcp
<!-- quote: yaml-vless-inbound -->

    transport:
      type: tcp
      config:
        tfo: false                            # TCP Fast Open (true / false / auto), Linux and Android. Default: false
```

A VLESS inbound. It supports the DirTLS, standard REALITY, TLS, WS, WSS, XHTTP, raw TCP and ADTP transports. See [VLESS](/docs/protocols/vless/) and [REALITY / Vision / DirTLS](/docs/protocols/dirtls/) for protocol details.

> Tip: turn on DirTLS if both ends are Calibox. It leaves no trace of TLS in TLS, and lowers delay and encryption cost. [Turn on DirTLS](/docs/protocols/dirtls/#turn-on-dirtls) shows how to generate the keys and check that it works.

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME` and `proxy.tun.inbound`.

**`type`**: `string`

Required. Must be `vless`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port. With `adtp-ftcp` or `adtp-ftcp-tls`, only the `raw` mode supports it.

**`users`**: `list of objects`

The users allowed to connect. Required. Must not be empty. Each item is either a `uuid` or a `user` reference to the top-level [`users`](/docs/config/users/), whose `uuid` is used.

With `reality`, an item can also set `transconf-override` to override `flow` and `ext.vision-seed` for that user. `flow: ''` turns Vision off for the user.

**`decryption`**: `string`

The inner encryption. Default value is `none`. For post-quantum encryption, set it to `mlkem768x25519plus.<mode>.<ticket>.<key>`. DirTLS splicing and `splice(2)` are then not used.

- `<mode>`: `native`, `xorpub` or `random`. Same as in the client.
- `<ticket>`: how long clients can resume with 0-RTT, such as `600s` or `100-500s`.
- `<key>`: an X25519 private key or an ML-KEM-768 seed, in Base64URL. Several keys are separated by `.`.

**`allow-udp`**: `boolean`

Whether to accept UDP over XUDP. Default value is `true`.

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
| [`reality`](#type-reality) | Borrows a real site's TLS handshake, so no certificate is needed. Works with Xray. [DirTLS can be turned on](/docs/protocols/dirtls/#turn-on-dirtls) when both ends run Calibox |
| [`tls`](#type-tls) | TLS with your own certificate |
| [`ws`](#type-ws) | WebSocket without TLS, for use behind a reverse proxy or CDN |
| [`wss`](#type-wss) | WebSocket over TLS |
| [`xhttp`](#type-xhttp) | Carried in ordinary HTTP requests, like XHTTP in Xray |
| `tcp` | Raw TCP. The default when `transport` is omitted |
<!-- quote: adtp/table -->

This field goes into the `config` of every type except `adtp-*`:

**`tfo`**: `boolean | 'auto'`

Whether to enable TCP Fast Open. Effective on Linux and Android; other platforms warn once and fall back to plain TCP. Default value is `false`. `auto` enables it where the platform supports it. Clients decide whether to use it.

### `type: reality`

```yaml typical
transport:
  type: reality
  config:
    server-names: [cover.example.org]
    target: 'cover.example.org:443'       # Website shown to others
    private-key: '<X25519 private key>'
    short-ids: ['<short id>']
    flow: xtls-rprx-vision
    ext:                                # DirTLS, on both ends. Leave ext out to work with Xray
      dirtls:
        enable: true
        secret: '<DirTLS secret>'           # Same as on the client
```

```yaml full
transport:
  type: reality
  config:
    <!-- quote: yaml-reality-server -->
```

**`server-name` / `server-names`**: `string` / `list of strings`

The SNIs borrowed from the target site that clients may use. Required. Only one of the two fields can be set.

**`target`**: `string`

The fallback target, which also serves as the certificate template. Accepts `host:port`, a local port or a Unix socket. Exactly one of `target` and [`ext.http-target`](#transport-config-ext) must be set.

**`private-key`**: `string`

The X25519 private key, in Base64URL. Required.

**`short-id` / `short-ids`**: `string` / `list of strings`

The short IDs that clients may use. Only one of the two fields can be set. Each is a hex string of even length with `0–16` characters. The default is one empty ID. If neither field is set, the `short-id` of the referenced users is added. Otherwise it must be in the list.

**`flow`**: `string`

The flow control mode. It must match the client. Optional. `xtls-rprx-vision` turns on Vision. If omitted, there is no Vision: REALITY encrypts all data, and nothing is ever copied directly.

**`mldsa65-seed`**: `string`

The 32-byte ML-DSA-65 seed, in Base64URL. Optional. It must differ from `private-key`.

**`max-time-diff`**: `integer`

The maximum difference between the client timestamp and the server time, in milliseconds. Default value is `60000`. `0` turns the check off.

**`ver-limit`**: `{ enable, min, max }`

The range of client versions to accept. Optional. Versions look like `26.3.27`. `enable` defaults to `true`. Clients outside the range fall back to `target`.

**`xver`**: `integer`

The PROXY protocol version used when falling back to `target` or the site of `ext.http-target`. Available values: `0`, `1`, `2`. Default value is `0`.

**`fallbacks`**: `list of objects`

Fallback targets for connections that are not valid clients. Optional. The most specific match wins, and `target` is used if nothing matches. Each item accepts:

- `name`, `alpn`, `path`: match the SNI, the ALPN and the start of the HTTP path. Optional. `path` must start with `/`.
- `dest`: the target, written like `target`. Required.
- `xver`: the PROXY protocol version. Default value is `0`.
- `rxcap`, `txcap`: the rate limits for data from the visitor and to the visitor. Optional. Each contains `after` (how much is sent before the limit applies), `rate` and `burst-rate` (default: same as `rate`). Rates look like `10 Mbps` or `1 MiB/s`. A plain integer is bytes per second.

**`tcp-congestion`**: [`object`](#transport-config-tcp-congestion)

TCP congestion control for each connection. Optional. If not specified, DirTLS uses `algorithm: bbr`, and otherwise the OS default is kept.

**`ext`**: [`object`](#transport-config-ext)

Settings that other implementations do not have. Optional.

### `type: tls`

```yaml typical
transport:
  type: tls
  config:
    certs:
      - cert-file: ./certs/fullchain.pem
        key-file: ./certs/key.pem
```

```yaml full
transport:
  type: tls
  config:
    <!-- quote: yaml-tls-server -->
    # alpn: [h2, http/1.1]                      # Default: none
    # tfo: false                                # TCP Fast Open (true / false / auto), Linux and Android. Default: false
```

**`certs`**: `list of objects`

The certificates of the server. Required. Must not be empty. Each item accepts:

- `cert-file`: the certificate file. `cert` takes inline PEM lines instead.
- `key-file`: the private key file. `key` takes inline PEM lines instead.
- `server-names`: the domains this certificate is used for. Optional. If not specified, the SAN or CN of the certificate is used.

**`alpn`**: `list of strings`

The TLS ALPN list. Optional. If not specified, ALPN is not negotiated.

**`client-ca-file` / `client-ca`**: `string` / `list of strings`

The CA used to verify client certificates. Optional. Only one of the two fields can be set. Setting it enables mTLS.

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
    # tfo: false                                  # TCP Fast Open (true / false / auto), Linux and Android. Default: false
```

**`path`**: `string`

The request path. It must start with `/` and match on both ends. Default value is `/`.

**`headers`**: `object`

Headers that a request must have. A missing header gets `400`, and a different value gets `403`. Optional.

**`max-early-data`**: `integer`

The most early data to accept with the handshake request, in bytes. The valid range is `1–65536`. Default value is `65536`.

**`early-data-header-name`**: `string`

The HTTP header that carries early data. Default value is `Sec-WebSocket-Protocol`. With `max-early-data`, it cannot also be in `headers`.

### `type: wss`

```yaml typical
transport:
  type: wss
  config:
    path: /ws
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
```

```yaml full
transport:
  type: wss
  config:
    <!-- quote: yaml-ws -->
    # tfo: false                                  # TCP Fast Open (true / false / auto), Linux and Android. Default: false
    tls:                                          # Required with wss
      <!-- quote: yaml-tls-server -->
      # alpn: [http/1.1]                          # Default: none
```

Takes every field of [`ws`](#type-ws), plus:

**`tls`**: [`object`](#type-tls)

The TLS settings. Required. The fields are the same as `config` of [`type: tls`](#type-tls).

### `type: xhttp`

```yaml typical
transport:
  type: xhttp
  config:
    path: /xhttp
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
```

```yaml full
transport:
  type: xhttp
  config:
    <!-- quote: yaml-xhttp-common -->
    <!-- quote: yaml-xhttp-server -->
    # tfo: false                                  # TCP Fast Open (true / false / auto), Linux and Android. Default: false
    tls:                                          # Default: none, plain HTTP
      <!-- quote: yaml-tls-server -->
      alpn: [h2, http/1.1]                        # Default: [h2, http/1.1]
```

**`path`**: `string`

The request path. It must match on both ends. Default value is `/`.

**`host`**: `string`

Only accept requests for this `Host`. Others get `404`. Optional.

**`mode`**: `string`

How uploads are sent. Available values: `auto`, `packet-up`, `stream-up`, `stream-one`. Default value is `auto`, which accepts whatever the client uses.

**`tls`**: [`object`](#type-tls)

The TLS settings. Optional. The fields are the same as `config` of [`type: tls`](#type-tls). `alpn` defaults to `[h2, http/1.1]`, and `h3` is not supported. Without `tls` the inbound uses plain HTTP, which is suitable behind a reverse proxy.

<!-- quote: xhttp-common -->

<!-- quote: xhttp-server -->

<!-- quote: adtp/sections-server -->

## `transport.config.ext`

```yaml
flow: xtls-rprx-vision
ext:
  dirtls:
    enable: true                        # Turn on DirTLS
    secret: '<DirTLS secret>'           # Same on both ends
  # <!-- quote: yaml-vision-seed -->
  http-target:                          # Instead of target
    dest: '127.0.0.1:8080'              # The HTTP site
    cert-file: /etc/ssl/cover.crt       # Your own certificate
    key-file: /etc/ssl/cover.key
```

Settings of `type: reality` that are not compatible with mainstream protocols. DirTLS and `vision-seed` need Vision, which `flow` turns on. `http-target` does not.

**`dirtls.enable`**: `boolean`

Whether to use DirTLS. Default value is `false`, which is standard REALITY and works with Xray. DirTLS needs Calibox on both ends and `dirtls.secret`.

**`dirtls.secret`**: `string`

The shared secret of DirTLS. It must be the same on both ends. Required with `dirtls.enable: true`. It can stay in place while DirTLS is off, and then has no effect.

**`vision-seed`**: [`object`](#transport-config-ext-vision-seed)

The Vision padding settings. Optional.

<!-- quote: vision-seed -->

**`http-target`**: `object`

Answers connections that are not valid clients instead of `target`. Server only. Only one of the two can be set. `target` can only borrow someone else's TLS site and its certificate. With `http-target`, the server does the TLS handshake itself with `cert-file` and `key-file`, and passes the decrypted requests to an HTTP site through a reverse proxy. The handshakes of valid clients still copy the record sizes of this certificate. Clients need no change, and Xray clients keep working.

- `dest`: the HTTP site, written like `target`. Required.
- `cert-file` / `cert`: the certificate chain. `cert-file` is the path of a PEM file, `cert` a list of inline PEM lines. Required. Only one of the two can be set.
- `key-file` / `key`: the private key, written the same way. Required. Only one of the two can be set.
- `host`: replaces the `Host` of every request, for a site that only answers its own name. Optional. By default the visitor's `Host` (`:authority` with HTTP/2) is kept.
- `alpn`: the ALPN offered in the TLS handshake. Only `h2` and `http/1.1`. Default value is `[h2, http/1.1]`. The site always gets HTTP/1.1, whatever the visitor uses.

`server-names` should be names that the certificate covers. Items of `fallbacks` that match by SNI still come first. Connections that do not start with TLS are taken as plain HTTP and go to the same site. `xver` sets the PROXY protocol version sent to the site. If the site cannot be reached, the visitor gets `502`.

## `transport.config.tcp-congestion`

<!-- quote: tcp-congestion -->
