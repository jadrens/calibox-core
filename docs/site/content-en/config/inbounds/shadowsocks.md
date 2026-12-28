---
title: Shadowsocks inbound
sidebar_label: Shadowsocks
sidebar_position: 14.06
description: Shadowsocks and SS2022 listener.
tag: inbounds
---

# Shadowsocks inbound

```yaml typical tcp
<!-- quote: yaml-ss-inbound-typical -->
    transport:      # The default, so transport can be left out
      type: tcp
```

```yaml full tcp
<!-- quote: yaml-ss-inbound -->

    transport:
      type: tcp
      config:
        tfo: false                            # TCP Fast Open (true / false / auto), Linux and Android. Default: false

    # tcp-congestion:                         # Default: the OS setting
    #   <!-- quote: yaml-tcp-congestion -->
```

```yaml typical tcp-plug-obfs
<!-- quote: yaml-ss-inbound-typical -->
    transport:
      type: tcp-plug-obfs
      config:
        mode: http
```

```yaml full tcp-plug-obfs
<!-- quote: yaml-ss-inbound -->

    transport:
      type: tcp-plug-obfs
      config:
        mode: http                            # http | tls. Default: http
        # tfo: false                          # TCP Fast Open (true / false / auto), Linux and Android. Default: false

    # tcp-congestion:                         # Default: the OS setting
    #   <!-- quote: yaml-tcp-congestion -->
```

```yaml typical ws-plug-v2ray
<!-- quote: yaml-ss-inbound-typical -->
    transport:
      type: ws-plug-v2ray
      config:
        host: ws.example.org
        path: /ws
        tls: true
        certificate: ./certs/fullchain.pem
        private-key: ./certs/key.pem
```

```yaml full ws-plug-v2ray
<!-- quote: yaml-ss-inbound -->

    transport:
      type: ws-plug-v2ray
      config:
        host: ws.example.org                  # Only accept this Host. Default: any
        path: /ws                             # Same as in the client. Default: /, any path
        mode: websocket                       # The only value. Default: websocket
        mux: false                            # The only value. Default: false
        tls: false                            # Default: false
        # certificate: ./certs/fullchain.pem  # File or PEM text. Required with tls: true
        # private-key: ./certs/key.pem        # File or PEM text. Required with tls: true
        # tfo: false                          # TCP Fast Open (true / false / auto), Linux and Android. Default: false

    # tcp-congestion:                         # Default: the OS setting
    #   <!-- quote: yaml-tcp-congestion -->
```

```yaml typical tcp-plug-sip003
<!-- quote: yaml-ss-inbound-typical -->
    transport:
      type: tcp-plug-sip003
      config:
        plugin: /usr/local/bin/my-plugin
```

```yaml full tcp-plug-sip003
<!-- quote: yaml-ss-inbound -->

    transport:
      type: tcp-plug-sip003
      config:
        plugin: /usr/local/bin/my-plugin      # Executable. Required
        # opts: 'mode=example'                # Options for the plugin. Default: none
```

```yaml typical adtp-udp
<!-- quote: yaml-ss-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-server-typical -->
```

```yaml full adtp-udp
<!-- quote: yaml-ss-inbound -->

    transport:
      <!-- quote: adtp/yaml-udp-server -->
```

```yaml typical adtp-udp-obfs
<!-- quote: yaml-ss-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-server-typical -->
```

```yaml full adtp-udp-obfs
<!-- quote: yaml-ss-inbound -->

    transport:
      <!-- quote: adtp/yaml-udp-obfs-server -->
```

```yaml typical adtp-udp-quic
<!-- quote: yaml-ss-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-server-typical -->
```

```yaml full adtp-udp-quic
<!-- quote: yaml-ss-inbound -->

    transport:
      <!-- quote: adtp/yaml-udp-quic-server -->
```

```yaml typical adtp-ftcp
<!-- quote: yaml-ss-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-server-typical -->
```

```yaml full adtp-ftcp
<!-- quote: yaml-ss-inbound -->

    transport:
      <!-- quote: adtp/yaml-ftcp-server -->
```

```yaml typical adtp-ftcp-tls
<!-- quote: yaml-ss-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tls-server-typical -->
```

```yaml full adtp-ftcp-tls
<!-- quote: yaml-ss-inbound -->

    transport:
      <!-- quote: adtp/yaml-ftcp-tls-server -->
```

`ss` is SIP004 AEAD and `ss2022` is SIP022. Both use the same fields. They differ only in the values of `cipher` and the format of `password`. See [Shadowsocks](/docs/protocols/shadowsocks/) for protocol details.

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME` and `proxy.tun.inbound`.

**`type`**: `string`

Required. Must be `ss` or `ss2022`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port. With `adtp-ftcp` or `adtp-ftcp-tls`, only the `raw` mode supports it.

**`cipher`**: `string`

The encryption method. Required. The available values depend on `type`:

- `ss` standard ciphers: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`.
- `ss` ciphers specific to Calibox: `none`, `plain`, `chacha8-lite`, `chacha8-ietf-poly1305`, `chacha12-ietf-poly1305`.
- `ss2022` standard ciphers: `2022-blake3-aes-128-gcm` (16B key), `2022-blake3-aes-256-gcm` (32B key), `2022-blake3-chacha20-poly1305` (32B key).
- `ss2022` ciphers specific to Calibox, with a 16B or 32B key: `2022-blake3-none`, `2022-blake3-chacha8-lite`, `2022-blake3-chacha8-poly1305`, `2022-blake3-chacha12-poly1305`.

> Note: Ciphers specific to Calibox are not compatible with standard clients. They only work between two Calibox endpoints.

**`password`**: `string`

The shared password for `ss`, or the Base64 master key for `ss2022`. Cannot be used with `user`.

For `ss`, the password can be empty when `cipher` is `none` or `plain`. For `ss2022`, the key length must match `cipher`.

With `ss2022`, both ends use the same key. Generate one with this command (`16` for `aes-128` ciphers, `32` for the others):

```sh
openssl rand -base64 16
```

**`user`**: `string` | `object`

A reference to an entry in the top-level [`users`](/docs/config/users/), whose `password` is used. Optional. Cannot be used with `password`.

**`allow-udp`**: `boolean`

Whether to enable UDP. Default value is `true`. When enabled, the inbound listens for native UDP on the same port and accepts UoT (UDP-over-TCP).

**`transport`**: [`object`](#transport)

The transport or plugin. Optional. If not specified, the default is `tcp`.

**`tcp-congestion`**: [`object`](#tcp-congestion)

Congestion control for accepted TCP connections. Optional. If not specified, the OS default is kept. It affects the server → client direction, which is client downloads, including UoT connections, and leaves native UDP unchanged. Supported with `tcp`, `tcp-plug-obfs` and `ws-plug-v2ray`; combining it with `tcp-plug-sip003` or `adtp-*` is an error. Only supported on Linux and Android; other platforms follow [`config.on-unprivileged.tcp-cc`](/docs/config/config/#config-on-unprivileged).

## `transport`

```yaml
transport:
  type: tcp-plug-obfs   # pick one transport
  config:               # settings of that transport
    mode: http
```

Pick a `type`, then fill in `config` from its section below. Both ends must use the same `type`.

| `type` | Use |
| --- | --- |
| `tcp` | Plain TCP. The default |
| [`tcp-plug-obfs`](#type-tcp-plug-obfs) | Built-in simple-obfs. Looks like HTTP or TLS |
| [`ws-plug-v2ray`](#type-ws-plug-v2ray) | Built-in v2ray-plugin. Uses WebSocket |
| [`tcp-plug-sip003`](#type-tcp-plug-sip003) | An external SIP003 plugin |
<!-- quote: adtp/table -->

For plugins, `config` can also be a SIP003 string separated by semicolons.

This field goes into the `config` of every type except `adtp-*` and `tcp-plug-sip003`:

**`tfo`**: `boolean | 'auto'`

Whether to enable TCP Fast Open. Only supported on Linux and Android. Default value is `false`. `auto` enables it where the platform supports it. Clients decide whether to use it.

### `type: tcp-plug-obfs`

```yaml
transport:
  type: tcp-plug-obfs
  config:
    mode: http                            # http | tls. Default: http
    # tfo: false                          # TCP Fast Open (true / false / auto), Linux and Android. Default: false
```

**`mode`**: `string`

What the traffic looks like. Must be the same as in the client. Available values: `http`, `tls`. Default value is `http`.

### `type: ws-plug-v2ray`

```yaml typical
transport:
  type: ws-plug-v2ray
  config:
    host: ws.example.org
    path: /ws
    tls: true
    certificate: ./certs/fullchain.pem
    private-key: ./certs/key.pem
```

```yaml full
transport:
  type: ws-plug-v2ray
  config:
    host: ws.example.org                  # Only accept this Host. Default: any
    path: /ws                             # Same as in the client. Default: /, any path
    mode: websocket                       # The only value. Default: websocket
    mux: false                            # The only value. Default: false
    tls: false                            # Default: false
    # certificate: ./certs/fullchain.pem  # File or PEM text. Required with tls: true
    # private-key: ./certs/key.pem        # File or PEM text. Required with tls: true
    # tfo: false                          # TCP Fast Open (true / false / auto), Linux and Android. Default: false
```

**`host`**: `string`

Only accept requests for this `Host`. Others get `404`. Optional. If not specified, every `Host` is accepted.

**`path`**: `string`

The WebSocket path. It must match on both ends. Default value is `/`, which accepts every path.

**`tls`**: `boolean`

Whether to use TLS. Default value is `false`.

**`certificate` / `private-key`**: `string`

The certificate and private key, as file paths or inline PEM. Required with `tls: true`.

**`mode`**: `string`

Always `websocket`. Can be omitted.

**`mux`**: `boolean`

Can only be `false`. Can be omitted.

### `type: tcp-plug-sip003`

```yaml
transport:
  type: tcp-plug-sip003
  config:
    plugin: /usr/local/bin/my-plugin      # Executable. Required
    # opts: 'mode=example'                # Options for the plugin. Default: none
```

**`plugin`**: `string`

The plugin executable. Required.

**`opts`**: `string` | `object`

The plugin options, passed through `SS_PLUGIN_OPTIONS`. Optional.

> Note: This transport does not support `interface-name` or `tcp-congestion`.

<!-- quote: adtp/sections-server -->

## `tcp-congestion`

On a Shadowsocks inbound, this field is set at the top level of the node and applies to the accepted outer TCP socket (`tcp`, `tcp-plug-obfs` and `ws-plug-v2ray`, including UoT). Native UDP is unchanged. External `tcp-plug-sip003` processes only connect to calibox over local loopback and `adtp-*` does not use ordinary kernel TCP sockets, so combining either with `tcp-congestion` is rejected.

<!-- quote: tcp-congestion -->
