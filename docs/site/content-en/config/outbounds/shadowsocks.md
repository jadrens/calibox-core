---
title: Shadowsocks outbound
sidebar_label: Shadowsocks
sidebar_position: 15.06
description: Shadowsocks and SS2022 client.
tag: outbounds
---

# Shadowsocks outbound

```yaml typical tcp
<!-- quote: yaml-ss-outbound-typical -->
    transport:      # The default, so transport can be left out
      type: tcp
```

```yaml full tcp
<!-- quote: yaml-ss-outbound -->

    transport:
      type: tcp
      config:
        tfo: false                            # TCP Fast Open (true / false / auto), Linux and Android. Default: false

    # tcp-congestion:                         # Default: the OS setting
    #   <!-- quote: yaml-tcp-congestion -->
```

```yaml typical tcp-plug-obfs
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      type: tcp-plug-obfs
      config:
        mode: http
        host: cover.example.org
        uri: /
```

```yaml full tcp-plug-obfs
<!-- quote: yaml-ss-outbound -->

    transport:
      type: tcp-plug-obfs
      config:
        mode: http                            # http | tls. Default: http
        host: cover.example.org               # Domain to show. Default: server
        uri: /                                # Path for http. Default: /
        # tfo: false                          # TCP Fast Open (true / false / auto), Linux and Android. Default: false

    # tcp-congestion:                         # Default: the OS setting
    #   <!-- quote: yaml-tcp-congestion -->
```

```yaml typical ws-plug-v2ray
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      type: ws-plug-v2ray
      config:
        host: ws.example.org
        path: /ws
        tls: true
```

```yaml full ws-plug-v2ray
<!-- quote: yaml-ss-outbound -->

    transport:
      type: ws-plug-v2ray
      config:
        host: ws.example.org                  # Host and SNI. Default: server
        path: /ws                             # Same as on the server. Default: /
        mode: websocket                       # The only value. Default: websocket
        mux: false                            # The only value. Default: false
        tls: false                            # Default: false
        disable-cert-verify: false            # Accept any certificate. Default: false
        # headers: { X-Custom: value }        # Extra HTTP headers. Default: none
        # tfo: false                          # TCP Fast Open (true / false / auto), Linux and Android. Default: false

    # tcp-congestion:                         # Default: the OS setting
    #   <!-- quote: yaml-tcp-congestion -->
```

```yaml typical tcp-plug-sip003
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      type: tcp-plug-sip003
      config:
        plugin: /usr/local/bin/my-plugin
```

```yaml full tcp-plug-sip003
<!-- quote: yaml-ss-outbound -->

    transport:
      type: tcp-plug-sip003
      config:
        plugin: /usr/local/bin/my-plugin      # Executable. Required
        # opts: 'mode=example'                # Options for the plugin. Default: none
```

```yaml typical adtp-udp
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-client-typical -->
```

```yaml full adtp-udp
<!-- quote: yaml-ss-outbound -->

    transport:                              # Not with dialer-proxy
      <!-- quote: adtp/yaml-udp-client -->
```

```yaml typical adtp-udp-obfs
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-client-typical -->
```

```yaml full adtp-udp-obfs
<!-- quote: yaml-ss-outbound -->

    transport:                              # Not with dialer-proxy
      <!-- quote: adtp/yaml-udp-obfs-client -->
```

```yaml typical adtp-udp-quic
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-client-typical -->
```

```yaml full adtp-udp-quic
<!-- quote: yaml-ss-outbound -->

    transport:                              # Not with dialer-proxy
      <!-- quote: adtp/yaml-udp-quic-client -->
```

```yaml typical adtp-ftcp
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-client-typical -->
```

```yaml full adtp-ftcp
<!-- quote: yaml-ss-outbound -->

    transport:                              # Not with dialer-proxy
      <!-- quote: adtp/yaml-ftcp-client -->
```

```yaml typical adtp-ftcp-tls
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tls-client-typical -->
```

```yaml full adtp-ftcp-tls
<!-- quote: yaml-ss-outbound -->

    transport:                              # Not with dialer-proxy
      <!-- quote: adtp/yaml-ftcp-tls-client -->
```

`ss` is SIP004 AEAD and `ss2022` is SIP022. Both use the same fields. See [Shadowsocks](/docs/protocols/shadowsocks/) for protocol details.

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

Required. Must be `ss` or `ss2022`.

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

**`cipher`**: `string`

The encryption method. Required. The available values are the same as for the inbound:

- `ss` standard ciphers: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`.
- `ss` ciphers specific to Calibox: `none`, `plain`, `chacha8-lite`, `chacha8-ietf-poly1305`, `chacha12-ietf-poly1305`.
- `ss2022` standard ciphers: `2022-blake3-aes-128-gcm` (16B key), `2022-blake3-aes-256-gcm` (32B key), `2022-blake3-chacha20-poly1305` (32B key).
- `ss2022` ciphers specific to Calibox, with a 16B or 32B key: `2022-blake3-none`, `2022-blake3-chacha8-lite`, `2022-blake3-chacha8-poly1305`, `2022-blake3-chacha12-poly1305`.

> Note: Ciphers specific to Calibox only work between two Calibox endpoints. `ss2022` requires synchronized clocks on both sides.

**`password`**: `string`

The shared password for `ss`, or the Base64 master key for `ss2022`. Cannot be used with `user`. For servers with identity keys, `ss2022` also accepts several keys joined with `:`.

With `ss2022`, both ends use the same key. Generate one with this command (`16` for `aes-128` ciphers, `32` for the others):

```sh
openssl rand -base64 16
```

**`user`**: `string` | `object`

A reference to an entry in the top-level [`users`](/docs/config/users/), whose `password` is used. Optional. Cannot be used with `password`.

**`allow-udp`**: `boolean`

Whether to enable UDP. Default value is `true`.

**`udp-over-tcp`**: `boolean` | `integer` | `object`

Whether to carry UDP over TCP (UoT). Default value is `false`. Accepts `true`, `1`, `2` or `{ enabled: true, version: 2 }`. Over `adtp-*`, `false` (default) uses native ADTP datagrams with automatic fragmentation; explicit `true`/`1`/`2` uses UoT over ADTP streams.

**`udp-over-tcp-version`**: `integer`

The UoT version. Takes precedence over the version in `udp-over-tcp`. Has no effect while UoT is off. Available values: `1`, `2`. Default value is `2`.

**`transport`**: [`object`](#transport)

The transport or plugin. Optional. If not specified, the default is `tcp`.

**`tcp-congestion`**: [`object`](#tcp-congestion)

Congestion control for outbound TCP connections. Optional. If not specified, the OS default is kept. It affects the local host → server direction, which is uploads, including UoT connections, and leaves native UDP unchanged. Supported with `tcp`, `tcp-plug-obfs` and `ws-plug-v2ray`; combining it with `tcp-plug-sip003` or `adtp-*` is an error. When `dialer-proxy` routes through another outbound, the outer TCP socket is opened by that dialer outbound instead.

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

This field goes into the `config` of every type except `adtp-*` and `tcp-plug-sip003`:

**`tfo`**: `boolean | 'auto'`

Whether to enable TCP Fast Open. Only supported on Linux and Android. Default value is `false`.

`auto`: TCP Fast Open is tried first. If a SYN with data gets lost, or no answer follows, it is paused for this server and the next connections use plain TCP. The pause starts at 10 minutes, doubles with each failure and ends when the network changes. Some networks drop a SYN with data, and with `true` connections then time out.

### `type: tcp-plug-obfs`

```yaml
transport:
  type: tcp-plug-obfs
  config:
    mode: http                            # http | tls. Default: http
    host: cover.example.org               # Domain to show. Default: server
    uri: /                                # Path for http. Default: /
    # tfo: false                          # TCP Fast Open (true / false / auto), Linux and Android. Default: false
```

**`mode`**: `string`

What the traffic looks like. Available values: `http`, `tls`. Default value is `http`.

**`host`**: `string`

The domain used for the disguise. If not specified, the default is `server`.

**`uri`**: `string`

The request path in `http` mode. Default value is `/`.

### `type: ws-plug-v2ray`

```yaml typical
transport:
  type: ws-plug-v2ray
  config:
    host: ws.example.org
    path: /ws
    tls: true
```

```yaml full
transport:
  type: ws-plug-v2ray
  config:
    host: ws.example.org                  # Host and SNI. Default: server
    path: /ws                             # Same as on the server. Default: /
    mode: websocket                       # The only value. Default: websocket
    mux: false                            # The only value. Default: false
    tls: false                            # Default: false
    disable-cert-verify: false            # Accept any certificate. Default: false
    # headers: { X-Custom: value }        # Extra HTTP headers. Default: none
    # tfo: false                          # TCP Fast Open (true / false / auto), Linux and Android. Default: false
```

**`host`**: `string`

The domain of the WebSocket request, also used as the SNI. If not specified, the default is `server`.

**`path`**: `string`

The WebSocket path. It must match on both ends. Default value is `/`.

**`tls`**: `boolean`

Whether to use TLS. Default value is `false`.

**`headers`**: `object`

Extra HTTP headers. Optional.

**`disable-cert-verify`**: `boolean`

Whether to skip certificate verification. Default value is `false`.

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

> Note: This transport does not support `interface-name`, `bind-address`, `routing-mark`, `dialer-proxy` or `tcp-congestion`.

<!-- quote: adtp/sections-client -->

## `tcp-congestion`

On a Shadowsocks outbound, this field is set at the top level of the node and applies to the outer TCP socket opened to the server (`tcp`, `tcp-plug-obfs` and `ws-plug-v2ray`, including UoT). Native UDP is unchanged. External `tcp-plug-sip003` processes only connect to calibox over local loopback and `adtp-*` does not use ordinary kernel TCP sockets, so combining either with `tcp-congestion` is rejected.

<!-- quote: tcp-congestion -->
