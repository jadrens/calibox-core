---
title: Shadowsocks outbound
sidebar_label: Shadowsocks
sidebar_position: 15.06
description: Shadowsocks and SS2022 client.
tag: outbounds
---

# Shadowsocks outbound

```yaml
outbounds:
  - name: upstream-ss
    type: ss                        # or ss2022
    server: ss.example.org
    port: 8388
    cipher: chacha20-ietf-poly1305  # 2022-blake3-aes-256-gcm and others for ss2022
    password: '<password>'          # a Base64 key for ss2022
    # user: alice                   # instead of password, refers to the top-level users
    enable-udp: true
    enable-tfo: false
    # udp-over-tcp: true            # true | 1 | 2 | { enabled, version }, false by default
    # udp-over-tcp-version: 2       # with udp-over-tcp: true
    <!-- quote: yaml-dial -->

    # --- the transport is TCP by default, or simple-obfs ---
    # transport:
    #   type: tcp-plug-obfs
    #   config:
    #     mode: http                # http | tls
    #     host: cover.example.org
    #     uri: /

    # --- or v2ray-plugin ---
    # transport:
    #   type: ws-plug-v2ray
    #   config:
    #     host: ws.example.org
    #     path: /ws
    #     tls: true
    #     # headers: { X-Custom: value }
    #     skip-cert-verify: false
    #     mux: false

    # --- or an external SIP003 plugin ---
    # transport:
    #   type: tcp-plug-sip003
    #   config:
    #     plugin: /usr/local/bin/my-plugin
    #     opts: 'mode=example'

    # --- or ADTP ---
    # transport:
    #   type: adtp-udp              # adtp-udp | adtp-ftcp-mimic | adtp-ftcp-tun
    #   config:
    #     <!-- quote: yaml-adtp-common -->
    #     <!-- quote: yaml-adtp-client -->

    # --- or plain TCP, written out ---
    # transport:
    #   type: tcp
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

The upstream outbound or `dialer` group used to reach this outbound. Optional. `null` is not allowed. Not available with `adtp-*` transports. See [groups](/docs/config/group/#dialer-proxy-&-allowed-dialer-group).

**`allowed-dialer-group`**: `list of strings`

The `dialer` groups that `PUT /dialers/{name}` may select for this outbound. Optional. `[]` forbids runtime overrides, and `null` is not allowed.

**`cipher`**: `string`

The encryption method. Required. The available values are the same as for the inbound:

- `ss` standard ciphers: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`.
- `ss` ciphers specific to Calibox: `none`, `plain`, `chacha8-lite`, `chacha8-ietf-poly1305`, `chacha12-ietf-poly1305`.
- `ss2022` standard ciphers: `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`.
- `ss2022` ciphers specific to Calibox: `2022-blake3-none`, `2022-blake3-chacha8-lite`, `2022-blake3-chacha8-poly1305`, `2022-blake3-chacha12-poly1305`.

> Note: Ciphers specific to Calibox only work between two Calibox endpoints. `ss2022` requires synchronized clocks on both sides.

**`password`**: `string`

The shared password for `ss`, or the Base64 master key for `ss2022`. Cannot be used with `user`.

With `ss2022`, both ends use the same key. Generate one with this command (`16` for `aes-128` ciphers, `32` for the others):

```sh
openssl rand -base64 16
```

**`user`**: `string` | `object`

A reference to an entry in the top-level `users`. Optional. Cannot be used with `password`.

**`enable-udp`**: `boolean`

Whether to enable UDP. Default value is `true`.

**`enable-tfo`**: `boolean`

Whether to enable TCP Fast Open. Default value is `false`.

**`udp-over-tcp`**: `boolean` | `integer` | `object`

Whether to carry UDP over TCP (UoT). Default value is `false`. Accepts `true`, `1`, `2` or `{ enabled: true, version: 2 }`. `adtp-*` transports always use UoT v2 and do not accept `false` unless `enable-udp` is `false`.

**`udp-over-tcp-version`**: `integer`

The UoT version. This option is only valid with `udp-over-tcp: true`. Available values: `1`, `2`. Default value is `2`.

**`transport`**: [`object`](#transport)

The transport or plugin. Optional. If not specified, the default is `tcp`.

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
| `tcp` | Plain TCP, with no `config`. The default |
| [`tcp-plug-obfs`](#type-tcp-plug-obfs) | Built-in simple-obfs. Looks like HTTP or TLS |
| [`ws-plug-v2ray`](#type-ws-plug-v2ray) | Built-in v2ray-plugin. Uses WebSocket |
| [`tcp-plug-sip003`](#type-tcp-plug-sip003) | An external SIP003 plugin |
| [`adtp-*`](#type-adtp) | ADTP, for lossy links or links that throttle UDP |

### `type: tcp-plug-obfs`

```yaml
transport:
  type: tcp-plug-obfs
  config:
    mode: http
    host: cover.example.org
    uri: /
```

**`mode`**: `string`

What the traffic looks like. Available values: `http`, `tls`.

**`host`**: `string`

The domain used for the disguise.

**`uri`**: `string`

The request path in `http` mode.

### `type: ws-plug-v2ray`

```yaml
transport:
  type: ws-plug-v2ray
  config:
    host: ws.example.org
    path: /ws
    tls: true
```

**`host`**: `string`

The domain of the WebSocket request.

**`path`**: `string`

The WebSocket path. It must match on both ends.

**`tls`**: `boolean`

Whether to use TLS.

**`headers`**: `object`

Extra HTTP headers. Optional.

**`skip-cert-verify`**: `boolean`

Whether to skip certificate verification. Default value is `false`.

**`mux`**: `boolean`

Can only be `false`. Can be omitted.

### `type: tcp-plug-sip003`

```yaml
transport:
  type: tcp-plug-sip003
  config:
    plugin: /usr/local/bin/my-plugin
    opts: 'mode=example'
```

**`plugin`**: `string`

The plugin executable. Required.

**`opts`**: `string` | `object`

The plugin options, passed through `SS_PLUGIN_OPTIONS`. Optional.

> Note: This transport does not support `interface-name`, `bind-address` or `dialer-proxy`.

### `type: adtp-*`

```yaml
transport:
  type: adtp-udp
  config:
    mode: fec
    startup: normal
```

- `adtp-udp`: plain UDP. No privileges are required.
- `adtp-ftcp-mimic`: Fake-TCP with eBPF TCX/XDP. Requires `CAP_BPF`, `CAP_NET_ADMIN` and Linux 5.10+.
- `adtp-ftcp-tun`: Fake-TCP with a userspace TUN and `nf_tables` NAT. Requires `CAP_NET_ADMIN`.

All three take the same `config`. See [ADTP](/docs/protocols/adtp/) for protocol details. They do not support `dialer-proxy`.

<!-- quote: adtp-common -->

<!-- quote: adtp-client -->
