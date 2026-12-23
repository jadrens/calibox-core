---
title: Shadowsocks inbound
sidebar_label: Shadowsocks
sidebar_position: 14.06
description: Shadowsocks and SS2022 listener.
tag: inbounds
---

# Shadowsocks inbound

```yaml
inbounds:
  - name: local-ss
    type: ss                # or ss2022
    listen: '127.0.0.1:17895'
    # interface-name: eth0  # bind to one interface
    cipher: aes-128-gcm     # 2022-blake3-aes-128-gcm and others for ss2022
    password: '<password>'  # a Base64 key for ss2022
    # user: alice           # instead of password, refers to the top-level users
    enable-udp: true
    enable-tfo: false

    # --- the transport is TCP by default, or simple-obfs ---
    # transport:
    #   type: tcp-plug-obfs
    #   config:
    #     mode: http        # http | tls
    #     host: cover.example.org
    #     uri: /

    # --- or v2ray-plugin ---
    # transport:
    #   type: ws-plug-v2ray
    #   config:
    #     host: ws.example.org
    #     path: /ws
    #     tls: true
    #     certificate: ./certs/fullchain.pem
    #     private-key: ./certs/key.pem
    #     mode: websocket

    # --- or an external SIP003 plugin ---
    # transport:
    #   type: tcp-plug-sip003
    #   config:
    #     plugin: /usr/local/bin/my-plugin
    #     opts: 'mode=example'

    # --- or ADTP ---
    # transport:
    #   type: adtp-udp      # adtp-udp | adtp-ftcp-mimic | adtp-ftcp-tun
    #   config:
    #     <!-- quote: yaml-adtp-common -->
    #     <!-- quote: yaml-adtp-server -->

    # --- or plain TCP, written out ---
    # transport:
    #   type: tcp
```

`ss` is SIP004 AEAD and `ss2022` is SIP022. Both use the same fields. They differ only in the values of `cipher` and the format of `password`. See [Shadowsocks](/docs/protocols/shadowsocks/) for protocol details.

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME`, `proxy.tun.inbound` and `proxy.system-proxy.inbound`.

**`type`**: `string`

Required. Must be `ss` or `ss2022`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port.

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

A reference to an entry in the top-level `users`. Optional. Cannot be used with `password`.

**`enable-udp`**: `boolean`

Whether to enable UDP. Default value is `true`. When enabled, the inbound listens for native UDP on the same port and accepts UoT (UDP-over-TCP).

**`enable-tfo`**: `boolean`

Whether to enable TCP Fast Open. Default value is `false`.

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

For plugins, `config` can also be a SIP003 string separated by semicolons.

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

What the traffic looks like. Available values: `http`, `tls`. Default value is `http`.

**`host`**: `string`

The domain used for the disguise.

**`uri`**: `string`

The request path in `http` mode. Default value is `/`.

### `type: ws-plug-v2ray`

```yaml
transport:
  type: ws-plug-v2ray
  config:
    host: ws.example.org
    path: /ws
    tls: true
    certificate: ./certs/fullchain.pem
    private-key: ./certs/key.pem
```

**`host`**: `string`

The domain of the WebSocket request.

**`path`**: `string`

The WebSocket path. It must match on both ends. Default value is `/`.

**`tls`**: `boolean`

Whether to use TLS. Default value is `false`.

**`certificate` / `private-key`**: `string`

The certificate and private key, as file paths or inline PEM. Required with `tls: true`.

**`mode`**: `string`

Always `websocket`. Can be omitted.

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

> Note: This transport does not support `interface-name`.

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

All three take the same `config`. See [ADTP](/docs/protocols/adtp/) for protocol details.

<!-- quote: adtp-common -->

<!-- quote: adtp-server -->
