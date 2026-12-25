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
  - name: local-ss                              # Unique name. Required
    type: ss                                    # ss | ss2022. Required
    listen: '127.0.0.1:17895'                   # IP:port or a list. Required
    # interface-name: eth0                      # Bind to one interface. Default: not bound
    cipher: aes-128-gcm                         # See cipher below. Required
    password: '<password>'                      # A Base64 key for ss2022
    # user: alice                               # Instead of password, refers to the top-level users
    # enable-udp: true                          # Native UDP and UoT. Default: true

    # transport:                                # Default: type tcp
    #   type: tcp                               # Plain TCP
    #   config:
    #     # enable-tfo: false                   # TCP Fast Open, Linux and Android. Default: false

    # transport:                                # simple-obfs. Only one transport is possible
    #   type: tcp-plug-obfs
    #   config:
    #     mode: http                            # http | tls. Default: http
    #     # enable-tfo: false                   # TCP Fast Open, Linux and Android. Default: false

    # transport:                                # v2ray-plugin
    #   type: ws-plug-v2ray
    #   config:
    #     host: ws.example.org                  # Only accept this Host. Default: any
    #     path: /ws                             # Same as in the client. Default: /, any path
    #     mode: websocket                       # The only value. Default: websocket
    #     mux: false                            # The only value. Default: false
    #     tls: false                            # Default: false
    #     # certificate: ./certs/fullchain.pem  # File or PEM text. Required with tls: true
    #     # private-key: ./certs/key.pem        # File or PEM text. Required with tls: true
    #     # enable-tfo: false                   # TCP Fast Open, Linux and Android. Default: false

    # transport:                                # External SIP003 plugin
    #   type: tcp-plug-sip003
    #   config:
    #     plugin: /usr/local/bin/my-plugin      # Executable. Required
    #     # opts: 'mode=example'                # Options for the plugin. Default: none

    # transport:                                # ADTP, for lossy links
    #   type: adtp-udp                          # adtp-udp | adtp-udp-obfs | adtp-udp-quic | adtp-ftcp-driver | adtp-ftcp-tun | adtp-ftcp-raw
    #   config:
    #     cipher: none                          # none | auto | auto-fast | other ciphers. Default: none
    #     <!-- quote: yaml-adtp-common -->
    #     <!-- quote: yaml-adtp-server -->
```

`ss` is SIP004 AEAD and `ss2022` is SIP022. Both use the same fields. They differ only in the values of `cipher` and the format of `password`. See [Shadowsocks](/docs/protocols/shadowsocks/) for protocol details.

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME` and `proxy.tun.inbound`.

**`type`**: `string`

Required. Must be `ss` or `ss2022`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port. With `adtp-ftcp-*`, use `driver-iface` or `tun-name` instead.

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

**`enable-udp`**: `boolean`

Whether to enable UDP. Default value is `true`. When enabled, the inbound listens for native UDP on the same port and accepts UoT (UDP-over-TCP).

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
| `tcp` | Plain TCP. The default |
| [`tcp-plug-obfs`](#type-tcp-plug-obfs) | Built-in simple-obfs. Looks like HTTP or TLS |
| [`ws-plug-v2ray`](#type-ws-plug-v2ray) | Built-in v2ray-plugin. Uses WebSocket |
| [`tcp-plug-sip003`](#type-tcp-plug-sip003) | An external SIP003 plugin |
| [`adtp-*`](#type-adtp) | ADTP, for lossy links or links that throttle UDP |

For plugins, `config` can also be a SIP003 string separated by semicolons.

This field goes into the `config` of every type except `adtp-*` and `tcp-plug-sip003`:

**`enable-tfo`**: `boolean`

Whether to enable TCP Fast Open. Only supported on Linux and Android. Default value is `false`.

### `type: tcp-plug-obfs`

```yaml
transport:
  type: tcp-plug-obfs
  config:
    mode: http
```

**`mode`**: `string`

What the traffic looks like. Must be the same as in the client. Available values: `http`, `tls`. Default value is `http`.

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
- `adtp-udp-obfs`: UDP with every datagram scrambled by `obfs-password`. No privileges are required.
- `adtp-udp-quic`: UDP that looks like QUIC. No privileges are required. Requires `psks` and a `cipher` other than `none`.
- `adtp-ftcp-driver`: Fake-TCP with eBPF TCX/XDP. Requires `CAP_BPF`, `CAP_NET_ADMIN` and Linux 5.10+.
- `adtp-ftcp-tun`: Fake-TCP with a userspace TUN and `nf_tables` NAT. Requires `CAP_NET_ADMIN`.
- `adtp-ftcp-raw`: Fake-TCP over raw sockets, for IPv4 and IPv6. Requires `CAP_NET_RAW`, `CAP_NET_ADMIN` and Linux 5.12+.

All of them take the same `config`. See [ADTP](/docs/protocols/adtp/) for protocol details.

<!-- quote: adtp-common -->

<!-- quote: adtp-server -->
