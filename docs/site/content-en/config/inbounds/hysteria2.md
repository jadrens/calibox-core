---
title: Hysteria 2 inbound
sidebar_label: Hysteria 2
sidebar_position: 14.07
description: Hysteria 2 listener, with its TLS, obfuscation and QUIC settings.
tag: inbounds
---

# Hysteria 2 inbound

```yaml typical
inbounds:
  - name: local-hy2
    type: hy2
    listen: '0.0.0.0:443'
    users:
      - auth: '<auth password>'   # Password of the client
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
```

```yaml full
inbounds:
  - name: local-hy2                             # Unique name. Required
    type: hy2                                   # Required
    listen: '0.0.0.0:443'                       # IP:port or a list, UDP. Required
    # interface-name: eth0                      # Bind to one interface. Default: not bound
    users:                                      # At least one
      - auth: '<auth password>'                 # Password of the client
      # - user: alice                           # Or refer to the top-level users
    # allow-udp: true                           # Relay UDP. Default: true
    # udp-idle-timeout: 60                      # Seconds, 2-600. Default: 60
    # ext:                                      # Beyond the basic Hysteria 2 protocol. Default: none
    #   send-earlydata: false                   # Accept data in the first packet. Default: false
    #   # hop-ports: '20000-20010'              # More ports for port hopping. Default: none
    # <!-- quote: yaml-hy2-quic -->
    #   disable-chrome-parrot: true             # Only for clients, so only true is possible. Default: true

    tls:                                          # Required
      <!-- quote: yaml-tls-server -->
      # alpn: [h3]                                # Default: [h3]

    # security:                                 # Default: type none
    #   type: none                              # none | obfs | masque

    # security:                                 # Obfuscation. Only one security is possible
    #   type: obfs
    #   config:
    #     type: salamander                      # salamander | header. Required
    #     password: '<obfs password>'           # 4-4096 bytes, same as in the client. Required
    #     # header: srtp                        # srtp | wechat | dtls | utp | wireguard. Default: none
    #     # max-packet-size: 1400               # 1208-65507. Default: no limit

    # security:                                 # Look like a website to others
    #   type: masque
    #   config:
    #     type: string                          # '404' | string | file | proxy. Default: '404'
    #     content: Hello                        # For string. Default: empty
    #     status-code: 200                      # For string, 200-599 except 233. Default: 200
    #     # headers: { X-Custom: value }        # For string. Default: none
    #     # dir: ./www                          # For file. Required there
    #     # url: 'http://127.0.0.1:8080'        # For proxy: http, https or unix. Required there
    #     # rewrite-host: false                 # For proxy. Send the Host of url. Default: false
    #     # x-forwarded: false                  # For proxy. Add X-Forwarded-*. Default: false
    #     # disable-cert-verify: false          # For proxy. Default: false
```

A Hysteria 2 inbound, based on QUIC and HTTP3. It listens on UDP. See [Hysteria 2](/docs/protocols/hysteria2/) for protocol details.

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME` and `proxy.tun.inbound`.

**`type`**: `string`

Required. Must be `hy2`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port.

**`users`**: `list of objects`

The users allowed to connect. Required. Must not be empty. Each item is either `auth: string` or a `user` reference to the top-level [`users`](/docs/config/users/), whose `password` is used.

**`allow-udp`**: `boolean`

Whether to relay UDP over QUIC Datagrams. Default value is `true`.

**`udp-idle-timeout`**: `integer`

The idle timeout of UDP sessions, in seconds. Default value is `60`. The valid range is `2–600`. `0` uses the default.

**`tls`**: [`object`](#tls)

The server certificates. Required.

**`security`**: [`object`](#security)

The obfuscation or masquerade settings. Default value is `{ type: none }`.

**`ext`**: [`object`](#ext)

Settings beyond the basic Hysteria 2 protocol. Optional.

**`quic`**: [`object`](#quic)

The QUIC congestion control and window settings. Optional.

## `tls`

```yaml typical
tls:
  certs:
    - cert-file: ./certs/fullchain.pem
      key-file: ./certs/key.pem
```

```yaml full
tls:
  <!-- quote: yaml-tls-server -->
  # alpn: [h3]                                # Default: [h3]
```

**`certs`**: `list of objects`

The certificates of the server. Required. Must not be empty. Each item accepts these fields:

- `cert-file`, or `cert` with inline PEM lines.
- `key-file`, or `key` with inline PEM lines.
- `server-names`, which is optional. If not specified, the SAN or CN of the certificate is used.

An exact name is matched first, then a single-level wildcard. If neither matches, the first item is used.

**`alpn`**: `list of strings`

The TLS ALPN list. Default value is `[h3]`.

**`client-ca-file` / `client-ca`**: `string` / `list of strings`

The CA used to verify client certificates. Setting it enables mTLS. Optional. Only one of the two fields can be set.

## `security`

| `type` | Use |
| --- | --- |
| `none` | Plain Hysteria 2. The default |
| [`obfs`](#type-obfs) | Scrambles packets so they do not look like QUIC. The client needs the same password |
| [`masque`](#type-masque) | Looks like an ordinary HTTP/3 website to anyone who is not authenticated |

<!-- quote: hy2-obfs -->

### `type: masque`

```yaml typical
security:
  type: masque
  config:
    type: proxy                    # Show another website to visitors
    url: 'http://127.0.0.1:8080'
```

```yaml full
security:
  type: masque
  config:
    type: string                          # '404' | string | file | proxy. Default: '404'
    content: Hello                        # For string. Default: empty
    status-code: 200                      # For string, 200-599 except 233. Default: 200
    # headers: { X-Custom: value }        # For string. Default: none
    # dir: ./www                          # For file. Required there
    # url: 'http://127.0.0.1:8080'        # For proxy: http, https or unix. Required there
    # rewrite-host: false                 # For proxy. Send the Host of url. Default: false
    # x-forwarded: false                  # For proxy. Add X-Forwarded-*. Default: false
    # disable-cert-verify: false          # For proxy. Default: false
```

`config.type` decides what visitors see. Without `config` it is `'404'`:

| `config.type` | Visitors get | Other fields |
| --- | --- | --- |
| `'404'` | A 404 page | |
| `string` | Fixed text | `content`, `status-code` (`200–599` except `233`, default `200`), `headers` (not `connection`, `transfer-encoding` or `content-length`) |
| `file` | A static website | `dir` |
| `proxy` | Another website | `url` (`http://`, `https://` or `unix:`), `rewrite-host`, `x-forwarded`, `disable-cert-verify` |

## `quic`

```yaml typical
quic:
  congestion: bbr
  bbr-profile: standard
```

```yaml full
<!-- quote: yaml-hy2-quic -->
  disable-chrome-parrot: true             # Only for clients, so only true is possible. Default: true
```

<!-- quote: hy2-quic -->

**`disable-chrome-parrot`**: `boolean`

Whether to disable the Chrome fingerprint. On the server it must be `true` or omitted, because the fingerprint only applies to clients.

## `ext`

```yaml
ext:                                      # Beyond the basic Hysteria 2 protocol. Default: none
  send-earlydata: false                   # Accept data in the first packet. Default: false
  # hop-ports: '20000-20010'              # More ports for port hopping. Default: none
```

Settings beyond the basic Hysteria 2 protocol. The other end may not support them.

**`send-earlydata`**: `boolean`

Whether to accept 0-RTT from clients. Default value is `false`. When enabled, a client that holds a session ticket can send authentication and its first data together with the `ClientHello`.

**`hop-ports`**: `string`

Additional ports to listen on for port hopping, such as `'20000-20010'`. Optional. At most `256` sockets are allowed.
