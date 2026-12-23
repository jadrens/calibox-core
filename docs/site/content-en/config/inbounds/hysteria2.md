---
title: Hysteria 2 inbound
sidebar_label: Hysteria 2
sidebar_position: 14.07
description: Hysteria 2 listener, with its TLS, obfuscation and QUIC settings.
tag: inbounds
---

# Hysteria 2 inbound

```yaml
inbounds:
  - name: local-hy2
    type: hy2
    listen: '0.0.0.0:443'
    # interface-name: eth0      # bind to one interface
    users:
      - auth: user_1
      # - user: alice           # or refer to the top-level users
    enable-udp: true
    udp-idle-timeout: 60
    enable-zero-rtt: false
    # hop-ports: '20000-20010'  # port hopping
    tls:
      <!-- quote: yaml-tls-server -->

    security:
      type: none

    # --- or obfuscation ---
    # security:
    #   type: obfs
    #   config:
    #     type: salamander
    #     password: '<obfs password>'
    #     max-packet-size: 1350

    # --- or look like a website ---
    # security:
    #   type: masque
    #   config:
    #     type: string
    #     content: Hello
    #     status-code: 200
    #     headers: { content-type: text/plain }
    #   # config: { type: '404' }
    #   # config: { type: file, dir: ./www }
    #   # config: { type: proxy, url: 'http://127.0.0.1:8080', enable-rewrite-host: false, enable-x-forwarded: false, disable-cert-verify: false }

    <!-- quote: yaml-hy2-quic -->
```

A Hysteria 2 inbound, based on QUIC and HTTP3. It listens on UDP. See [Hysteria 2](/docs/protocols/hysteria2/) for protocol details.

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME`, `proxy.tun.inbound` and `proxy.system-proxy.inbound`.

**`type`**: `string`

Required. Must be `hy2`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port.

**`users`**: `list of objects`

The users allowed to connect. Required. Must not be empty. Each item is either an inline `auth: string` or a `user` reference to the top-level `users`.

**`enable-udp`**: `boolean`

Whether to relay UDP over QUIC Datagrams. Default value is `true`.

**`udp-idle-timeout`**: `integer`

The idle timeout of UDP sessions, in seconds. Default value is `60`. The valid range is `2–600`. `0` uses the default.

**`enable-zero-rtt`**: `boolean`

Whether to accept 0-RTT from clients. Default value is `false`. When enabled, a client that holds a session ticket can send authentication and its first data together with the `ClientHello`.

**`hop-ports`**: `string`

Additional ports to listen on for port hopping, such as `'20000-20010'`. Optional. At most `256` sockets are allowed.

**`tls`**: [`object`](#tls)

The server certificates. Required.

**`security`**: [`object`](#security)

The obfuscation or masquerade settings. Default value is `{ type: none }`.

**`quic`**: [`object`](#quic)

The QUIC congestion control and window settings. Optional.

## `tls`

```yaml
tls:
  alpn: [h3]
  client-ca-file: ./certs/client-ca.pem
  certs:
    - cert-file: ./certs/fullchain.pem
      key-file: ./certs/key.pem
      server-names: [a.example.org, '*.a.example.org']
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

```yaml
security:
  type: masque
  config:
    type: proxy
    url: 'http://127.0.0.1:8080'
```

`config.type` decides what visitors see:

| `config.type` | Visitors get | Other fields |
| --- | --- | --- |
| `'404'` | A 404 page | |
| `string` | Fixed text | `content`, `status-code` (default `200`), `headers` |
| `file` | A static website | `dir` |
| `proxy` | Another website | `url` (`http://`, `https://` or `unix:`), `enable-rewrite-host`, `enable-x-forwarded`, `disable-cert-verify` |

<!-- quote: hy2-quic -->

**`disable-chrome-parrot`**: `boolean`

Whether to disable the Chrome fingerprint. On the server it must be `true` or omitted, because the fingerprint only applies to clients.
