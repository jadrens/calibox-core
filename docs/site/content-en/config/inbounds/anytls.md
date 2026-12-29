---
title: AnyTLS inbound
sidebar_label: AnyTLS
sidebar_position: 14.081
description: AnyTLS listener, padding rules and fallback.
tag: inbounds
---

# AnyTLS inbound

```yaml typical
inbounds:
  - name: local-anytls
    type: anytls
    listen: '0.0.0.0:443'
    users:
      - password: '<password>'
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
```

```yaml full
inbounds:
  - name: local-anytls                          # Unique name. Required
    type: anytls                                # Required
    listen: '0.0.0.0:443'                       # IP:port or a list, TCP. Required
    # interface-name: eth0                      # Bind to an interface. Default: not bound
    users:                                      # At least one
      - password: '<password>'                  # Required
      # - user: alice                           # Or refer to the top-level users
    # allow-udp: true                           # Relay UDP. Default: true
    # tfo: false                                # TCP Fast Open (true / false / auto). Default: false
    # fallback: '127.0.0.1:8080'                # Receives connections with a wrong password. Default: closed
    # fallback-for-alpn:                        # Fallback by ALPN. Needs tls
    #   h2: '127.0.0.1:8081'
    # padding-scheme: ['stop=8', '0=30-30']     # Padding rules, one per line. Default: rules of the protocol

    tls:                                          # Plain text if omitted
      <!-- quote: yaml-tls-server -->
      # alpn: [h2, http/1.1]                      # Default: not negotiated
```

An AnyTLS inbound. It listens on TCP. For the protocol, see [AnyTLS](/docs/protocols/anytls/).

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME` and `proxy.tun.inbound`.

**`type`**: `string`

Required. Must be `anytls`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port.

**`users`**: `list of objects`

The users allowed to connect. Required. Must not be empty. Each item has a `password` or a `user` reference to the top-level [`users`](/docs/config/users/). Every `password` must be unique.

**`allow-udp`**: `boolean`

Whether to enable UDP. Default value is `true`.

**`tls`**: [`object`](#tls)

The server certificates. Without them the connection is not encrypted, so omit them only behind a program that already handles TLS.

**`tfo`**: `boolean | 'auto'`

Whether to enable TCP Fast Open. Default value is `false`. `auto` enables it where the platform supports it. Clients decide whether to use it.

**`tcp-congestion`**: [`object`](/docs/config/outbounds/vless/#transport-config-tcp-congestion)

The TCP congestion control. Optional. If not specified, the system default is kept.

**`fallback`**: `string` | `object`

Connections with a wrong password are passed on unchanged to this address, so visitors see an ordinary website. Written as `host:port` or `{ server, port }`. Optional. If not specified, they are closed.

**`fallback-for-alpn`**: `object`

The fallback address for each negotiated ALPN, written like `fallback`. Optional. Requires `tls`. Connections with an ALPN that is not listed are closed.

**`padding-scheme`**: `list of strings`

The padding rules, which are sent to the clients automatically. Optional. If not specified, the rules of the AnyTLS protocol are used. See [AnyTLS](/docs/protocols/anytls/) for the syntax. A configuration with unknown, repeated or reversed rules is rejected.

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
  # alpn: [h2]                                # Default: not negotiated
```

**`certs`**: `list of objects`

The certificates of the server. Required. Must not be empty. Each item accepts these fields:

- `cert-file`, or `cert` with inline PEM lines.
- `key-file`, or `key` with inline PEM lines.
- `server-names`, which is optional. If not specified, the SAN or CN of the certificate is used.

An exact name is matched first, then a single-level wildcard. If neither matches, the first item is used.

**`alpn`**: `list of strings`

The TLS ALPN list. Optional. If not specified, no ALPN is negotiated.

**`client-ca-file` / `client-ca`**: `string` / `list of strings`

The CA used to verify client certificates. Setting it enables mTLS. Optional. Only one of the two fields can be set.
