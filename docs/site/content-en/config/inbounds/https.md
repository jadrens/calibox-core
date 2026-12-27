---
title: HTTPS inbound
sidebar_label: HTTPS
sidebar_position: 14.02
description: HTTP proxy listener over TLS.
tag: inbounds
---

# HTTPS inbound

```yaml typical
inbounds:
  - name: local-https
    type: https
    listen: '127.0.0.1:17892'
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
    users:
      - username: my-username
        password: my-password
```

```yaml full
inbounds:
  - name: local-https                   # Unique name. Required
    type: https                         # Required
    listen: '127.0.0.1:17892'           # IP:port or a list. Required
    # interface-name: eth0              # Bind to one interface. Default: not bound
    tls:                                # Required
      <!-- quote: yaml-tls-server -->
      # alpn: [http/1.1]                          # Default: not negotiated
    <!-- quote: yaml-users -->
```

An HTTP/1.1 and `CONNECT` proxy over TLS. TCP only. Of the HTTP, SOCKS5 and Mixed inbounds, only `type: https` accepts `tls`. For the protocol, see [HTTP](/docs/protocols/http/).

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME` and `proxy.tun.inbound`.

**`type`**: `string`

Required. Must be `https`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port.

**`tls`**: [`object`](#tls)

The certificate and private key of the server. Required.

**`users`**: [`list of objects`](#users)

The users for Basic authentication. Optional. If set, the list must not be empty. Usernames must be unique and cannot contain `:`.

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
  # alpn: [http/1.1]                          # Default: not negotiated
```

**`certs`**: `list of objects`

The certificates of the server. Required. Must not be empty. Each item accepts:

- `cert-file`: the certificate file. `cert` takes inline PEM lines instead.
- `key-file`: the private key file. `key` takes inline PEM lines instead.
- `server-names`: the domains this certificate is used for. Optional. If not specified, the SAN or CN of the certificate is used.

**`client-ca-file` / `client-ca`**: `string` / `list of strings`

The CA used to verify client certificates. Optional. Only one of the two fields can be set. Setting it enables mTLS.

**`alpn`**: `list of strings`

The TLS ALPN list. Optional. Only `[http/1.1]` is possible. If not specified, ALPN is not negotiated.

## `users`

```yaml
inbounds:
  - # ...
    users:
      - username: my-username
        password: my-password
      - user: alice
      - user: { id: 7 }
```

**`username`**: `string`

The username. Cannot be used with `user`.

**`password`**: `string`

The password. Must not be empty. Cannot be used with `user`.

**`user`**: `string` | `{ name: string }` | `{ id: string | integer }`

A reference to an entry in the top-level [`users`](/docs/config/users/). Its `username` and `short-password` are used. Without them, `name` and `password` are used.
