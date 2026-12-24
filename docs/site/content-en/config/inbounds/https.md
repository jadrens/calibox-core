---
title: HTTPS inbound
sidebar_label: HTTPS
sidebar_position: 14.02
description: HTTP proxy listener over TLS.
tag: inbounds
---

# HTTPS inbound

```yaml
inbounds:
  - name: local-https                   # Unique name. Required
    type: https                         # Required
    listen: '127.0.0.1:17892'           # IP:port or a list. Required
    # interface-name: eth0              # Bind to one interface. Default: not bound
    tls:                                # Required
      cert: ./certs/fullchain.pem       # PEM certificate chain. Required
      key: ./certs/key.pem              # PEM private key. Required
    <!-- quote: yaml-users -->
```

An HTTP/1.1 and `CONNECT` proxy over TLS. TCP only. Of the HTTP, SOCKS5 and Mixed inbounds, only `type: https` accepts `tls`.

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

```yaml
tls:
  cert: ./certs/fullchain.pem
  key: ./certs/key.pem
```

**`cert`**: `string`

The path of the PEM certificate chain. Required. Relative paths are resolved from the directory of the YAML file.

**`key`**: `string`

The path of the PEM private key. Required. Relative paths are resolved from the directory of the YAML file.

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
