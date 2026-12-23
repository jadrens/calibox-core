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
  - name: local-https
    type: https
    listen: '127.0.0.1:17892'
    # interface-name: eth0  # bind to one interface
    tls:
      cert: ./certs/fullchain.pem
      key: ./certs/key.pem
    <!-- quote: yaml-users -->
```

An HTTP/1.1 and `CONNECT` proxy over TLS. TCP only. Of the HTTP, SOCKS5 and Mixed inbounds, only `type: https` accepts `tls`.

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME`, `proxy.tun.inbound` and `proxy.system-proxy.inbound`.

**`type`**: `string`

Required. Must be `https`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port.

**`tls`**: [`object`](#tls)

The certificate and private key of the server. Required.

**`users`**: [`list of objects`](#users)

The users for Basic authentication. Optional.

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

The username, written inline. Cannot be used with `user`.

**`password`**: `string`

The password, written inline. Cannot be used with `user`.

**`user`**: `string` | `{ name: string }` | `{ id: string | integer }`

A reference to an entry in the top-level `users`.
