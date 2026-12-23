---
title: HTTP inbound
sidebar_label: HTTP
sidebar_position: 14.01
description: HTTP proxy listener.
tag: inbounds
---

# HTTP inbound

```yaml
inbounds:
  - name: local-http
    type: http
    listen: '127.0.0.1:17890'
    # interface-name: eth0  # bind to one interface
    <!-- quote: yaml-users -->
```

An HTTP/1.1 and `CONNECT` proxy. TCP only. It returns `407` when authentication fails and `502` when dialing fails. It never falls back to a direct connection.

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME`, `proxy.tun.inbound` and `proxy.system-proxy.inbound`.

**`type`**: `string`

Required. Must be `http`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port.

**`users`**: [`list of objects`](#users)

The users for Basic authentication. Optional. `username` cannot contain `:`.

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
