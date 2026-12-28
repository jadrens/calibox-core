---
title: Mixed inbound
sidebar_label: Mixed
sidebar_position: 14.04
description: SOCKS5 and HTTP on the same port.
tag: inbounds
---

# Mixed inbound

```yaml
inbounds:
  - name: local-mixed                   # Unique name. Required
    type: mixed                         # Required
    listen: '127.0.0.1:17897'           # IP:port or a list. Required
    # interface-name: eth0              # Bind to one interface. Default: not bound
    # fullcone: false                   # Fullcone NAT for direct UDP. Default: false
    <!-- quote: yaml-users -->
```

Accepts SOCKS5 and HTTP/1.1 on the same port. A connection whose first byte is `0x05` is handled as SOCKS5, and any other connection as HTTP/1.1.

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME`, `proxy.tun.inbound` and `proxy.system-proxy.inbound`.

**`type`**: `string`

Required. Must be `mixed`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port.

**`fullcone`**: `boolean`

Whether to use Fullcone NAT for SOCKS5 UDP sessions that connect directly. Default value is `false`. Works the same way as [`fullcone` on the SOCKS5 inbound](/docs/config/inbounds/socks5/).

**`users`**: [`list of objects`](#users)

The users allowed to connect. Optional. If set, the list must not be empty. Usernames must be unique and cannot contain `:`. `username` and `password` must be `1–255` bytes long.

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
