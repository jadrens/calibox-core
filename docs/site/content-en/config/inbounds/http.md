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
  - name: local-http                    # Unique name. Required
    type: http                          # Required
    listen: '127.0.0.1:17890'           # IP:port or a list. Required
    # interface-name: eth0              # Bind to one interface. Default: not bound
    <!-- quote: yaml-users -->
```

An HTTP/1.1 and `CONNECT` proxy. TCP only. Requests can be [marked](/docs/config/route/#request-marks) with `X-Calibox-Mark` for the rules. It returns `407` when authentication fails and `502` when dialing fails. It never falls back to a direct connection. For the protocol, see [HTTP](/docs/protocols/http/).

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME`, `proxy.tun.inbound` and `proxy.system-proxy.inbound`.

**`type`**: `string`

Required. Must be `http`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port.

**`users`**: [`list of objects`](#users)

The users for Basic authentication. Optional. If set, the list must not be empty. Usernames must be unique and cannot contain `:`.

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
