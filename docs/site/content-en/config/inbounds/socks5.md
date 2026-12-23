---
title: SOCKS5 inbound
sidebar_label: SOCKS5
sidebar_position: 14.03
description: SOCKS5 proxy listener.
tag: inbounds
---

# SOCKS5 inbound

```yaml
inbounds:
  - name: local-socks
    type: socks5
    listen: '127.0.0.1:17891'
    # interface-name: eth0  # bind to one interface
    <!-- quote: yaml-users -->
```

A SOCKS5 proxy that supports TCP `CONNECT` and `UDP ASSOCIATE`. The handshake timeout is `30s`. Each control connection can have at most `64` UDP target sessions, and the idle timeout is `60s`.

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME`, `proxy.tun.inbound` and `proxy.system-proxy.inbound`.

**`type`**: `string`

Required. Must be `socks5`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port.

**`users`**: [`list of objects`](#users)

The users for RFC 1929 authentication. Optional. `username` and `password` must be `1–255` bytes long.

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
