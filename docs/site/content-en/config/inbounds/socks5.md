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
  - name: local-socks                   # Unique name. Required
    type: socks5                        # Required
    listen: '127.0.0.1:17891'           # IP:port or a list. Required
    # interface-name: eth0              # Bind to one interface. Default: not bound
    # fullcone: false                   # Fullcone NAT for direct UDP. Default: false
    <!-- quote: yaml-users -->
```

A SOCKS5 proxy that supports TCP `CONNECT` and `UDP ASSOCIATE`. The handshake timeout is `30s`. Each control connection can have at most `64` UDP target sessions, and the idle timeout is `60s`. For the protocol, see [SOCKS5](/docs/protocols/socks5/).

UDP uses a random port. If the server is behind a NAT, such as a cloud server that only has a private address, clients from the internet are told to use the address that they connected to. The firewall or security group must then allow UDP on the ephemeral ports of the system, usually `32768–60999` on Linux.

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME`, `proxy.tun.inbound` and `proxy.system-proxy.inbound`.

**`type`**: `string`

Required. Must be `socks5`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port.

**`fullcone`**: `boolean`

Whether to use Fullcone NAT for UDP sessions that connect directly. Default value is `false` (each destination uses a connected UDP socket and only accepts replies from the original target address and port). When `true`, flows from the same client source endpoint (isolated per authenticated user) share an outgoing port, accept replies from other ports or endpoints, and write the actual sender address into the SOCKS5 UDP reply header.

**`users`**: [`list of objects`](#users)

The users for RFC 1929 authentication. Optional. If set, the list must not be empty. Usernames must be unique. `username` and `password` must be `1–255` bytes long.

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
