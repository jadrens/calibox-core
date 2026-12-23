---
title: SOCKS5 outbound
sidebar_label: SOCKS5
sidebar_position: 15.05
description: Upstream SOCKS5 proxy.
tag: outbounds
---

# SOCKS5 outbound

```yaml
outbounds:
  - name: corp-socks
    type: socks5
    server: proxy.example.org
    port: 1080
    auth:          # omit for no authentication
      username: app
      password: '<password>'
    # user: alice  # instead of auth, refers to the top-level users
    <!-- quote: yaml-dial -->
```

Connects through an upstream SOCKS5 proxy. Supports TCP `CONNECT` and `UDP ASSOCIATE`.

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

Required. Must be `socks5`.

**`server`**: `string`

The hostname or IP address of the server. IPv6 addresses are written without brackets. Required.

**`port`**: `integer`

The port of the server. Required. The valid range is `1–65535`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`.

**`bind-address`**: `string` | `list of strings`

The local address to bind to. Accepts one unicast IP or `[ipv4, ipv6]`. Optional.

When only one address family is configured, targets of the other family fail with `AddrNotAvailable`.

**`routing-mark`**: `integer`

The `SO_MARK` of this outbound, which overrides the process-level mark. Optional. The valid range is `1–2147483647`.

**`dialer-proxy`**: `string`

The upstream outbound or `dialer` group used to reach this outbound. Optional. `null` is not allowed. See [groups](/docs/config/group/#dialer-proxy-&-allowed-dialer-group).

**`allowed-dialer-group`**: `list of strings`

The `dialer` groups that `PUT /dialers/{name}` may select for this outbound. Optional. `[]` forbids runtime overrides, and `null` is not allowed.

**`auth`**: [`object`](#auth)

The credentials for RFC 1929 authentication. Optional.

**`user`**: `string` | `object`

A reference to an entry in the top-level `users`. Optional.

## `auth`

```yaml
auth:
  username: app
  password: '<password>'
```

**`username`**: `string`

The username. Required.

**`password`**: `string`

The password. Required.
