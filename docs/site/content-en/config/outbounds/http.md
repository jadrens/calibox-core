---
title: HTTP outbound
sidebar_label: HTTP
sidebar_position: 15.03
description: Upstream HTTP CONNECT proxy.
tag: outbounds
---

# HTTP outbound

```yaml
outbounds:
  - name: corp-http                             # Unique name. Required
    type: http                                  # Required
    server: proxy.example.org                   # Domain or IP. Required
    port: 8080                                  # 1-65535. Required
    # auth:                                     # Default: no authentication
    #   username: app                           # Required
    #   password: '<password>'                  # Required
    # user: alice                               # Instead of auth, refers to the top-level users
    <!-- quote: yaml-dial -->
```

Connects through an upstream HTTP/1.1 `CONNECT` proxy. TCP only. For the protocol, see [HTTP](/docs/protocols/http/).

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

Required. Must be `http`.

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

The upstream outbound or `dialer` group used to reach this outbound. Optional. `null` is not allowed. See [groups](/docs/config/group/#dialer-proxy-allowed-dialer-group).

**`allowed-dialer-group`**: `list of strings`

The `dialer` groups that `PUT /dialers/{name}` may select for this outbound. If not specified, all `dialer` groups are allowed. `[]` forbids runtime overrides, and `null` is not allowed.

**`auth`**: [`object`](#auth)

The credentials for Basic authentication. Optional. Cannot be used with `user`.

**`user`**: `string` | `object`

A reference to an entry in the top-level [`users`](/docs/config/users/). Optional. Cannot be used with `auth`. Its `username` and `short-password` are used. Without them, `name` and `password` are used.

## `auth`

```yaml
auth:
  username: app
  password: '<password>'
```

**`username`**: `string`

The username. Required. Cannot contain `:`.

**`password`**: `string`

The password. Required.
