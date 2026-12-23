---
title: HTTPS outbound
sidebar_label: HTTPS
sidebar_position: 15.04
description: Upstream HTTP CONNECT proxy over TLS.
tag: outbounds
---

# HTTPS outbound

```yaml
outbounds:
  - name: corp-https
    type: https
    server: proxy.example.org
    port: 8443
    auth:                             # omit for no authentication
      username: app
      password: '<password>'
    # user: alice                     # instead of auth, refers to the top-level users
    tls:
      server-name: proxy.example.org  # defaults to server
      # ca-file: ./certs/ca.pem
    <!-- quote: yaml-dial -->
```

Connects through an upstream HTTP/1.1 `CONNECT` proxy over TLS. TCP only.

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

Required. Must be `https`.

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

The credentials for Basic authentication. Optional.

**`user`**: `string` | `object`

A reference to an entry in the top-level `users`. Optional.

**`tls`**: [`object`](#tls)

The TLS settings of the client. Optional.

## `tls`

```yaml
tls:
  server-name: proxy.example.org
  ca-file: ./certs/ca.pem
```

**`server-name`**: `string`

The hostname used for SNI and certificate verification. If not specified, the default is `server`.

**`ca-file`**: `string`

The path of a PEM CA file. It is added to the built-in WebPKI roots. Optional.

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
