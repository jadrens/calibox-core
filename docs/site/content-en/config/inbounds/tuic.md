---
title: TUIC inbound
sidebar_label: TUIC
sidebar_position: 14.071
description: TUIC v5 listener.
tag: inbounds
---

# TUIC inbound

```yaml typical
inbounds:
  - name: local-tuic
    type: tuic
    listen: '0.0.0.0:443'
    users:
      - uuid: '<uuid>'
        password: '<password>'
    tls:
      alpn: [h3]
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
```

```yaml full
inbounds:
  - name: local-tuic                            # Unique name. Required
    type: tuic                                  # Required
    listen: '0.0.0.0:443'                       # IP:port or a list, UDP. Required
    # interface-name: eth0                      # Bind to an interface. Default: not bound
    users:                                      # At least one
      - uuid: '<uuid>'                          # Required
        password: '<password>'                  # Default: empty
      # - user: alice                           # Or refer to the top-level users
    # allow-udp: true                           # Relay UDP. Default: true
    # udp-idle-timeout: 60s                     # Idle timeout of UDP sessions. Default: 60s
    # auth-timeout: 3s                          # Time limit for authentication. Default: 3s
    # congestion-control: cubic                 # cubic | bbr | new_reno. Default: cubic
    # zero-rtt-handshake: false                 # Use 0-RTT. Default: false
    # ext:                                      # Settings beyond the base TUIC protocol. Default: none
    #   send-earlydata: false                   # Accept data in the first packet. Default: false
    # heartbeat: 10s                            # Keep-alive interval. Default: 10s
    # idle-timeout: 30s                         # Closes an idle connection. Default: 30s
    # keep-alive-period: 0s                     # QUIC transport keep-alive interval (0 disables). Default: disabled
    # stream-receive-window: 8MiB               # Window of one stream. Default: 8MiB
    # connection-receive-window: 20MiB          # Window of the connection. Default: 20MiB
    # max-concurrent-streams: 1024              # Streams the peer may open. Default: 1024
    # initial-packet-size: 1200                 # Initial QUIC packet size in bytes (min 1200). Default: 1200
    # disable-path-mtu-discovery: false         # Do not probe for larger packets. Default: false

    tls:                                          # Required
      <!-- quote: yaml-tls-server -->
      # alpn: [h3]                                # Default: not negotiated
```

A TUIC v5 inbound, based on QUIC. It listens on UDP and accepts every UDP relay mode of the client. For the protocol, see [TUIC](/docs/protocols/tuic/).

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME` and `proxy.tun.inbound`.

**`type`**: `string`

Required. Must be `tuic`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port.

**`users`**: `list of objects`

The users allowed to connect. Required. Must not be empty. Each item has a `uuid` and an optional `password`, or a `user` reference to the top-level [`users`](/docs/config/users/). Every `uuid` must be unique. Leave `password` out if there is none; an empty string is rejected.

**`allow-udp`**: `boolean`

Whether to enable UDP. Default value is `true`.

**`udp-idle-timeout`**: `integer` | `string`

The idle timeout of UDP sessions. Default value is `60s`. A number means seconds. `500ms`, `30s` and `1m` are accepted too.

**`auth-timeout`**: `integer` | `string`

A client that has not authenticated within this time is disconnected. Default value is `3s`.

**`tls`**: [`object`](#tls)

The server certificates. Required.

**`congestion-control`**: `string`

The QUIC congestion control: `cubic`, `bbr` or `new_reno`. Default value is `cubic`. It only affects data sent by this side.

**`zero-rtt-handshake`**: `boolean`

Whether clients may use QUIC 0-RTT. Default: `false`. Data in the first packet can be replayed. To prevent that, use [`ext.send-earlydata`](#ext) instead.

**`ext`**: [`object`](#ext)

Settings beyond the base TUIC protocol. Optional.

**`heartbeat`**: `integer` | `string`

The keep-alive interval. Default value is `10s`. A number means seconds. `500ms`, `30s` and `1m` are accepted too.

**`idle-timeout`**: `integer` | `string`

How long a connection may stay idle before it is closed. Default value is `30s`, the minimum is `1s`.

**`keep-alive-period`**: `integer` | `string`

QUIC transport keep-alive interval. Optional; disabled when omitted or `0`. A number means seconds. `500ms`, `30s` and `1m` are accepted too.

**`stream-receive-window` / `connection-receive-window`**: `integer` | `string`

The receive windows of one stream and of the whole connection. Default values are `8MiB` and `20MiB`. Accepts bytes or a value such as `8MiB`. Must not be `0`.

**`max-concurrent-streams`**: `integer`

The number of streams the peer may open at the same time. Default value is `1024`. Must not be `0`.

**`initial-packet-size`**: `integer`

Initial QUIC packet size in bytes. Values below `1200` are clamped to `1200`. Optional. Default value is `1200`.

**`disable-path-mtu-discovery`**: `boolean`

Whether to turn off path MTU discovery. Default value is `false`.

## `tls`

```yaml typical
tls:
  certs:
    - cert-file: ./certs/fullchain.pem
      key-file: ./certs/key.pem
```

```yaml full
tls:
  <!-- quote: yaml-tls-server -->
  # alpn: [h3]                                # Default: not negotiated
```

**`certs`**: `list of objects`

The certificates of the server. Required. Must not be empty. Each item accepts these fields:

- `cert-file`, or `cert` with inline PEM lines.
- `key-file`, or `key` with inline PEM lines.
- `server-names`, which is optional. If not specified, the SAN or CN of the certificate is used.

An exact name is matched first, then a single-level wildcard. If neither matches, the first item is used.

**`alpn`**: `list of strings`

The TLS ALPN list. Optional. If not specified, no ALPN is negotiated.

**`client-ca-file` / `client-ca`**: `string` / `list of strings`

The CA used to verify client certificates. Setting it enables mTLS. Optional. Only one of the two fields can be set.

## `ext`

```yaml
ext:
  send-earlydata: false                   # Accept data in the first packet. Default: false
```

Settings beyond the base TUIC protocol. Only Calibox supports them.

**`send-earlydata`**: `boolean`

Whether to accept data that clients send in the first packet. Default: `false`. When enabled, the server gives authenticated clients one-time tickets, which authenticate their next connection immediately. Each ticket and TLS session works only once, so a recorded first packet cannot be replayed. Tickets are kept in memory. After a server restart they are no longer valid, and clients fall back to a normal handshake. Other TUIC clients are not affected.
