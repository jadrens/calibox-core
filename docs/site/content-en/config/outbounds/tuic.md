---
title: TUIC outbound
sidebar_label: TUIC
sidebar_position: 15.071
description: TUIC v5 client.
tag: outbounds
---

# TUIC outbound

```yaml typical
outbounds:
  - name: upstream-tuic
    type: tuic
    server: tuic.example.org
    port: 443
    uuid: '<uuid>'
    password: '<password>'
    tls:
      alpn: [h3]                                # Same as on the server
```

```yaml full
outbounds:
  - name: upstream-tuic                         # Unique name. Required
    type: tuic                                  # Required
    server: tuic.example.org                    # Domain or IP. Required
    port: 443                                   # 1-65535. Required
    uuid: '<uuid>'                              # Required without user
    password: '<password>'                      # Default: empty
    # user: alice                               # Instead of uuid and password, refers to the top-level users
    # allow-udp: true                           # Default: true
    # udp-relay-mode: native                    # native | quic. Default: native
    # udp-over-stream: false                    # Relay UDP over one stream. Default: false
    # udp-over-stream-version: 2                # Protocol version for udp-over-stream: 1 | 2. Default: 2
    # congestion-control: cubic                 # cubic | bbr | new_reno. Default: cubic
    # zero-rtt-handshake: false                 # Use 0-RTT. Default: false
    # ext:                                      # Settings beyond the base TUIC protocol. Default: none
    #   send-earlydata: false                   # Send data in the first packet when reconnecting. Default: false
    # heartbeat: 10s                            # Keep-alive interval. Default: 10s
    # idle-timeout: 30s                         # Closes an idle connection. Default: 30s
    # keep-alive-period: 0s                     # QUIC transport keep-alive interval (0 disables). Default: disabled
    # stream-receive-window: 8MiB               # Window of one stream. Default: 8MiB
    # connection-receive-window: 20MiB          # Window of the connection. Default: 20MiB
    # max-concurrent-streams: 1024              # Streams the peer may open. Default: 1024
    # initial-packet-size: 1200                 # Initial QUIC packet size in bytes (min 1200). Default: 1200
    # disable-path-mtu-discovery: false         # Do not probe for larger packets. Default: false
    <!-- quote: yaml-dial -->

    # tls:
    #   <!-- quote: yaml-tls-client -->
    #   # disable-sni: false                        # Do not send the hostname. Default: false
    #   # pin-sha256: '<SHA-256 in hex>'            # Also check this fingerprint. Default: none
    #   # alpn: [h3]                                # Must match the server. Default: not sent
```

Connects to a TUIC v5 server over QUIC. TUIC v4, which uses a token, is not supported. For the protocol, see [TUIC](/docs/protocols/tuic/).

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

Required. Must be `tuic`.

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

The upstream outbound or `dialer` group used to reach this outbound. Optional. `null` is not allowed. The dialer must support UDP. See [groups](/docs/config/group/#dialer-proxy-allowed-dialer-group).

**`allowed-dialer-group`**: `list of strings`

The `dialer` groups that `PUT /dialers/{name}` may select for this outbound. If not specified, all `dialer` groups are allowed. `[]` forbids runtime overrides, and `null` is not allowed.

**`uuid`**: `string`

The UUID of the user. Required unless `user` is set.

**`password`**: `string`

The password of the user. Optional. Leave it out if there is no password; an empty string is rejected.

**`user`**: `string` | `object`

A reference to an entry in the top-level [`users`](/docs/config/users/), whose `uuid` and `password` are used. Optional. Cannot be used with `uuid`.

**`tls`**: [`object`](#tls)

The TLS settings. Optional.

**`allow-udp`**: `boolean`

Whether to enable UDP. Default value is `true`.

**`udp-relay-mode`**: `string`

How UDP is relayed. Default value is `native`.

- `native` uses QUIC Datagrams. Latency is low, and lost packets are not sent again.
- `quic` uses one unidirectional stream per packet. Lost packets are sent again.

**`udp-over-stream`**: `boolean`

Whether to relay UDP inside one bidirectional stream. Default value is `false`. The server must support UDP over TCP of sing-box. Cannot be used with `udp-relay-mode`.

**`udp-over-stream-version`**: `integer`

Protocol version for `udp-over-stream`: `1` or `2`. Default value is `2`.

**`congestion-control`**: `string`

The QUIC congestion control: `cubic`, `bbr` or `new_reno`. Default value is `cubic`. It only affects data sent by this side.

**`zero-rtt-handshake`**: `boolean`

Kept for configurations of other TUIC clients. Default: `false`. TUIC authentication depends on the finished handshake, so this alone does not make the first reply arrive sooner. For 0-RTT use [`ext.send-earlydata`](#ext).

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
  server-name: tuic.example.org   # Must match the certificate of the server
```

```yaml full
tls:
  <!-- quote: yaml-tls-client -->
  # disable-sni: false                        # Do not send the hostname. Default: false
  # pin-sha256: '<SHA-256 in hex>'            # Also check this fingerprint. Default: none
  # alpn: [h3]                                # Must match the server. Default: not sent
```

**`server-name`**: `string`

The SNI, also used to verify the certificate. If not specified, the default is `server`.

**`ca-file` / `ca`**: `string` / `list of strings`

A custom CA, as a file path or as inline PEM lines. It replaces the built-in roots. Optional. Only one of the two fields can be set, and not with `disable-cert-verify: true`.

**`disable-cert-verify`**: `boolean`

Whether to skip verification of the server certificate. Default value is `false`.

**`pin-sha256`**: `string` | `list of strings`

The SHA-256 fingerprints of the server leaf certificate, in hex. One of them must match, in addition to the normal verification. Optional.

**`disable-sni`**: `boolean`

Whether to leave the hostname out of the handshake. Default value is `false`. The certificate is still verified against `server-name`.

**`alpn`**: `list of strings`

The TLS ALPN list, which must match the server. Optional. If not specified, no ALPN is sent.

**`client-cert-file` / `client-key-file`**: `string`

The client certificate and key for mTLS. Optional. They must be set together. `client-cert` and `client-key` take inline PEM lines instead.

**`ech-config`**: `string`

The ECHConfigList in Base64. Optional.

## `ext`

```yaml
ext:
  send-earlydata: false                   # Send data in the first packet when reconnecting. Default: false
```

Settings beyond the base TUIC protocol. Only Calibox supports them.

**`send-earlydata`**: `boolean`

Whether to send the authentication and data in the first packet when reconnecting. Default: `false`. The server must enable it too. The first connection still uses a normal handshake. On later ones, the first reply arrives after about one round trip. If the server refuses the data, it is sent again after the handshake. With a server that does not support this, the outbound works as normal TUIC.
