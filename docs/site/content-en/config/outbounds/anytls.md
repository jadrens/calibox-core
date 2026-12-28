---
title: AnyTLS outbound
sidebar_label: AnyTLS
sidebar_position: 15.081
description: AnyTLS client.
tag: outbounds
---

# AnyTLS outbound

```yaml typical
outbounds:
  - name: upstream-anytls
    type: anytls
    server: anytls.example.org
    port: 443
    password: '<password>'
```

```yaml full
outbounds:
  - name: upstream-anytls                       # Unique name. Required
    type: anytls                                # Required
    server: anytls.example.org                  # Domain or IP. Required
    port: 443                                   # 1-65535. Required
    password: '<password>'                      # Required without user
    # user: alice                               # Instead of password, refers to the top-level users
    # allow-udp: true                           # Default: true
    # tfo: false                                # TCP Fast Open (true / false / auto), Linux and Android only. Default: false
    # idle-session-check-interval: 30s          # How often idle connections are checked. Default: 30s
    # idle-session-timeout: 30s                 # Closes connections idle for this long. Default: 30s
    # min-idle-session: 0                       # Idle connections to keep. Default: 0
    # client-metadata: 'calibox/0.1.0'          # Client identifier sent to the server. Default: calibox/<version>
    # disable-reuse: false                      # Use a new connection for every request. Default: false
    <!-- quote: yaml-happy-eyeballs -->
    <!-- quote: yaml-dial -->

    # tls:
    #   <!-- quote: yaml-tls-client -->
    #   # disable-sni: false                        # Do not send the hostname. Default: false
    #   # pin-sha256: '<SHA-256 in hex>'            # Also check this fingerprint. Default: none
    #   # alpn: [h2]                                # Must match the server. Default: not sent
```

Connects to an AnyTLS server over TCP and TLS. Requests share connections, and packets are padded by the rules of the server to hide their lengths. For the protocol, see [AnyTLS](/docs/protocols/anytls/).

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

Required. Must be `anytls`.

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

**`password`**: `string`

The authentication password. Required unless `user` is set.

**`user`**: `string` | `object`

A reference to an entry in the top-level [`users`](/docs/config/users/), whose `password` is used. Optional. Cannot be used with `password`.

**`tls`**: [`object`](#tls)

The TLS settings. Optional. The outbound always uses TLS.

**`allow-udp`**: `boolean`

Whether to enable UDP. Default value is `true`.

**`tfo`**: `boolean | 'auto'`

Whether to enable TCP Fast Open. Effective on Linux and Android; other platforms warn once and fall back to plain TCP. Default value is `false`.

`auto`: TCP Fast Open is tried first. If a SYN with data gets lost, or no answer follows, it is paused for this server and the next connections use plain TCP. The pause starts at 10 minutes, doubles with each failure and ends when the network changes. Some networks drop a SYN with data, and with `true` connections then time out.

**`idle-session-check-interval`**: `integer` | `string`

How often idle connections are checked. Must be greater than `0`. Default value is `30s`. A number means seconds. `500ms`, `30s` and `1m` are accepted too.

**`idle-session-timeout`**: `integer` | `string`

How long a connection may stay idle before it is closed. Must be greater than `0`. Default value is `30s`.

**`min-idle-session`**: `integer`

The number of idle connections that a check always keeps. Default value is `0`.

**`client-metadata`**: `string`

Client identifier sent to the server. Optional. Defaults to `calibox/<version>` when omitted or empty.

**`disable-reuse`**: `boolean`

Whether to open a new connection for every request. Default value is `false`.

**`happy-eyeballs`**: [`object`](/docs/config/outbounds/direct/#happy-eyeballs)

Tries several addresses of the server at the same time. Optional.

**`tcp-congestion`**: [`object`](/docs/config/outbounds/vless/#transport-config-tcp-congestion)

The TCP congestion control. Optional. If not specified, the system default is kept.

## `tls`

```yaml typical
tls:
  server-name: anytls.example.org   # Must match the certificate of the server
```

```yaml full
tls:
  <!-- quote: yaml-tls-client -->
  # disable-sni: false                        # Do not send the hostname. Default: false
  # pin-sha256: '<SHA-256 in hex>'            # Also check this fingerprint. Default: none
  # alpn: [h2]                                # Must match the server. Default: not sent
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
