---
title: Hysteria 2 outbound
sidebar_label: Hysteria 2
sidebar_position: 15.07
description: Hysteria 2 client.
tag: outbounds
---

# Hysteria 2 outbound

```yaml
outbounds:
  - name: upstream-hy2                          # Unique name. Required
    type: hy2                                   # Required
    server: hy2.example.org                     # Domain or IP. Required
    port: 443                                   # 1-65535. Required
    password: '<auth password>'                 # Required without user
    # user: alice                               # Instead of password, refers to the top-level users
    # enable-udp: true                          # Default: true
    # enable-zero-rtt: false                    # Send data in the first packet. Default: false
    # ports: '443,20000-20010'                  # Ports for port hopping. Default: only port
    # hop-interval: 30                          # Seconds, at least 5, only with ports. Default: 30
    # sni: hy2.example.org                      # SNI and name to verify. Default: server
    # alpn: [h3]                                # Default: [h3]
    # disable-cert-verify: false                # Accept any certificate. Default: false
    # ca: ./certs/ca.pem                        # Replaces the built-in roots
    # pin-sha256: '<SHA-256 in hex>'            # Also check this fingerprint. Default: none
    # client-cert-file: ./certs/client.pem      # mTLS certificate, or client-cert: PEM text
    # client-key-file: ./certs/client.key       # Its private key, or client-key: PEM text
    # ech-config: '<Base64 ECHConfigList>'      # Encrypts the ClientHello. Default: none
    <!-- quote: yaml-hy2-quic -->
    #   disable-chrome-parrot: false            # Do not imitate Chrome. Default: false
    <!-- quote: yaml-dial -->

    # security:                                 # Default: type none
    #   type: none                              # none | obfs

    # security:                                 # Obfuscation. Only one security is possible
    #   type: obfs
    #   config:
    #     type: salamander                      # The only value. Required
    #     password: '<obfs password>'           # 4-4096 bytes, same as on the server. Required
    #     # max-packet-size: 1400               # 1208-65507. Default: no limit
```

Connects to a Hysteria 2 server. See [Hysteria 2](/docs/protocols/hysteria2/) for protocol details.

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

Required. Must be `hy2`.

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

The upstream outbound or `dialer` group used to reach this outbound. Optional. `null` is not allowed. The dialer must support UDP. Cannot be used with `ports`. See [groups](/docs/config/group/#dialer-proxy-allowed-dialer-group).

**`allowed-dialer-group`**: `list of strings`

The `dialer` groups that `PUT /dialers/{name}` may select for this outbound. If not specified, all `dialer` groups are allowed. `[]` forbids runtime overrides, and `null` is not allowed.

**`password`**: `string`

The authentication password. Required unless `user` is set.

**`user`**: `string` | `object`

A reference to an entry in the top-level [`users`](/docs/config/users/), whose `password` is used. Optional. Cannot be used with `password`.

**`sni`**: `string`

The TLS SNI. If not specified, the default is `server`.

**`alpn`**: `list of strings`

The TLS ALPN list. Default value is `[h3]`.

**`ca`**: `string`

The path of a custom root CA in PEM format. It replaces the built-in roots. Optional. Cannot be used with `disable-cert-verify: true`.

**`disable-cert-verify`**: `boolean`

Whether to skip verification of the server certificate. Default value is `false`.

**`pin-sha256`**: `string`

The SHA-256 fingerprint of the server leaf certificate, in hex. It is checked in addition to the normal verification. Optional.

**`client-cert-file` / `client-key-file`**: `string`

The client certificate and key for mTLS. Optional. They must be set together. `client-cert` and `client-key` take inline PEM instead.

**`ech-config`**: `string`

The ECHConfigList in Base64. Optional. Setting it disables Chrome Parrot.

**`security`**: [`object`](#security)

The obfuscation settings, which must match the server. Optional. If not specified, packets are not obfuscated.

**`ports`**: `string`

The target ports for port hopping, such as `'443,20000-20010'`. Optional. Cannot be used with `dialer-proxy`.

**`hop-interval`**: `integer`

The interval between hops, in seconds. Default value is `30`. Must be `>= 5`. This option is only valid when `ports` is set.

**`enable-udp`**: `boolean`

Whether to enable UDP. Default value is `true`.

**`enable-zero-rtt`**: `boolean`

Whether to enable 0-RTT. Default value is `false`. Enabling it disables Chrome Parrot.

With a session ticket, the client sends the authentication request and the first data together with the `ClientHello`. If the server rejects the early data, up to `64 KiB` is sent again once after the full handshake.

**`quic`**: [`object`](#quic)

The QUIC congestion control and window settings. Optional.

## `security`

| `type` | Use |
| --- | --- |
| `none` | Plain Hysteria 2. The default |
| [`obfs`](#type-obfs) | Scrambles packets so they do not look like QUIC |

<!-- quote: hy2-obfs -->

<!-- quote: hy2-quic -->

**`disable-chrome-parrot`**: `boolean`

Whether to stop imitating the QUIC fingerprint of Chrome. Default value is `false`.
