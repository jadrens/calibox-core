---
title: TPROXY inbound
sidebar_label: TPROXY
sidebar_position: 14.05
description: Transparent proxy listener for Linux and Android.
tag: inbounds
---

# TPROXY inbound

```yaml
inbounds:
  - name: local-tproxy
    type: tproxy
    listen: '127.0.0.1:17899'
    # interface-name: eth0  # bind to one interface
    enable-tcp: true
    enable-udp: true
    max-udp-sessions: 2048
    enable-endpoint-independent-nat: false
```

A transparent proxy that uses `IP_TRANSPARENT` / `IPV6_TRANSPARENT` and `IP_RECVORIGDSTADDR`. Linux and Android only. Requires `CAP_NET_ADMIN`.

> Note: The core does not create the matching `ip rule`, `ip route local 0.0.0.0/0 dev lo` and `nftables` `tproxy` rules. They must be maintained externally and must bypass `routing-mark`.

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME`, `proxy.tun.inbound` and `proxy.system-proxy.inbound`.

**`type`**: `string`

Required. Must be `tproxy`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port.

**`enable-tcp`**: `boolean`

Whether to accept TCP. Default value is `true`. At least one of `enable-tcp` and `enable-udp` must be enabled.

**`enable-udp`**: `boolean`

Whether to accept UDP. Default value is `true`. `SO_MARK` is set on reply sockets automatically. The pool holds at most `256` reply sockets.

**`max-udp-sessions`**: `integer`

The maximum number of UDP sessions. Default value is `2048`. Must be `>= 1`.

**`enable-endpoint-independent-nat`**: `boolean`

Whether to use Fullcone NAT for UDP sessions whose target is an IP address and which connect directly. Default value is `false`.
