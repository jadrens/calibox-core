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
  - name: local-tproxy                        # Unique name. Required
    type: tproxy                              # Required
    listen: '127.0.0.1:17899'                 # IP:port or a list. Required
    # interface-name: eth0                    # Bind to one interface. Default: not bound
    # enable-tcp: true                        # At least one of TCP and UDP is needed. Default: true
    # enable-udp: true                        # Default: true
    # max-udp-sessions: 2048                  # At least 1. Default: 2048
    # enable-endpoint-independent-nat: false  # Fullcone NAT for direct UDP. Default: false
```

A transparent proxy that uses `IP_TRANSPARENT` / `IPV6_TRANSPARENT` and `IP_RECVORIGDSTADDR`. Linux and Android only. Requires `CAP_NET_ADMIN`. On other platforms `--check` fails.

> Note: The core does not create the matching `ip rule`, `ip route local 0.0.0.0/0 dev lo` and `nftables` `tproxy` rules. They must be maintained externally and must let outbound traffic that carries `routing-mark` through.

A connection whose target is the listener itself is rejected as a loop. That is the case when the target port is the listen port, and the target IP is the listen address, a loopback or unspecified address, or an address of the local host.

Connections that go to `DIRECT` or `dirtls-reality-vision` without `dialer-proxy` are forwarded with `splice(2)`, without copying the data to user space.

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME` and `proxy.tun.inbound`.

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
