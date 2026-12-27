---
title: WireGuard inbound
sidebar_label: WireGuard
sidebar_position: 14.09
description: WireGuard server that needs no network interface.
tag: inbounds
---

# WireGuard inbound

```yaml
inbounds:
  - name: local-wg                                 # Unique name. Required
    type: wireguard                                # Required
    listen: '0.0.0.0:51820'                        # IP:port or a list, UDP. Required
    # interface-name: eth0                         # Bind to one interface. Default: not bound
    private-key: '<server private key>'            # From wg genkey. Required
    # mtu: 1420                                    # Largest packet in the tunnel, 1280-9000. Default: 1420
    # forward-icmp: blackhole                      # blackhole | local | route. Default: blackhole
    # fullcone: false                              # Fullcone NAT for direct UDP. Default: false
    peers:                                         # The clients. At least one
      - public-key: '<client public key>'          # Must be unique. Required
        allowed-ips: [10.0.0.2/32, 'fd00::2/128']  # Tunnel addresses of the client. Required
        # preshared-key: '<Base64 key>'            # Same as in the client. Default: none
        # persistent-keepalive: 0                  # Seconds between keepalives. Default: 0, off
```

A WireGuard server. Any WireGuard client can connect. It runs in user space, so it needs no root, network interface or system route. It listens on UDP. For the protocol, see [WireGuard](/docs/protocols/wireguard/).

Traffic from clients is handled like traffic from [TUN](/docs/config/tun/): it goes through `dns`, `sniffer` and `route`. To let clients use the DNS of the core, set any DNS address in the client, and keep `dns.enable` and `dns.hijack-dns` on.

The traffic is not tied to a user of `users`. To tell clients apart in `route`, match their tunnel address with `SRC-IP-CIDR`.

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME` and `proxy.tun.inbound`.

**`type`**: `string`

Required. Must be `wireguard`.

**`listen`**: `string or list of strings`

The address to listen on, written as `IP:port`. Required. [Several ports](/docs/config/inbounds/#several-ports) are possible. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`.

**`private-key`**: `string`

The private key of the server in Base64, as printed by `wg genkey`. Required.

**`peers`**: [`list of objects`](#peers)

The clients. Required. Must not be empty.

**`mtu`**: `integer`

The largest packet inside the tunnel. Default value is `1420`. The valid range is `1280–9000`. Use the same value in the client.

**`forward-icmp`**: `string`

What happens to pings. The values are those of [`proxy.tun.forward-icmp`](/docs/config/tun/). Default value is `blackhole`.

**`fullcone`**: `boolean`

Whether to use Fullcone NAT for UDP sessions whose target is an IP address and which connect directly. Default value is `false`.

## `peers`

**`public-key`**: `string`

The public key of the client in Base64. Required. It must be unique.

**`allowed-ips`**: `list of strings`

The tunnel addresses of the client, as CIDR. Required. Packets from other source addresses are dropped. Two clients cannot have the same entry. If entries overlap, the longest prefix wins.

**`preshared-key`**: `string`

An additional shared key in Base64, as printed by `wg genpsk`. Optional. Must be the same in the client.

**`persistent-keepalive`**: `integer`

The interval of keepalive packets to this client, in seconds. Default value is `0`, which sends none. Usually only the client behind a NAT needs this.
