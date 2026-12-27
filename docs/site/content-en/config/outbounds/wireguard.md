---
title: WireGuard outbound
sidebar_label: WireGuard
sidebar_position: 15.09
description: WireGuard client that needs no network interface.
tag: outbounds
---

# WireGuard outbound

```yaml typical
outbounds:
  - name: upstream-wg
    type: wireguard
    server: wg.example.org
    port: 51820
    private-key: '<client private key>'
    public-key: '<server public key>'
    addresses: [10.0.0.2/32]              # Tunnel address of this device
```

```yaml full
outbounds:
  - name: upstream-wg                           # Unique name. Required
    type: wireguard                             # Required
    server: wg.example.org                      # Domain or IP. Required
    port: 51820                                 # 1-65535. Required
    private-key: '<client private key>'         # From wg genkey. Required
    public-key: '<server public key>'           # Required
    # preshared-key: '<Base64 key>'             # Same as on the server. Default: none
    addresses: [10.0.0.2/32, 'fd00::2/128']     # Up to one IPv4 and one IPv6. Required
    # dns: ['tls://198.51.100.53']              # Asked through the tunnel. Default: dns.proxy-ns, outside it
    # mtu: 1420                                 # Largest packet in the tunnel, 1280-9000. Default: 1420
    # persistent-keepalive: 0                   # Seconds between keepalives. Default: 0, off
    # reserved: [0, 0, 0]                       # Three bytes, if the provider asks for it. Default: [0, 0, 0]
    # allow-udp: true                           # Default: true
    <!-- quote: yaml-dial -->
```

Connects to a WireGuard server. It has its own TCP/IP stack, so it needs no root, network interface or system route. It carries TCP, UDP and pings. For the protocol, see [WireGuard](/docs/protocols/wireguard/).

> Note: On links that lose packets, uploads are slower than with the WireGuard of the operating system. The same applies to downloads by clients of the [WireGuard inbound](/docs/config/inbounds/wireguard/).

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

Required. Must be `wireguard`.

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

The upstream outbound or `dialer` group used to reach this outbound. Optional. `null` is not allowed. The upstream must support UDP. See [groups](/docs/config/group/#dialer-proxy-allowed-dialer-group).

**`allowed-dialer-group`**: `list of strings`

The `dialer` groups that `PUT /dialers/{name}` may select for this outbound. If not specified, all `dialer` groups are allowed. `[]` forbids runtime overrides, and `null` is not allowed.

**`private-key`**: `string`

The private key of this client in Base64, as printed by `wg genkey`. Required.

**`public-key`**: `string`

The public key of the server in Base64. Required.

**`preshared-key`**: `string`

An additional shared key in Base64. Optional. Must be the same on the server.

**`addresses`**: `list of strings`

The tunnel addresses of this client, from the `Address` line of a WireGuard file. Required. Accepts one IPv4 and one IPv6 address. Targets of a family without an address cannot be reached.

**`dns`**: `list of strings`

The DNS servers to ask through the tunnel when this outbound receives a domain. Optional. WireGuard only carries IP packets, so the WireGuard server cannot resolve domains itself.

| Server | Example |
| --- | --- |
| UDP | `10.0.0.1`, `10.0.0.1:5353` or `udp://10.0.0.1` |
| TCP | `tcp://10.0.0.1` |
| DoT | `tls://1.1.1.1` |
| DoH | `https://1.1.1.1/dns-query` |
| DoQ | `quic://dns.example.org` |

- The syntax is that of [`dns.ns`](/docs/config/dns/#upstream-urls), including parameters such as `?sni=`. `local` and `system` are not possible.
- Servers are asked in order. The next one is used after an error or `3` seconds.
- The hostname of a server, such as `dns.example.org`, is resolved by `dns.proxy-ns` of the core, outside the tunnel. Use an IP to avoid this.
- If `dns` is not set, all domains are resolved by `dns.proxy-ns`, outside the tunnel. The answers may then suit your location instead of that of the server.
- If this outbound receives an IP, `dns` is not used. This is the case with `redir-host`, unless [`proxy-relookup`](/docs/config/dns/#proxy-relookup) is `true`, and for domains in `fake-ip-filter`.

**`mtu`**: `integer`

The largest packet inside the tunnel. Default value is `1420`. The valid range is `1280–9000`. Lower it if connections open but no data arrives, for example with `dialer-proxy`.

**`persistent-keepalive`**: `integer`

The interval of keepalive packets, in seconds. Default value is `0`, which sends none.

**`reserved`**: `list of integers`

Three bytes, `0–255`, that replace the reserved bytes of each message. Default value is `[0, 0, 0]`. Only set it if the provider asks for it.

**`allow-udp`**: `boolean`

Whether to enable UDP. Default value is `true`. With `false`, it does not carry pings either.
