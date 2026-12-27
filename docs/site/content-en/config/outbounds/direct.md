---
title: Direct outbound
sidebar_label: Direct
sidebar_position: 15.01
description: Direct connections and Happy Eyeballs.
tag: outbounds
---

# Direct outbound

```yaml typical
outbounds:
  - name: DIRECT           # Replaces the built-in node
    type: direct
    interface-name: eth0   # Connect through this interface
```

```yaml full
outbounds:
  - name: DIRECT                                # Unique name. DIRECT replaces the built-in one. Required
    type: direct                                # Required
    <!-- quote: yaml-bind -->
    # tfo: false                                # TCP Fast Open (true / false / auto), Linux and Android. Default: false
    <!-- quote: yaml-happy-eyeballs -->

    # tcp-congestion:                       # Default: the OS setting
    #   <!-- quote: yaml-tcp-congestion -->
```

Connects to the target directly through physical sockets. Domains are looked up in `dns.hosts` first, then resolved with `dns.ns` or the system resolver. Addresses in the Fake-IP ranges are filtered out.

Replacing `DIRECT` with a proxy node causes no loop: outbounds without `dialer-proxy` still dial directly.

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

Required. Must be `direct`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`.

**`bind-address`**: `string` | `list of strings`

The local address to bind to. Accepts one unicast IP or `[ipv4, ipv6]`. Optional.

When only one address family is configured, targets of the other family fail with `AddrNotAvailable`.

**`routing-mark`**: `integer`

The `SO_MARK` of this outbound, which overrides the process-level mark. Optional. The valid range is `1–2147483647`.

**`tfo`**: `boolean | 'auto'`

Whether to enable `TCP_FASTOPEN_CONNECT`. Default value is `false`. Linux and Android only.

`auto`: TCP Fast Open is tried first. If a SYN with data gets lost, or no answer follows, it is paused for this server and the next connections use plain TCP. The pause starts at 10 minutes, doubles with each failure and ends when the network changes. Some networks drop a SYN with data, and with `true` connections then time out.

**`happy-eyeballs`**: [`object`](#happy-eyeballs)

Dual-stack connection racing as described in RFC 8305. Optional. Enabled by default.

**`tcp-congestion`**: [`object`](#tcp-congestion)

Congestion control for direct TCP connections. Optional. If not specified, the OS default is kept. It only affects the local host → target direction, which is uploads.

## `happy-eyeballs`

```yaml
happy-eyeballs:
  enable: true
  try-delay-ms: 250
  ipver-prefer: ipv6
  interleave: 1
  max-concurrent-try: 4
```

**`enable`**: `boolean`

Whether to enable Happy Eyeballs. Default value is `true`. When set to `false`, addresses are dialed one by one and the other fields are ignored.

**`try-delay-ms`**: `integer`

The delay between connection attempts, in milliseconds. Default value is `250`. The valid range is `10–5000`.

**`ipver-prefer`**: `string`

The kind of address to try first. Available values: `ipv4`, `ipv6`. If not specified, `dns.prefer` is followed.

**`interleave`**: `integer`

The number of addresses of the preferred family tried before each address of the other family. Default value is `1`. The valid range is `1–8`.

**`max-concurrent-try`**: `integer`

The maximum number of concurrent connection attempts. Default value is `4`. The valid range is `1–16`.

## `tcp-congestion`

On a `direct` outbound, this field is set on the node itself, without `transport`.

All nodes share one warm start history table, which holds `128` entries by default. Direct connections reach many target IPs, so `warm-start` here can evict the history of VLESS or Shadowsocks connections. When both are in use, set `warm-start: false` here, or build the eBPF module with a larger `CAPACITY`.

<!-- quote: tcp-congestion -->
