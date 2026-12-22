---
title: Direct outbound
sidebar_position: 15.01
description: Direct connections and Happy Eyeballs.
tag: outbounds
---

# Direct outbound

```yaml
outbounds:
  - name: DIRECT
    type: direct
    # interface-name: eth0      # bind to one interface
    # bind-address: 192.0.2.10  # or [ipv4, ipv6]
    # routing-mark: 100         # SO_MARK
    enable-tfo: false
    happy-eyeballs:
      enable: true
      try-delay-ms: 250
      enable-prioritize-ipv6: true
      interleave: 1
      max-concurrent-try: 4
```

Connects to the target directly through physical sockets. Domains are looked up in `dns.hosts` first, then resolved with `dns.ns` or the system resolver. Addresses in the Fake-IP ranges are filtered out.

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

**`enable-tfo`**: `boolean`

Whether to enable `TCP_FASTOPEN_CONNECT`. Default value is `false`. Linux and Android only.

**`happy-eyeballs`**: [`object`](#happy-eyeballs)

Dual-stack connection racing as described in RFC 8305. Optional.

## `happy-eyeballs`

```yaml
happy-eyeballs:
  enable: true
  try-delay-ms: 250
  enable-prioritize-ipv6: true
  interleave: 1
  max-concurrent-try: 4
```

**`enable`**: `boolean`

Whether to enable Happy Eyeballs. Default value is `true`. When set to `false`, addresses are dialed one by one and the other fields are ignored.

**`try-delay-ms`**: `integer`

The delay between connection attempts, in milliseconds. Default value is `250`. The valid range is `10–5000`.

**`enable-prioritize-ipv6`**: `boolean`

Whether to try IPv6 first. If not specified, `dns.prefer` is followed.

**`interleave`**: `integer`

The number of addresses of the preferred family tried before each address of the other family. Default value is `1`. The valid range is `1–8`.

**`max-concurrent-try`**: `integer`

The maximum number of concurrent connection attempts. Default value is `4`. The valid range is `1–16`.
