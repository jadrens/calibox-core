---
title: dns
sidebar_position: 7
---

# dns

```yaml
dns:
  enable: true
  listen: '127.0.0.1:11053'
  enable-ipv6: true
  mode: fake-ip
  prefer: default
  enable-dns-hijack: false
  interface-name: eth0
  fake-ip-filter: ['localhost', '*.office.example.org', '+.home.arpa']
  base-ns: ['198.51.100.53']
  ns: ['https://dns.example.org/dns-query', 'tls://dot.example.org:853']
  proxy-ns: ['quic://doq.example.org:853']
  update-ns: ['https://dns.example.org/dns-query']
  fake-ip:
    ipv4-range: ['198.18.0.0/15']
    ipv6-range: ['2001:2::/64']
    mode: random
  cache:
    algorithm: lru
    ttl: 60
    retention: 86400
    enable-sliding: true
    capacity: 65536
    restart-ttl: 60
    database: ./fake-ip.sqlite
  hosts:
    enable: true
    enable-system: false
    enable-config: true
    entries:
      router.example.org: '198.51.100.1'
```

The built-in Fake-IP DNS server. It listens on TCP and UDP at the same address. The two share a limit of 128 TCP sessions and 256 concurrent queries.

**`enable`**: `boolean`

Whether to enable the built-in DNS listener and Fake-IP allocation. Default value is `true`.

**`listen`**: `IP:port`

The TCP and UDP address to listen on. Default value is `127.0.0.1:1053`. It must not conflict with an inbound or the API.

**`enable-ipv6`**: `boolean`

Whether to enable IPv6. Default value is `true`. When set to `false`, `ipv6-range` is cleared, `prefer: default` is used, and AAAA queries receive an empty `NOERROR` answer.

**`mode`**: `string`

The DNS mode. The only available value is `fake-ip`.

**`prefer`**: `string`

The preferred address family, which affects how `DIRECT` sorts addresses. Available values: `default`, `ipv4`, `ipv6`. Default value is `default`.

**`enable-dns-hijack`**: `boolean`

Whether to transparently hijack TCP and UDP traffic to port 53 that enters the core. Default value is `false`.

**`interface-name`**: `string`

The interface that all upstream DNS sockets bind to, including those of `base-ns`. The name must be `1–15` bytes long. Optional.

**`fake-ip-filter`**: `list of strings`

Domains that resolve to real IPs instead of Fake-IPs. Default value is `[]`. Supports exact names, `*.` for a single label and `+.` for a suffix. IP addresses are not accepted.

**`base-ns`**: `list of strings`

Bootstrap DNS servers used to resolve the hostnames of other upstreams. Defaults to the entries of `ns` that are IP-based, `local` or `system`; if there are none, the system resolver is used. Hostnames are not accepted, so use for example `223.5.5.5`, `tls://1.1.1.1` or `local`. Results are cached for `300s`.

**`ns`**: `list of strings`

Upstreams for `DIRECT` and for domains in `fake-ip-filter`. Default value is `[]`. If empty, the system resolver is used. `local` also means the system resolver, for A and AAAA queries; `system` is the same.

**`proxy-ns`**: `list of strings`

Upstreams that resolve the `server` hostname of HY2, VLESS and ADTP nodes that are dialed directly. Defaults to `ns`. This option works regardless of `dns.enable`.

**`update-ns`**: `list of strings`

Upstreams for `config.updates`. Defaults to `ns`.

**`fake-ip`**: [`object`](#dns-fake-ip)

The Fake-IP address pools.

**`cache`**: [`object`](#dns-cache)

The cache and persistence of Fake-IP leases.

**`hosts`**: [`object`](#dns-hosts)

The static hosts table.

### `dns.fake-ip`

```yaml
dns:
  fake-ip:
    ipv4-range: ['198.18.0.0/15']
    ipv6-range: ['2001:2::/64']
    mode: random
```

The first 2 addresses and the last address of each CIDR are reserved. The longest allowed prefix is `/30` for IPv4 and `/126` for IPv6.

**`ipv4-range`**: `list of strings`

The IPv4 CIDRs of the pool. Default value is `['198.18.0.0/15']`. CIDRs must not overlap. An empty list disables IPv4 Fake-IP.

**`ipv6-range`**: `list of strings`

The IPv6 CIDRs of the pool. Default value is `['2001:2::/64']`. CIDRs must not overlap, and IPv4-mapped ranges are not allowed.

**`mode`**: `string`

The order in which addresses are allocated. Available values: `random`, `sequential`. Default value is `random`.

### `dns.cache`

```yaml
dns:
  cache:
    algorithm: lru
    ttl: 60
    retention: 86400
    enable-sliding: true
    capacity: 65536
    restart-ttl: 60
    database: ./fake-ip.sqlite
```

A domain can hold 1 IPv4 and 1 IPv6 address. Both count as one entry in `capacity`.

**`algorithm`**: `string`

The eviction policy when the cache is full. Available values: `reject`, `fifo`, `lru`, `lfu`. Default value is `reject`.

**`ttl`**: `integer`

The TTL of DNS answers, in seconds. Default value is `60`. Must be `> 0`.

**`retention`**: `integer`

How long a lease is kept, in seconds. Default value is `86400`. Must be `>= cache.ttl`.

**`enable-sliding`**: `boolean`

Whether a reverse lookup hit extends `retention`. Default value is `true`.

**`capacity`**: `integer`

The maximum number of active domain leases. Default value is `65536`. Must be `> 0`.

**`restart-ttl`**: `integer`

How long a saved snapshot can be recovered after an in-process restart, in seconds. Default value is `60`.

**`database`**: `string`

The path of the SQLite file, which uses WAL mode. Relative paths are resolved from the directory of the YAML file. Optional.

### `dns.hosts`

```yaml
dns:
  hosts:
    enable: true
    enable-system: false
    enable-config: true
    entries:
      router.example.org: '198.51.100.1'
      dual.example.org: ['198.51.100.10', '2001:db8::10']
```

**`enable`**: `boolean`

Whether to enable the hosts table. Default value is `false`. When enabled, it takes precedence over Fake-IP.

**`enable-system`**: `boolean`

Whether to load `/etc/hosts` at startup. On Android the file is `/system/etc/hosts`. Default value is `false`.

**`enable-config`**: `boolean`

Whether to use `entries`. Default value is `true`. They override system hosts with the same name.

**`entries`**: `object`

Static mappings from names to IPs. Default value is `{}`. The IPs must not fall in an active Fake-IP pool.

## Upstream URLs

| Scheme | Default Port | Notes |
| --- | :---: | --- |
| `udp://host[:port]` or `IP[:port]` | `53` | Falls back to TCP on `TC=1` |
| `tcp://host[:port]` | `53` | 2-byte length prefix (RFC 1035) |
| `tls://host[:port]` | `853` | DoT (ALPN `dot`) |
| `https://host[:port][/path]` / `http://...` | `443` / `80` | DoH (`POST`, default `/dns-query`) |
| `quic://host[:port]` | `853` | DoQ (ALPN `doq`) |
| `system` | — | OS resolver, IN A/AAAA only |

TLS upstreams accept the parameters `?sni=<host>&ca=<path>&skip-cert-verify=true`. When several upstreams are configured, they are queried concurrently and the first answer that is not `SERVFAIL` is used. Outbound DNS sockets carry `routing-mark` automatically.

## `enable-dns-hijack` Matrix

| `enable` | `enable-dns-hijack` | Listener & Restore | Arbitrary Port 53 | TUN Local/Peer `:53` |
| :---: | :---: | --- | --- | --- |
| `true` | `false` | On | Follows `route` | Built-in DNS |
| `true` | `true` | On | Built-in DNS | Built-in DNS |
| `false` | `false` | Off | Follows `route` | Untouched |
| `false` | `true` | Off | Real IP via `ns` | Real IP via `ns` |

> Warning: Avoid setting `dns.ns` to `system` when TUN and `enable-dns-hijack: true` are both active. System lookups do not carry `routing-mark` and can loop.

## `systemd-resolved`

On Linux, the core configures `systemd-resolved` when all of these conditions are met:

- `proxy.tun.enable-auto-route: true` is set.
- `dns.enable: true` is set.
- `/etc/resolv.conf` points to `127.0.0.53` or `127.0.0.54`.

The core sets the link DNS and the `~.` domain through `/run/dbus/system_bus_socket`. It uses SASL EXTERNAL and does not call `resolvectl`. The settings are applied again when `systemd-resolved` restarts. On a clean exit the core calls `RevertLink`.
