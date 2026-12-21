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
  core-ns: ['198.51.100.53']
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

Built-in Fake-IP DNS listener (TCP/UDP on the same address). Shared limits: 128 TCP sessions, 256 concurrent queries.

**`enable`**: `bool`

Default `true`. Toggle built-in DNS listener and Fake-IP allocation.

**`listen`**: `SocketAddr`

Default `127.0.0.1:1053`. TCP/UDP bind address; must not conflict with inbounds or API.

**`enable-ipv6`**: `bool`

Default `true`. When `false`, clears `ipv6-range`, sets `prefer: default`, and returns empty `NOERROR` for AAAA.

**`mode`**: `string`

Fixed to `fake-ip`.

**`prefer`**: `string`

Default `default`. Values: `default` | `ipv4` | `ipv6` (affects `DIRECT` sorting).

**`enable-dns-hijack`**: `bool`

Default `false`. Transparently hijack TCP/UDP port 53 traffic entering the core.

**`interface-name`**: `string`

Optional. `1..=15` byte interface name to bind all upstream DNS sockets (including `core-ns`).

**`fake-ip-filter`**: `[string]`

Default `[]`. Exact, `*.` single-label, or `+.` suffix patterns (no IPs); matches return real IPs.

**`core-ns`**: `[string]`

Default `[]`. Bootstrap DNS (plain `IP[:port]` or `system` only) used to resolve other upstreams; cached `300s`.

**`ns`**: `[string]`

Default `[]`. Upstreams for `DIRECT` and `fake-ip-filter`; falls back to system resolver when empty.

**`proxy-ns`**: `[string]`

Default `[]`. Upstreams for direct HY2, VLESS, and ADTP `server` hostnames (independent of `dns.enable`).

**`update-ns`**: `[string]`

Default `[]`. Upstreams for `config.updates`; falls back through `ns` → `core-ns` → system.

**`fake-ip`**: [FakeIpObject](#fakeipobject)

Fake-IP address pool settings.

**`cache`**: [CacheObject](#cacheobject)

Fake-IP lease cache and persistence settings.

**`hosts`**: [HostsObject](#hostsobject)

Static hosts table settings.

### FakeIpObject

```yaml
dns:
  fake-ip:
    ipv4-range: ['198.18.0.0/15']
    ipv6-range: ['2001:2::/64']
    mode: random
```

Reserves the first 2 and last 1 addresses per CIDR (max prefix `/30` for IPv4, `/126` for IPv6).

**`ipv4-range`**: `[string]`

Default `['198.18.0.0/15']`. Non-overlapping CIDRs; empty disables IPv4 Fake-IP.

**`ipv6-range`**: `[string]`

Default `['2001:2::/64']`. Non-overlapping CIDRs; IPv4-mapped ranges forbidden.

**`mode`**: `string`

Default `random`. Values: `random` | `sequential`.

### CacheObject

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

One domain may hold 1 IPv4 and 1 IPv6 under a single `capacity` slot.

**`algorithm`**: `string`

Default `reject`. Eviction policy when full: `reject` | `fifo` | `lru` | `lfu`.

**`ttl`**: `u32`

Default `60`. DNS answer TTL in seconds (`> 0`).

**`retention`**: `u32`

Default `86400`. Lease retention in seconds (`>= cache.ttl`).

**`enable-sliding`**: `bool`

Default `true`. Extend `retention` on reverse-lookup hits.

**`capacity`**: `u32`

Default `65536`. Max active domain leases (`> 0`).

**`restart-ttl`**: `u32`

Default `60`. Snapshot recovery TTL across in-process restarts.

**`database`**: `string`

Optional SQLite file path (WAL mode, relative to YAML directory).

### HostsObject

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

**`enable`**: `bool`

Default `false`. Takes precedence over Fake-IP when enabled.

**`enable-system`**: `bool`

Default `false`. Load `/etc/hosts` (Android `/system/etc/hosts`) at startup.

**`enable-config`**: `bool`

Default `true`. Enable `entries` (overrides system hosts for matching names).

**`entries`**: `map<string, string | [string]>`

Default `{}`. Static mappings; must not overlap active Fake-IP pools.

## Upstream URLs

| Scheme | Default Port | Notes |
| --- | :---: | --- |
| `udp://host[:port]` or `IP[:port]` | `53` | Falls back to TCP on `TC=1` |
| `tcp://host[:port]` | `53` | RFC 1035 2-byte length prefix |
| `tls://host[:port]` | `853` | DoT (ALPN `dot`) |
| `https://host[:port][/path]` / `http://...` | `443` / `80` | DoH (`POST`, default `/dns-query`) |
| `quic://host[:port]` | `853` | DoQ (ALPN `doq`) |
| `system` | — | OS resolver (IN A/AAAA only) |

TLS upstreams accept `?sni=<host>&ca=<path>&skip-cert-verify=true`. Multiple upstreams race concurrently for the first non-`SERVFAIL` answer. Outbound DNS sockets automatically carry `routing-mark`.

## `enable-dns-hijack` Matrix

| `enable` | `enable-dns-hijack` | Listener & Restore | Arbitrary Port 53 | TUN Local/Peer `:53` |
| :---: | :---: | --- | --- | --- |
| `true` | `false` | On | Follows `route` | Built-in DNS |
| `true` | `true` | On | Built-in DNS | Built-in DNS |
| `false` | `false` | Off | Follows `route` | Untouched |
| `false` | `true` | Off | Real IP via `ns` | Real IP via `ns` |

> Note: Avoid setting `dns.ns` to `system` when TUN + `enable-dns-hijack: true` are active, because system lookups lack `routing-mark` and can loop.

## `systemd-resolved`

When `proxy.tun.enable-auto-route: true` and `dns.enable: true` on Linux with `/etc/resolv.conf` pointing to `127.0.0.53` / `127.0.0.54`, the core configures link DNS and `~.` directly via `/run/dbus/system_bus_socket` (SASL EXTERNAL, no `resolvectl`), re-applies on `systemd-resolved` restart, and calls `RevertLink` on clean exit.
