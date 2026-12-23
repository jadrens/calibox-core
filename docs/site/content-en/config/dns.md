---
title: dns
sidebar_position: 7
---

# dns

```yaml
dns:
  enable: true                                # Default: true. All options below are optional
  # listen: '127.0.0.1:1053'                  # TCP and UDP listen address. Default: 127.0.0.1:1053
  # enable-ipv6: true                         # Answer AAAA queries. Default: true
  # mode: fake-ip                             # The only mode. Default: fake-ip
  # prefer: default                           # default | ipv4 | ipv6. Default: default
  # enable-dns-hijack: true                   # Hijack port 53 traffic. Default: true
  # interface-name: eth0                      # Interface for upstream sockets. Default: not bound
  # fake-ip-filter:                           # Domains that get real IPs. Default: []
  #   - '+.home.arpa'
  #   - 'GEOSITE,private'
  # ns:                                       # Upstreams. Default: [], the system resolver
  #   - 'https://dns.example.org/dns-query'
  #   - '198.51.100.53'
  # base-ns: ['198.51.100.53']                # Resolves upstream hostnames. Default: IPs in ns
  # proxy-ns: ['quic://doq.example.org:853']  # Resolves proxy server hostnames. Default: same as ns
  # update-ns: ['tls://dot.example.org:853']  # Used for updates. Default: same as ns
  # ns-concurrency-policy: race               # race | fallback. Default: race
  # ns-fallback-timeout: 2000                 # Milliseconds, for fallback only. Default: 2000
  # dns-filter:                               # Rules that reject an answer. Default: []
  #   - 'AND,((DOMAIN-SUFFIX,example.com),(GEOIP,CN))'
  #   - 'IP-CIDR,0.0.0.0/8'
  # fake-ip:
  #   ipv4-range: ['198.18.0.0/15']           # Default: ['198.18.0.0/15']
  #   ipv6-range: ['2001:2::/64']             # Default: ['2001:2::/64']
  #   mode: random                            # random | sequential. Default: random
  # cache:
  #   algorithm: reject                       # reject | fifo | lru | lfu. Default: reject
  #   ttl: 60                                 # Seconds. Default: 60
  #   retention: 86400                        # Seconds. Default: 86400
  #   enable-sliding: true                    # Renew a mapping when it is used. Default: true
  #   capacity: 65536                         # Maximum number of domains. Default: 65536
  #   restart-ttl: 60                         # Seconds. Default: 60
  #   database: ./fake-ip.sqlite              # Keep mappings in this file. Default: in memory
  # hosts:
  #   enable: false                           # Default: false
  #   enable-system: false                    # Also use the system hosts file. Default: false
  #   enable-config: true                     # Use entries. Default: true
  #   entries:                                # Default: {}
  #     router.example.org: '198.51.100.1'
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

Whether to transparently hijack TCP and UDP traffic to port 53 that enters the core. Default value is `true`. With TUN, also set `ns` to servers other than `local` and `system`; see the [warning](#enable-dns-hijack-matrix).

**`interface-name`**: `string`

The interface that all upstream DNS sockets bind to, including those of `base-ns`. The name must be `1–15` bytes long. Optional.

**`fake-ip-filter`**: `list of strings`

Domains that resolve to real IPs instead of Fake-IPs. Default value is `[]`. An entry is either a name pattern or a rule:

- Name pattern: an exact name, `*.` for a single label or `+.` for a suffix, for example `+.lan`.
- Rule: written like [`route`](/docs/config/route/) rules without a target, for example `GEOSITE,cn`. Available types: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `GEOSITE`, `RULE-SET`, `AND`, `OR` and `NOT`.

Only domain conditions are possible. `IP-CIDR`, `GEOIP` and rule sets that contain IP addresses are errors.

**`base-ns`**: `list of strings`

Bootstrap DNS servers used to resolve the hostnames of other upstreams. Defaults to the entries of `ns` that are IP-based, `local` or `system`; if there are none, the system resolver is used. Hostnames are not accepted, so use for example `223.5.5.5`, `tls://1.1.1.1` or `local`. Results are cached for `300s`.

**`ns`**: `list of strings`

Upstreams for `DIRECT` and for domains in `fake-ip-filter`. Default value is `[]`. If empty, the system resolver is used. `local` also means the system resolver, for A and AAAA queries; `system` is the same.

**`proxy-ns`**: `list of strings`

Upstreams that resolve the `server` hostname of HY2, VLESS and ADTP nodes that are dialed directly. Defaults to `ns`. This option works regardless of `dns.enable`.

**`update-ns`**: `list of strings`

Upstreams for `config.updates`. Defaults to `ns`.

**`ns-concurrency-policy`**: `string`

How the servers of `ns`, `base-ns`, `proxy-ns` and `update-ns` are queried. Default value is `race`.

- `race`: ask all servers of the list at once and use the first valid answer.
- `fallback`: ask the servers in order. The next one is asked only if the current one fails, returns an error such as `SERVFAIL`, gives an answer rejected by `dns-filter`, or exceeds `ns-fallback-timeout`.

**`ns-fallback-timeout`**: `integer`

How long `fallback` waits for a server, in milliseconds. Default value is `2000`, range `100–5000`. The last server always gets `5s`. Looking up the server's own hostname is not counted.

**`dns-filter`**: `list of strings`

Rules that mark an answer as invalid, written like [`route`](/docs/config/route/) rules without a target. Default value is `[]`.

Each address in an answer is checked. Domain conditions match the queried name, and IP conditions match the address. One match rejects the whole answer: `race` keeps waiting for another server and `fallback` asks the next one. If no server gives a valid answer, the lookup fails.

Available types: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `GEOSITE`, `IP-CIDR`, `IP-CIDR6`, `GEOIP`, `RULE-SET`, `AND`, `OR` and `NOT`. Conditions on the connection, such as ports, processes or source addresses, are errors.

The filter applies to all four lists. A plain `GEOIP,CN` therefore also rejects proxy servers and DNS servers whose hostname resolves to a Chinese address; combine it with a domain condition to limit it. It does not apply to `hosts`, Fake-IPs or answers without addresses.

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

> Warning: Avoid leaving `dns.ns` empty or setting it to `local` or `system` when TUN and `enable-dns-hijack: true` are both active. System lookups do not carry `routing-mark` and can loop.

## `systemd-resolved`

On Linux, the core configures `systemd-resolved` when all of these conditions are met:

- `proxy.tun.enable-auto-route: true` is set.
- `dns.enable: true` is set.
- `/etc/resolv.conf` points to `127.0.0.53` or `127.0.0.54`.

The core sets the link DNS and the `~.` domain through `/run/dbus/system_bus_socket`. It uses SASL EXTERNAL and does not call `resolvectl`. The settings are applied again when `systemd-resolved` restarts. On a clean exit the core calls `RevertLink`.
