---
title: dns
sidebar_position: 7
---

# dns

```yaml typical
dns:
  enable: true
  ns:                                      # Upstream servers
    - 'https://dns.example.org/dns-query'
    - '198.51.100.53'                      # Also resolves the domain above
  fake-ip-filter:                          # Domains answered with their real IP
    - '+.home.arpa'
```

```yaml full
dns:
  enable: true                                # Default: true. All options below are optional
  # listen: '127.0.0.1:1053'                  # TCP and UDP listen address. Default: 127.0.0.1:1053
  # ipv6: true                                # Answer AAAA queries. Default: true
  # mode: fake-ip                             # fake-ip | redir-host. Default: fake-ip
  # prefer: default                           # default | ipv4 | ipv6. Default: default
  # hijack-dns: true                          # Hijack port 53 traffic. Default: true
  # interface-name: eth0                      # Interface for upstream sockets. Default: not bound
  # fake-ip-filter:                           # Domains that get real IPs. Default: []
  #   - '+.home.arpa'
  #   - 'GEOSITE,private'
  # ns:                                       # Upstreams. Default: [], the system resolver
  #   - 'https://dns.example.org/dns-query'
  #   - '198.51.100.53'
  # dns-route: follow-route                   # Outbound for ns queries: follow-route | rules. Default: follow-route
  # proxy-relookup: false                     # Send proxies the domain instead of a real IP. Default: false
  # base-ns: ['198.51.100.53']                # Resolves upstream hostnames. Default: IPs in ns
  # proxy-ns: ['quic://doq.example.org:853']  # Resolves proxy server hostnames. Default: same as ns
  # update-ns: ['tls://dot.example.org:853']  # Used for updates. Default: same as ns
  # ns-concurrency-policy: race               # race | fallback. Default: race
  # ns-fallback-timeout: 2000                 # Milliseconds, for fallback only. Default: 2000
  # dns-filter:                               # Rules that reject an answer. Default: []
  #   - 'AND,((DOMAIN-SUFFIX,example.com),(DST-GEOIP,CN))'
  #   - 'DST-IP-CIDR,0.0.0.0/8,REFUSED'       # Optional response code at the end. Default: NXDOMAIN
  # fake-ip:
  #   ipv4-range: ['198.18.0.0/15']           # Default: ['198.18.0.0/15']
  #   ipv6-range: ['2001:2::/64']             # Default: ['2001:2::/64']
  #   mode: random                            # random | sequential. Default: random
  # cache:
  #   algorithm: reject                       # reject | fifo | lru | lfu. Default: reject
  #   ttl: 60                                 # TTL of answers in seconds. Default: 60
  #   retention: 86400                        # Seconds to keep a mapping, at least ttl. Default: 86400
  #   auto-sliding: true                      # Renew a mapping when it is used. Default: true
  #   capacity: 65536                         # Maximum number of domains. Default: 65536
  #   restart-ttl: 60                         # Seconds to keep mappings after an exit. Default: 60
  #   database: ./fake-ip.sqlite              # Keep mappings in this file. Default: in memory
  # hosts:
  #   enable: false                           # Use the hosts table. Default: false
  #   use-system: false                       # Also use the system hosts file. Default: false
  #   use-config: true                        # Use entries. Default: true
  #   entries:                                # Default: {}
  #     router.example.org: '198.51.100.1'
  # lab:                                      # Only for lab:// servers in ns
  #   strategy: split-labels-pointer          # How a query is written, see below. Default: split-labels-pointer
  #   pointer-chain-depth: 20                 # 18-64. Default: 20
  #   padding-bytes: 32                       # 1-256. Default: 32
  #   fake-qdcount: 2                         # 2-16. Default: 2
  #   q2-type: AAAA                           # AAAA | TXT | ANY. Default: AAAA
  #   decoy-domain: example.com               # Default: example.com
  #   flags-z: true                           # Default: true
  #   flags-tc: false                         # Default: false
  #   fake-ancount: 1                         # 0-65535. Default: 1
  #   fake-nscount: 0                         # 0-65535. Default: 0
  #   fake-arcount: 0                         # 0-65535. Default: 0
```

The built-in DNS server. It listens on TCP and UDP at the same address. The number of TCP sessions and of concurrent queries is limited to `perf.dns-max-concurrent` each.

**`enable`**: `boolean`

Whether to enable the DNS listener, Fake-IP allocation and `hosts`. Default value is `true`. `ns`, `base-ns`, `proxy-ns`, `update-ns` and `hijack-dns` also work without it, see [the table](#hijack-dns-matrix).

**`listen`**: `IP:port`

The TCP and UDP address to listen on. Default value is `127.0.0.1:1053`. It must not conflict with an inbound or the API.

**`ipv6`**: `boolean`

Whether to enable IPv6. Default value is `true`. When set to `false`, `ipv6-range` is cleared, `prefer: default` is used, and AAAA queries receive an empty `NOERROR` answer.

**`mode`**: `string`

What clients get as the address of a domain. Default value is `fake-ip`. See the [flowcharts of both modes](/docs/config/dns/modes/).

- `fake-ip`: an address from the [`fake-ip`](#dns-fake-ip) pools. The core restores the domain when a client connects to it.
- `redir-host`: the real addresses, looked up with `ns`. The core remembers which domain each address was given for, so domain rules in `route` still work, and IP rules use the real address. The connection goes to the address the client chose, unless the [sniffer](/docs/config/sniffer/) overrides it. If domains share an address, the one that was looked up last counts; the sniffer can correct this.

`redir-host` does not use `fake-ip`, `fake-ip-filter` and the `algorithm`, `auto-sliding`, `restart-ttl` and `database` options of `cache`.

In both modes, the core remembers the domain of each real address it gave to a client, including domains in `fake-ip-filter` and `hosts`. It keeps up to `cache.capacity` addresses for `cache.retention` seconds, in memory only.

**`prefer`**: `string`

Which addresses the core tries first when it connects to a domain itself, for `DIRECT` and for proxy servers. Available values: `default` (the order of the answer), `ipv4`, `ipv6`. Default value is `default`. Answers to clients are not changed.

**`hijack-dns`**: `boolean`

Whether to transparently hijack TCP and UDP traffic to port 53 that enters the core. Default value is `true`. With TUN, also set `ns` to servers other than `local` and `system`; see the [warning](#hijack-dns-matrix).

**`interface-name`**: `string`

The interface that all upstream DNS sockets bind to, including those of `base-ns`. The name must be `1–15` bytes long. Optional.

**`fake-ip-filter`**: `list of strings`

Domains that resolve to real IPs instead of Fake-IPs. Default value is `[]`. An entry is either a name pattern or a rule:

- Name pattern: an exact name, `*.` for a single label or `+.` for a suffix, for example `+.lan`.
- Rule: written like [`route`](/docs/config/route/) rules without a target, for example `GEOSITE,cn`. Available types: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `DOMAIN-WILDCARD`, `GEOSITE`, `RULE-SET`, `AND`, `OR` and `NOT`.

Only domain conditions are possible. `DST-IP-CIDR`, `DST-GEOIP` and rule sets that contain IP addresses are errors.

<a id="proxy-relookup"></a>

**`proxy-relookup`**: `boolean`

What a proxy server receives when an app connects to a real IP that it got from `ns`: a domain in `fake-ip-filter`, or any domain in `redir-host` mode. Default value is `false`.

- `false`: the IP. The proxy server connects to the address the app got.
- `true`: the domain. The proxy server looks it up again and can connect to another address.

`route` is matched as before, and `DIRECT` connects to the IP. The IP is also sent if the domain is in `hosts`, or if the sniffer finds a different domain in the connection. If the [sniffer](/docs/config/sniffer/) overrides the destination, which is its default, the sniffed domain replaces the IP in all these cases. A domain with a Fake-IP is always sent as the domain, even if an IP rule in `route` looked up its address.

**`base-ns`**: `list of strings`

Bootstrap DNS servers used to resolve the hostnames of other upstreams. Defaults to the entries of `ns` that are IP-based, `local` or `system`; if there are none, the system resolver is used. Hostnames are not accepted, so use for example `223.5.5.5`, `tls://1.1.1.1` or `local`. Results are cached for `300s`.

**`ns`**: `list of strings`

Upstreams for `DIRECT`, for domains in `fake-ip-filter` and for all domains in `redir-host` mode. [`dns-route`](#dns-route) decides which outbound carries the queries. Default value is `[]`. If empty, the system resolver is used. `local` also means the system resolver, for A and AAAA queries; `system` is the same.

<a id="dns-route"></a>

**`dns-route`**: `string` or `list of strings`

Which outbound carries the queries to `ns`. Default value is `follow-route`.

- `follow-route`: the outbound that [`route`](/docs/config/route/) selects for the domain. A domain that goes through a proxy is also looked up through that proxy, and a `DIRECT` domain is looked up directly.
- A list of `route` rules with a target, for example `GEOSITE,cn,DIRECT`. Only domain conditions and `MATCH` are possible: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `DOMAIN-WILDCARD`, `GEOSITE`, `RULE-SET`, `AND`, `OR` and `NOT`. Others, such as `DST-GEOIP` or `DST-PORT`, are errors. Domains without a match use `follow-route`.

```yaml
dns:
  mode: redir-host
  ns: ['tls://1.1.1.1']
  dns-route:
    - 'GEOSITE,cn,DIRECT'
    - 'MATCH,PROXY'
```

Details:

- Only the domain is known during a lookup. `follow-route` therefore skips rules that also depend on something else, such as `DST-GEOIP`, `DST-PORT`, `PROCESS-NAME` or `LUA`, and uses the next one that matches. Without a match, the query is direct.
- If the target is `REJECT`, the domain is not looked up and the client gets `NXDOMAIN`.
- `localhost` is always looked up directly.
- The modes `global` and `direct` apply to queries as well.
- Lookups by the core itself, for a connection through `DIRECT` or for an IP rule in `route`, are direct unless a rule in the list matches.
- `proxy-ns`, `base-ns` and `update-ns` are always queried directly, also when `proxy-ns` or `update-ns` default to `ns`.
- Through a proxy, `local` and `system` are skipped if `ns` has other servers. If it has none, the system resolver is used directly.
- The proxy resolves the hostname of a server in `ns`, so `base-ns` is not needed for it. `udp://` servers are queried over TCP if the proxy does not support UDP.

**`proxy-ns`**: `list of strings`

Upstreams that resolve the `server` hostname of outbounds that the core connects to directly. Defaults to `ns`. This option works regardless of `dns.enable`.

**`update-ns`**: `list of strings`

Upstreams for `config.updates`. Defaults to `ns`.

<a id="ns-concurrency-policy"></a>

**`ns-concurrency-policy`**: `string`

How the servers of `ns`, `base-ns`, `proxy-ns` and `update-ns` are queried. Default value is `race`.

- `race`: ask all servers of the list at once and use the first valid answer.
- `fallback`: ask the servers in order. The next one is asked only if the current one fails, returns an error such as `SERVFAIL`, gives an answer rejected by `dns-filter`, or exceeds `ns-fallback-timeout`. A server that times out or fails to connect 2 times in a row is moved behind the others for `30s`, then retried on one query staggered with the next server and restored to its place as soon as it answers or the network changes. `SERVFAIL`, `REFUSED` and answers rejected by `dns-filter` do not change the order; if every server is unreachable, all are still asked in order.

**`ns-fallback-timeout`**: `integer`

How long `fallback` waits for a server, in milliseconds. Default value is `2000`, range `100–5000`. The last server always gets `5s`. Looking up the server's own hostname is not counted. Lookups for a connection stop after `15s` in total, and those for an IP rule in `route` after `5s`.

**`dns-filter`**: `list of strings`

Rules that mark an answer as invalid, written like [`route`](/docs/config/route/) rules without a target. Default value is `[]`.

Each address in an answer is checked. Domain conditions match the queried name, and IP conditions match the address. One match rejects the whole answer: `race` keeps waiting for another server and `fallback` asks the next one. If no server gives a valid answer, the lookup fails.

A rule can end with the response code that clients get when every server's answer was rejected: `NXDOMAIN` (default), `REFUSED`, `NOTIMP`, `SERVFAIL` or `FORMERR`, for example `DST-IP-CIDR,0.0.0.0/8,REFUSED`. If several rules rejected answers, the first of them in the list decides. If a server failed for another reason, such as a timeout or an error code of its own, clients get `SERVFAIL`.

Available types: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `DOMAIN-WILDCARD`, `GEOSITE`, `DST-IP-CIDR`, `DST-IP-CIDR6`, `DST-GEOIP`, `IP-SUFFIX`, `IP-VERSION`, `IP-ASN`, `RULE-SET`, `AND`, `OR` and `NOT`. Conditions on the connection, such as ports, processes or source addresses, are errors.

The filter applies to all four lists. A plain `DST-GEOIP,CN` therefore also rejects proxy servers and DNS servers whose hostname resolves to a Chinese address; combine it with a domain condition to limit it. It does not apply to `hosts` or answers without addresses.

A domain that would get a Fake-IP has no real address yet, so only rules that match whatever the address is apply, such as `DOMAIN-SUFFIX,ads.example`. Clients then get the response code at once instead of a Fake-IP. `DST-GEOIP,CN` and `NOT,((DST-GEOIP,CN))` are skipped there.

<!-- quote: dns-filter-fake-ip -->

**`fake-ip`**: [`object`](#dns-fake-ip)

The Fake-IP address pools.

**`cache`**: [`object`](#dns-cache)

The cache and persistence of Fake-IP leases.

**`hosts`**: [`object`](#dns-hosts)

The static hosts table.

**`lab`**: [`object`](#lab)

How queries to `lab://` servers are written.

### `dns.fake-ip`

```yaml
dns:
  fake-ip:
    ipv4-range: ['198.18.0.0/15']
    ipv6-range: ['2001:2::/64']
    mode: random
```

The first 2 addresses and the last address of each CIDR are reserved. The longest allowed prefix is `/30` for IPv4 and `/126` for IPv6. At least one of the two lists must not be empty.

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
    auto-sliding: true
    capacity: 65536
    restart-ttl: 60
    database: ./fake-ip.sqlite
```

A domain can hold 1 IPv4 and 1 IPv6 address. Both count as one entry in `capacity`. A connection to a Fake-IP whose mapping has expired fails, unless the [sniffer](/docs/config/sniffer/) finds the domain.

**`algorithm`**: `string`

What happens to new domains when `capacity` is reached. Default value is `reject`.

- `reject`: they get no address until old mappings expire.
- `fifo`, `lru`, `lfu`: they replace the oldest, the least recently used or the least often used mapping.

**`ttl`**: `integer`

The TTL of DNS answers, in seconds. Default value is `60`. Must be `> 0`.

**`retention`**: `integer`

How long a lease is kept, in seconds. Default value is `86400`. Must be `>= cache.ttl`.

**`auto-sliding`**: `boolean`

Whether a reverse lookup hit extends `retention`. Default value is `true`.

**`capacity`**: `integer`

The maximum number of active domain leases. Default value is `65536`. Must be `> 0`.

**`restart-ttl`**: `integer`

How long after an exit or reload the addresses saved in [`fakeip.db`](/docs/config/config/#data-files) can be used again, in seconds. Default value is `60`. `0` does not save them. Not used with `database`.

**`database`**: `string`

The path of the SQLite file, which uses WAL mode. Relative paths are resolved from the directory of the YAML file. Optional. Use a new file when you change `ipv4-range` or `ipv6-range`; with other ranges, the old one is an error.

### `dns.hosts`

```yaml
dns:
  hosts:
    enable: true
    use-system: false
    use-config: true
    entries:
      router.example.org: '198.51.100.1'
      dual.example.org: ['198.51.100.10', '2001:db8::10']
```

**`enable`**: `boolean`

Whether to enable the hosts table. Default value is `false`. When enabled, it takes precedence over Fake-IP.

**`use-system`**: `boolean`

Whether to load `/etc/hosts` at startup and on reload. On Android the file is `/system/etc/hosts`. Default value is `false`.

**`use-config`**: `boolean`

Whether to use `entries`. Default value is `true`. They override system hosts with the same name.

**`entries`**: `object`

Static mappings from a name to an IP or a list of IPs. Default value is `{}`. The IPs must not fall in an active Fake-IP pool.

## Upstream URLs

| Scheme | Default Port | Notes |
| --- | :---: | --- |
| `udp://host[:port]` or `IP[:port]` | `53` | Falls back to TCP on `TC=1` |
| `tcp://host[:port]` | `53` | 2-byte length prefix (RFC 1035) |
| `tls://host[:port]` | `853` | DoT (ALPN `dot`) |
| `https://host[:port][/path]` / `http://...` | `443` / `80` | DoH (`POST`, default `/dns-query`) |
| `quic://host[:port]` | `853` | DoQ (ALPN `doq`) |
| `ts://outbound` | — | DNS of a [Tailscale outbound](/docs/config/outbounds/tailscale/), only in `ns`. See [below](#ts) |
| `lab://host[:port]` | `53` | UDP queries in an [unusual form](#lab), experimental |
| `system` or `local` | — | OS resolver, A and AAAA only |

`tls://`, `https://` and `quic://` accept the parameters `?sni=<host>&ca-file=<path>&disable-cert-verify=true`. A relative `ca-file` path is resolved from the directory of the YAML file. Other parameters of `https://` and `http://` are sent to the server.

[`ns-concurrency-policy`](#ns-concurrency-policy) decides how several upstreams are queried. `SERVFAIL`, `REFUSED`, `FORMERR` and `NOTIMP` count as failures. The addresses that the core looks up for `DIRECT` are cached for at most `30s`.

### `ts://`

Resolves the names of a tailnet: MagicDNS names, its DNS records and the domains with servers of their own (split DNS). Write the name of the [Tailscale outbound](/docs/config/outbounds/tailscale/) after `ts://`.

```yaml
dns:
  mode: redir-host
  ns: ['ts://tailnet', 'https://1.1.1.1/dns-query']

route:
  - DOMAIN-SUFFIX,ts.net,tailnet
  - DST-IP-CIDR,100.64.0.0/10,tailnet
  - MATCH,DIRECT
```

- It is asked before the other servers, whatever the order and [`ns-concurrency-policy`](#ns-concurrency-policy) are. The other servers only get names that do not belong to the tailnet.
- If a name belongs to the tailnet but the lookup fails, the other servers are not asked, so they never see it.
- If `ns` has only `ts://`, other names are resolved with the `dns` option of the outbound or the global nameservers of the tailnet. Without either, they fail.
- It is not possible in `base-ns`, `proxy-ns` and `update-ns`, because the outbound needs these to connect. If `proxy-ns` or `update-ns` is empty, it uses the other servers of `ns`, or `system` if there are none.
- Until the outbound has logged in, only names under `ts.net`, and domains that `route` or `dns-route` sends to it, wait for it. Other names go to the other servers.
- It is not needed with `fake-ip`, except for `fake-ip-filter`, `DIRECT` and IP rules.

### `lab://`

Sends plain UDP queries that are written in an unusual way, so that a DPI may not find the domain in them. Experimental. The queries are not encrypted, and whoever reads them correctly still sees the domain; `https://`, `tls://` and `quic://` hide it.

```yaml
dns:
  ns: ['lab://198.51.100.53', 'https://dns.example.org/dns-query']
  ns-concurrency-policy: fallback
  lab:
    strategy: split-labels-pointer
    pointer-chain-depth: 20
    padding-bytes: 32
    fake-qdcount: 2
    q2-type: AAAA
    decoy-domain: example.com
    flags-z: true
    flags-tc: false
    fake-ancount: 1
    fake-nscount: 0
    fake-arcount: 0
```

The query asks for the same name, but not every DNS server understands every strategy. An answer of `FORMERR`, `NOTIMP`, `REFUSED` or `SERVFAIL` counts as a failure, so add another server and test the strategy with yours. If the answer is truncated, the same query is sent again over TCP.

`dns.lab` applies to all `lab://` servers. One server can override it with parameters: `strategy`, `depth` (`pointer-chain-depth`), `padding` (`padding-bytes`), `q2-type` and `decoy` (`decoy-domain`), for example `lab://198.51.100.53?strategy=deep-pointer-chain&depth=30`.

**`strategy`**: `string`

How the query is written.

| `strategy` | Query |
| --- | --- |
| `split-labels-pointer` | Default. The first label is in place, a pointer leads to the rest of the name behind the question |
| `forward-pointer` | The whole name is behind the question, with a pointer to it |
| `padding-forward-pointer` | The same, with zero bytes in between: `padding-bytes` |
| `deep-pointer-chain` | The same, through a chain of pointers: `pointer-chain-depth` |
| `domain-in-edns0` | The name is in an EDNS0 option, with a pointer to it |
| `q2-points-to-q1` | Asks the same question twice, the second time with a pointer |
| `multi-question-qtype` | A second question for the same name with the type `q2-type` |
| `multi-question-decoy` | A second question for `decoy-domain` |
| `falsify-qdcount` | The header claims `fake-qdcount` questions, but there is one |
| `fake-counts` | The header claims records that are not there: `fake-ancount`, `fake-nscount`, `fake-arcount` |
| `flags-tc-z` | Sets header bits that a query does not use: `flags-z`, `flags-tc` |
| `non-standard-opcode` | Uses the obsolete operation code `IQUERY` |

**`pointer-chain-depth`**: `integer`

The number of pointers. Default value is `20`. The valid range is `18–64`.

**`padding-bytes`**: `integer`

The number of zero bytes. Default value is `32`. The valid range is `1–256`.

**`fake-qdcount`**: `integer`

The number of questions in the header. Default value is `2`. The valid range is `2–16`.

**`q2-type`**: `string`

The type of the second question: `AAAA`, `TXT` or `ANY`. Default value is `AAAA`.

**`decoy-domain`**: `string`

The name in the second question. Default value is `example.com`.

**`flags-z`**, **`flags-tc`**: `boolean`

The bits to set with `flags-tc-z`. Default values are `true` and `false`. At least one must be `true` with this strategy.

**`fake-ancount`**, **`fake-nscount`**, **`fake-arcount`**: `integer`

The numbers of answer, authority and additional records in the header with `fake-counts`. Default values are `1`, `0` and `0`. At least one must be above `0` with this strategy.

## `hijack-dns` Matrix

| `enable` | `hijack-dns` | Listener & Restore | Arbitrary Port 53 | TUN Local/Peer `:53` |
| :---: | :---: | --- | --- | --- |
| `true` | `false` | On | Follows `route` | Built-in DNS |
| `true` | `true` | On | Built-in DNS | Built-in DNS |
| `false` | `false` | Off | Follows `route` | Untouched |
| `false` | `true` | Off | Real IP via `ns` | Real IP via `ns` |

> Warning: Avoid leaving `dns.ns` empty or setting it to `local` or `system` when TUN and `hijack-dns: true` are both active. System lookups do not carry `routing-mark` and can loop. With `enable: false` and such an `ns`, TUN leaves the DNS settings of the system alone.

## `systemd-resolved`

On Linux, the core configures `systemd-resolved` when all of these conditions are met:

- `proxy.tun.auto-route: true` is set.
- `dns.enable: true` or `dns.hijack-dns: true` is set.
- `/etc/resolv.conf` points to `127.0.0.53` or `127.0.0.54`.

All lookups of the system then go through the TUN interface to the core. The core sets this over D-Bus and does not need `resolvectl`. It applies the settings again when `systemd-resolved` restarts, and reverts them on a clean exit.
