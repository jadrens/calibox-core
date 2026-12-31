---
title: dns / 域名解析
sidebar_position: 7
---

# dns / 域名解析

```yaml typical
dns:
  enable: true
  ns:                                      # 上游服务器
    - 'https://dns.example.org/dns-query'
    - '198.51.100.53'                      # 也用来解析上一行的域名
  fake-ip-filter:                          # 返回真实 IP 的域名
    - '+.home.arpa'
```

```yaml full
dns:
  enable: true                                # 默认：true．以下选项均可省略
  # listen: '127.0.0.1:1053'                  # TCP 和 UDP 监听地址．默认：127.0.0.1:1053
  # ipv6: true                                # 应答 AAAA 查询．默认：true
  # mode: fake-ip                             # fake-ip | redir-host．默认：fake-ip
  # prefer: default                           # default | ipv4 | ipv6．默认：default
  # hijack-dns: true                          # 劫持 53 端口流量．默认：true
  # interface-name: eth0                      # 上游套接字绑定的网卡．默认：不绑定
  # fake-ip-filter:                           # 返回真实 IP 的域名．默认：[]
  #   - '+.home.arpa'
  #   - 'GEOSITE,private'
  # ns:                                       # 上游服务器．默认：[]，即系统解析器
  #   - 'https://dns.example.org/dns-query'
  #   - '198.51.100.53'
  # dns-route: follow-route                   # ns 查询的出站：follow-route | 规则列表．默认：follow-route
  # proxy-relookup: false                     # 向代理发送域名，而不是真实 IP．默认：false
  # base-ns: ['198.51.100.53']                # 解析上游服务器的域名．默认：ns 中的 IP
  # proxy-ns: ['quic://doq.example.org:853']  # 解析代理服务器的域名．默认：同 ns
  # update-ns: ['tls://dot.example.org:853']  # 用于更新．默认：同 ns
  # ns-concurrency-policy: race               # race | fallback．默认：race
  # ns-fallback-timeout: 2000                 # 毫秒，仅用于 fallback．默认：2000
  # dns-filter:                               # 拒绝应答的规则．默认：[]
  #   - 'AND,((DOMAIN-SUFFIX,example.com),(DST-GEOIP,CN))'
  #   - 'DST-IP-CIDR,0.0.0.0/8,REFUSED'       # 末尾可选响应码．默认：NXDOMAIN
  # fake-ip:
  #   ipv4-range: ['198.18.0.0/15']           # 默认：['198.18.0.0/15']
  #   ipv6-range: ['2001:2::/64']             # 默认：['2001:2::/64']
  #   mode: random                            # random | sequential．默认：random
  # cache:
  #   algorithm: reject                       # reject | fifo | lru | lfu．默认：reject
  #   ttl: 60                                 # 应答的 TTL，单位为秒．默认：60
  #   retention: 86400                        # 映射保留的秒数，不小于 ttl．默认：86400
  #   auto-sliding: true                      # 使用时续期映射．默认：true
  #   capacity: 65536                         # 域名数量上限．默认：65536
  #   restart-ttl: 60                         # 退出后映射保留的秒数．默认：60
  #   database: ./fake-ip.sqlite              # 将映射保存到该文件．默认：仅在内存中
  # hosts:
  #   enable: false                           # 使用 hosts 表．默认：false
  #   use-system: false                       # 同时使用系统 hosts 文件．默认：false
  #   use-config: true                        # 使用 entries．默认：true
  #   entries:                                # 默认：{}
  #     router.example.org: '198.51.100.1'
  # lab:                                      # 仅用于 ns 中的 lab:// 服务器
  #   strategy: split-labels-pointer          # 查询的写法，见下文．默认：split-labels-pointer
  #   pointer-chain-depth: 20                 # 18-64．默认：20
  #   padding-bytes: 32                       # 1-256．默认：32
  #   fake-qdcount: 2                         # 2-16．默认：2
  #   q2-type: AAAA                           # AAAA | TXT | ANY．默认：AAAA
  #   decoy-domain: example.com               # 默认：example.com
  #   flags-z: true                           # 默认：true
  #   flags-tc: false                         # 默认：false
  #   fake-ancount: 1                         # 0-65535．默认：1
  #   fake-nscount: 0                         # 0-65535．默认：0
  #   fake-arcount: 0                         # 0-65535．默认：0
```

内置的 DNS 服务，在同一地址上监听 TCP 和 UDP．TCP 会话数和并发查询数的上限均为 `perf.dns-max-concurrent`．

**`enable`**: `boolean`

是否启用 DNS 监听、Fake-IP 分配和 `hosts`．默认为 `true`．`ns`、`base-ns`、`proxy-ns`、`update-ns` 和 `hijack-dns` 不依赖该字段，见[下表](#hijack-dns-zu-he)．

**`listen`**: `IP:port`

TCP 和 UDP 的监听地址．默认为 `127.0.0.1:1053`．不能与入站或 API 的监听地址冲突．

**`ipv6`**: `boolean`

是否启用 IPv6 解析．默认为 `true`．设为 `false` 时会清空 `ipv6-range`，并置 `prefer: default`，AAAA 查询返回空的 `NOERROR`．

**`mode`**: `string`

客户端查询域名时得到的地址．默认为 `fake-ip`．参见[两种模式的流程图](/docs/config/dns/modes/)．

- `fake-ip`：返回 [`fake-ip`](#dns-fake-ip) 地址池中的地址．客户端连接时，内核再还原出域名．
- `redir-host`：返回通过 `ns` 查到的真实地址．内核会记住每个地址对应的域名，因此 `route` 中的域名规则仍然有效，IP 规则使用真实地址．连接目标是客户端选择的地址，除非被[嗅探](/docs/config/sniffer/)覆盖．多个域名共用一个地址时，以最后查询的为准，嗅探可以纠正．

`redir-host` 不使用 `fake-ip`、`fake-ip-filter`，以及 `cache` 中的 `algorithm`、`auto-sliding`、`restart-ttl` 和 `database`．

两种模式下，内核都会记住给出的每个真实地址对应的域名，包括 `fake-ip-filter` 和 `hosts` 中的域名．最多保留 `cache.capacity` 个地址，保留 `cache.retention` 秒，仅存于内存．

**`prefer`**: `string`

内核自身连接域名时优先尝试哪种地址，用于 `DIRECT` 和代理服务器．可选值为 `default`（按应答中的顺序）、`ipv4` 和 `ipv6`．默认为 `default`．不影响返回给客户端的应答．

**`hijack-dns`**: `boolean`

是否透明劫持进入内核、目标端口为 53 的 TCP 和 UDP 流量，不论目标地址．默认为 `true`．同时使用 TUN 时，`ns` 应填写 `local`、`system` 以外的服务器，见下文的[注意事项](#hijack-dns-zu-he)．

**`interface-name`**: `string`

上游 DNS 套接字绑定的网卡名，长度为 `1–15` 字节．可选．对全部上游生效，包括 `base-ns`．

**`fake-ip-filter`**: `字符串列表`

不分配 Fake-IP 的域名列表，命中时返回真实 IP．默认为 `[]`．每项为域名模式或规则：

- 域名模式：精确域名、匹配单层子域的 `*.` 或匹配后缀的 `+.`，如 `+.lan`．
- 规则：写法同 [`route`](/docs/config/route/)，但不带目标，如 `GEOSITE,cn`．可用类型：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`DOMAIN-WILDCARD`、`GEOSITE`、`RULE-SET`、`AND`、`OR` 和 `NOT`．

只支持域名条件．`DST-IP-CIDR`、`DST-GEOIP` 和包含 IP 地址的规则集会报错．

<a id="proxy-relookup"></a>

**`proxy-relookup`**: `布尔值`

应用连接从 `ns` 得到的真实 IP 时，代理服务器收到什么．适用于 `fake-ip-filter` 中的域名，以及 `redir-host` 模式下的全部域名．默认为 `false`．

- `false`：发送 IP．代理服务器连接应用得到的地址．
- `true`：发送域名．代理服务器重新解析，可能连接到其他地址．

`route` 的匹配方式不变，`DIRECT` 连接该 IP．域名在 `hosts` 中，或嗅探到的域名与之不同时，仍发送 IP．如果[嗅探](/docs/config/sniffer/)覆盖目标地址（默认开启），以上情况都改用嗅探到的域名．使用 Fake-IP 的域名始终以域名发送，即使 `route` 中的 IP 规则已经解析过它的地址．

**`base-ns`**: `字符串列表`

引导 DNS，用于解析其他上游的域名．默认取 `ns` 中的 IP 地址、`local` 和 `system` 条目，没有时使用系统解析器．不能填写域名，可以填写如 `223.5.5.5`、`tls://1.1.1.1` 或 `local`．解析结果缓存 `300s`．

**`ns`**: `字符串列表`

供 `DIRECT`、`fake-ip-filter` 中的域名，以及 `redir-host` 模式下全部域名使用的上游．查询经由哪个出站由 [`dns-route`](#dns-route) 决定．默认为 `[]`，此时使用系统解析器．`local` 也表示系统解析器，用于 A 和 AAAA 查询，与 `system` 相同．

<a id="dns-route"></a>

**`dns-route`**: `字符串` 或 `字符串列表`

向 `ns` 发出的查询经由哪个出站．默认为 `follow-route`．

- `follow-route`：使用 [`route`](/docs/config/route/) 为该域名选择的出站．走代理的域名也经由该代理查询，`DIRECT` 的域名直接查询．
- 带目标的 `route` 规则列表，如 `GEOSITE,cn,DIRECT`．只支持域名条件和 `MATCH`：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`DOMAIN-WILDCARD`、`GEOSITE`、`RULE-SET`、`AND`、`OR` 和 `NOT`．`DST-GEOIP`、`DST-PORT` 等其他类型会报错．未命中的域名按 `follow-route` 处理．

```yaml
dns:
  mode: redir-host
  ns: ['tls://1.1.1.1']
  dns-route:
    - 'GEOSITE,cn,DIRECT'
    - 'MATCH,PROXY'
```

细节：

- 查询时只知道域名．因此 `follow-route` 会跳过还取决于其他条件的规则，如 `DST-GEOIP`、`DST-PORT`、`PROCESS-NAME` 和 `LUA`，使用之后命中的规则．没有命中时直接查询．
- 目标为 `REJECT` 时不查询该域名，客户端得到 `NXDOMAIN`．
- `localhost` 始终直接查询．
- `global` 和 `direct` 模式对查询同样有效．
- 内核自身的查询，即用于 `DIRECT` 连接或 `route` 中 IP 规则的查询，除非命中列表中的规则，否则直接发出．
- `proxy-ns`、`base-ns` 和 `update-ns` 始终直接查询，`proxy-ns` 或 `update-ns` 默认取 `ns` 时也是如此．
- 经由代理查询时，如果 `ns` 中还有其他服务器，则跳过 `local` 和 `system`．没有其他服务器时，直接使用系统解析器．
- `ns` 中服务器的域名由代理解析，不需要 `base-ns`．代理不支持 UDP 时，`udp://` 服务器改用 TCP 查询．

**`proxy-ns`**: `字符串列表`

解析出站 `server` 域名所用的上游，用于内核直接连接的代理服务器．默认为 `ns`．该字段不受 `dns.enable` 影响．

**`update-ns`**: `字符串列表`

供 `config.updates` 使用的上游．默认为 `ns`．

<a id="ns-concurrency-policy"></a>

**`ns-concurrency-policy`**: `字符串`

`ns`、`base-ns`、`proxy-ns` 和 `update-ns` 中多个服务器的查询方式．默认为 `race`．

- `race`：同时查询列表中的全部服务器，采用最先返回的有效应答．
- `fallback`：按顺序查询．当前服务器失败、返回 `SERVFAIL` 等错误、应答被 `dns-filter` 判为无效，或超过 `ns-fallback-timeout` 时，才查询下一个．连续 2 次超时或连接失败的服务器会在 `30s` 内排到其他服务器后面；时间到后用一次查询与下一个服务器错开同时试探，恢复响应或切换网络后回到原顺序．`SERVFAIL`、`REFUSED` 和被 `dns-filter` 拒绝的应答不会改变顺序；全部服务器都无响应时仍按原顺序查询．

**`ns-fallback-timeout`**: `整数`

`fallback` 等待单个服务器的毫秒数．默认为 `2000`，范围 `100–5000`．最后一个服务器固定等待 `5s`．解析服务器自身域名的时间不计入．为连接进行的解析总共最多 `15s`，为 `route` 中的 IP 规则进行的解析最多 `5s`．

**`dns-filter`**: `字符串列表`

将应答判为无效的规则，写法同 [`route`](/docs/config/route/)，但不带目标．默认为 `[]`．

逐个检查应答中的地址：域名条件匹配所查询的域名，IP 条件匹配该地址．任意一条命中即整个应答无效：`race` 继续等待其他服务器，`fallback` 查询下一个．没有服务器给出有效应答时，解析失败．

规则末尾可以指定响应码，在所有服务器的应答都被拒绝时返回给客户端：`NXDOMAIN`（默认）、`REFUSED`、`NOTIMP`、`SERVFAIL` 或 `FORMERR`，例如 `DST-IP-CIDR,0.0.0.0/8,REFUSED`．多条规则拒绝了应答时，以列表中最靠前的一条为准．有服务器因超时等其他原因失败时，客户端得到 `SERVFAIL`．

可用类型：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`DOMAIN-WILDCARD`、`GEOSITE`、`DST-IP-CIDR`、`DST-IP-CIDR6`、`DST-GEOIP`、`IP-SUFFIX`、`IP-VERSION`、`IP-ASN`、`RULE-SET`、`AND`、`OR` 和 `NOT`．端口、进程、来源地址等连接条件会报错．

过滤对四个列表都生效，因此单独写 `DST-GEOIP,CN` 也会拒绝域名解析到中国大陆地址的代理服务器和 DNS 服务器，可与域名条件组合以缩小范围．对 `hosts` 和不含地址的应答不生效．

将要分配 Fake-IP 的域名还没有真实地址，因此只有与地址无关的规则生效，例如 `DOMAIN-SUFFIX,ads.example`．命中时客户端直接得到响应码，不会得到 Fake-IP．`DST-GEOIP,CN` 和 `NOT,((DST-GEOIP,CN))` 会被跳过．

<!-- quote: dns-filter-fake-ip -->

**`fake-ip`**: [`object`](#dns-fake-ip)

Fake-IP 地址池配置．

**`cache`**: [`object`](#dns-cache)

Fake-IP 租约的缓存与持久化配置．

**`hosts`**: [`object`](#dns-hosts)

静态 Hosts 映射配置．

**`lab`**: [`object`](#lab)

向 `lab://` 服务器发送的查询的写法．

### `dns.fake-ip`

```yaml
dns:
  fake-ip:
    ipv4-range: ['198.18.0.0/15']
    ipv6-range: ['2001:2::/64']
    mode: random
```

每个网段保留开头 2 个地址和末尾 1 个地址，因此 IPv4 前缀最长为 `/30`，IPv6 前缀最长为 `/126`．两个列表至少有一个不为空．

**`ipv4-range`**: `字符串列表`

IPv4 地址池，由互不重叠的 CIDR 组成．默认为 `['198.18.0.0/15']`．设为空数组时停用 IPv4 Fake-IP．

**`ipv6-range`**: `字符串列表`

IPv6 地址池，由互不重叠的 CIDR 组成．默认为 `['2001:2::/64']`．不能使用 IPv4-mapped 地址．

**`mode`**: `string`

地址分配方式．可选值为 `random` 和 `sequential`．默认为 `random`．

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

同一域名可以同时持有 1 个 IPv4 地址和 1 个 IPv6 地址，两者只占用 `capacity` 中的 1 个名额．连接到映射已过期的 Fake-IP 时会失败，除非[嗅探](/docs/config/sniffer/)得到了域名．

**`algorithm`**: `string`

达到 `capacity` 时如何处理新域名．默认为 `reject`．

- `reject`：不分配地址，直到旧映射过期．
- `fifo`、`lru`、`lfu`：取代最早创建、最久未使用或使用次数最少的映射．

**`ttl`**: `integer`

DNS 应答的 TTL，单位为秒．默认为 `60`，必须 `> 0`．

**`retention`**: `integer`

租约的保留时间，单位为秒．默认为 `86400`，必须 `>= cache.ttl`．

**`auto-sliding`**: `boolean`

反查命中时是否按 `retention` 续期．默认为 `true`．

**`capacity`**: `integer`

活跃域名租约的数量上限．默认为 `65536`，必须 `> 0`．

**`restart-ttl`**: `integer`

退出或重载后，[`fakeip.db`](/docs/config/config/#shu-ju-wen-jian) 中保存的地址在多长时间内可以继续使用，单位为秒．默认为 `60`．`0` 表示不保存．设置 `database` 时不使用．

**`database`**: `string`

SQLite 持久化文件的路径，使用 WAL 模式．可选，省略时只保存在内存中．相对路径以 YAML 文件所在目录为基准．

修改 `ipv4-range` 或 `ipv6-range` 时请使用新文件，旧文件的地址范围不同，会报错．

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

是否启用静态 Hosts．默认为 `false`．启用后优先于 Fake-IP．

**`use-system`**: `boolean`

启动和重载时是否读取系统 Hosts 文件．默认为 `false`．文件路径为 `/etc/hosts`，在 Android 上为 `/system/etc/hosts`．

**`use-config`**: `boolean`

是否启用 `entries`．默认为 `true`．`entries` 会覆盖系统 Hosts 中的同名记录．

**`entries`**: `object`

域名到 IP 的映射，值可以是单个 IP 或 IP 列表．默认为 `{}`．IP 不能落在活跃的 Fake-IP 池内．

## 上游 URL 语法

| 协议 | 默认端口 | 说明 |
| --- | :---: | --- |
| `udp://host[:port]` 或 `IP[:port]` | `53` | 收到 `TC=1` 时自动改用 TCP |
| `tcp://host[:port]` | `53` | RFC 1035 两字节长度前缀 |
| `tls://host[:port]` | `853` | DoT（ALPN `dot`） |
| `https://host[:port][/path]` / `http://...` | `443` / `80` | DoH（`POST`，默认 `/dns-query`） |
| `quic://host[:port]` | `853` | DoQ（ALPN `doq`） |
| `ts://出站名` | — | [Tailscale 出站](/docs/config/outbounds/tailscale/)的 DNS，仅用于 `ns`，见[下文](#ts) |
| `lab://host[:port]` | `53` | [特殊写法](#lab)的 UDP 查询，实验性 |
| `system` 或 `local` | — | 系统解析器，仅支持 A 和 AAAA |

`tls://`、`https://` 和 `quic://` 支持参数 `?sni=<host>&ca-file=<path>&disable-cert-verify=true`．`ca-file` 为相对路径时，以 YAML 文件所在目录为基准．`https://` 和 `http://` 的其他参数会发送给服务器．

多个上游的查询方式由 [`ns-concurrency-policy`](#ns-concurrency-policy) 决定．`SERVFAIL`、`REFUSED`、`FORMERR` 和 `NOTIMP` 视为失败．内核为 `DIRECT` 解析的地址最多缓存 `30s`．

### `ts://`

解析 tailnet 中的名称：MagicDNS 名称、tailnet 的 DNS 记录，以及指定了专用服务器的域名（split DNS）．在 `ts://` 后填写 [Tailscale 出站](/docs/config/outbounds/tailscale/)的名称．

```yaml
dns:
  mode: redir-host
  ns: ['ts://tailnet', 'https://1.1.1.1/dns-query']

route:
  - DOMAIN-SUFFIX,ts.net,tailnet
  - DST-IP-CIDR,100.64.0.0/10,tailnet
  - MATCH,DIRECT
```

- 无论排列顺序和 [`ns-concurrency-policy`](#ns-concurrency-policy) 如何，都先于其他服务器查询．其他服务器只会收到不属于 tailnet 的名称．
- 名称属于 tailnet 但查询失败时，不会再查询其他服务器，因此它们不会看到该名称．
- `ns` 中只有 `ts://` 时，其他名称通过该出站的 `dns` 选项或 tailnet 的全局 DNS 服务器解析．两者都没有时解析失败．
- 不能用于 `base-ns`、`proxy-ns` 和 `update-ns`，因为该出站需要先用它们建立连接．`proxy-ns` 或 `update-ns` 为空时，使用 `ns` 中的其他服务器，没有其他服务器时使用 `system`．
- 该出站登录完成之前，只有 `ts.net` 下的名称，以及 `route` 或 `dns-route` 指向该出站的域名会等待登录，其他名称交给其他服务器．
- 使用 `fake-ip` 时不需要它，`fake-ip-filter`、`DIRECT` 和 IP 规则除外．

### `lab://`

以特殊写法发送明文 UDP 查询，使 DPI 可能无法从中找到域名．实验性功能．查询没有加密，能正确解析的一方仍然可以看到域名；`https://`、`tls://` 和 `quic://` 才能隐藏域名．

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

查询的名称不变，但并非所有 DNS 服务器都能理解每种写法．返回 `FORMERR`、`NOTIMP`、`REFUSED` 或 `SERVFAIL` 时视为失败，因此请同时配置其他服务器，并先用自己的服务器测试．应答被截断时，通过 TCP 重新发送同一查询．

`dns.lab` 对所有 `lab://` 服务器生效．可以用参数为单个服务器覆盖：`strategy`、`depth`（`pointer-chain-depth`）、`padding`（`padding-bytes`）、`q2-type` 和 `decoy`（`decoy-domain`），例如 `lab://198.51.100.53?strategy=deep-pointer-chain&depth=30`．

**`strategy`**: `string`

查询的写法．

| `strategy` | 查询 |
| --- | --- |
| `split-labels-pointer` | 默认．第一段标签在原位，其余部分位于问题之后，由指针指向 |
| `forward-pointer` | 整个名称位于问题之后，由指针指向 |
| `padding-forward-pointer` | 同上，中间填充零字节：`padding-bytes` |
| `deep-pointer-chain` | 同上，经过一串指针：`pointer-chain-depth` |
| `domain-in-edns0` | 名称位于 EDNS0 选项中，由指针指向 |
| `q2-points-to-q1` | 同一问题询问两次，第二次使用指针 |
| `multi-question-qtype` | 第二个问题查询同一名称，类型为 `q2-type` |
| `multi-question-decoy` | 第二个问题查询 `decoy-domain` |
| `falsify-qdcount` | 头部声称有 `fake-qdcount` 个问题，实际只有一个 |
| `fake-counts` | 头部声称有实际不存在的记录：`fake-ancount`、`fake-nscount`、`fake-arcount` |
| `flags-tc-z` | 设置查询中不使用的头部标志位：`flags-z`、`flags-tc` |
| `non-standard-opcode` | 使用已废弃的操作码 `IQUERY` |

**`pointer-chain-depth`**: `integer`

指针的数量．默认为 `20`，取值范围为 `18–64`．

**`padding-bytes`**: `integer`

零字节的数量．默认为 `32`，取值范围为 `1–256`．

**`fake-qdcount`**: `integer`

头部中的问题数．默认为 `2`，取值范围为 `2–16`．

**`q2-type`**: `string`

第二个问题的类型：`AAAA`、`TXT` 或 `ANY`．默认为 `AAAA`．

**`decoy-domain`**: `string`

第二个问题中的名称．默认为 `example.com`．

**`flags-z`**、**`flags-tc`**: `boolean`

`flags-tc-z` 要设置的标志位．默认分别为 `true` 和 `false`．使用该写法时至少一个为 `true`．

**`fake-ancount`**、**`fake-nscount`**、**`fake-arcount`**: `integer`

`fake-counts` 在头部中写入的应答、授权和附加记录数．默认分别为 `1`、`0` 和 `0`．使用该写法时至少一个大于 `0`．

## `hijack-dns` 组合

| `enable` | `hijack-dns` | 独立监听与反查 | 任意目标 TCP/UDP 53 | TUN 本机或对端 `:53` |
| :---: | :---: | --- | --- | --- |
| `true` | `false` | 开启 | 走 `route` | 交给内置 DNS |
| `true` | `true` | 开启 | 截获并走内置 DNS | 交给内置 DNS |
| `false` | `false` | 关闭 | 走 `route` | 不接管 |
| `false` | `true` | 关闭 | 查 `ns` 返回真实 IP | 查 `ns` 返回真实 IP |

> 注意：同时开启 TUN 和 `hijack-dns: true` 时，请不要将 `dns.ns` 留空，或设为 `local`、`system`．系统解析器发出的查询不带 `routing-mark`，会形成递归环路．`enable: false` 时若 `ns` 是这样的，TUN 不接管系统的 DNS 设置．

## `systemd-resolved` 接管

在 Linux 上，同时满足以下条件时，内核会接管 `systemd-resolved`：

- `proxy.tun.auto-route: true`．
- `dns.enable: true` 或 `dns.hijack-dns: true`．
- `/etc/resolv.conf` 指向 `127.0.0.53` 或 `127.0.0.54`．

之后系统的所有查询都会发往 TUN 并由内核接管．内核通过 D-Bus 完成设置，不需要 `resolvectl`．`systemd-resolved` 重启后会重新设置，正常退出时还原．
