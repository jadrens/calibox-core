---
title: dns / 域名解析
sidebar_position: 7
---

# dns / 域名解析

```yaml
dns:
  enable: true                                # 默认：true．以下选项均可省略
  # listen: '127.0.0.1:1053'                  # TCP 和 UDP 监听地址．默认：127.0.0.1:1053
  # enable-ipv6: true                         # 应答 AAAA 查询．默认：true
  # mode: fake-ip                             # 唯一的模式．默认：fake-ip
  # prefer: default                           # default | ipv4 | ipv6．默认：default
  # enable-dns-hijack: true                   # 劫持 53 端口流量．默认：true
  # interface-name: eth0                      # 上游套接字绑定的网卡．默认：不绑定
  # fake-ip-filter:                           # 返回真实 IP 的域名．默认：[]
  #   - '+.home.arpa'
  #   - 'GEOSITE,private'
  # ns:                                       # 上游服务器．默认：[]，即系统解析器
  #   - 'https://dns.example.org/dns-query'
  #   - '198.51.100.53'
  # base-ns: ['198.51.100.53']                # 解析上游服务器的域名．默认：ns 中的 IP
  # proxy-ns: ['quic://doq.example.org:853']  # 解析代理服务器的域名．默认：同 ns
  # update-ns: ['tls://dot.example.org:853']  # 用于更新．默认：同 ns
  # ns-concurrency-policy: race               # race | fallback．默认：race
  # ns-fallback-timeout: 2000                 # 毫秒，仅用于 fallback．默认：2000
  # dns-filter:                               # 拒绝应答的规则．默认：[]
  #   - 'AND,((DOMAIN-SUFFIX,example.com),(GEOIP,CN))'
  #   - 'IP-CIDR,0.0.0.0/8'
  # fake-ip:
  #   ipv4-range: ['198.18.0.0/15']           # 默认：['198.18.0.0/15']
  #   ipv6-range: ['2001:2::/64']             # 默认：['2001:2::/64']
  #   mode: random                            # random | sequential．默认：random
  # cache:
  #   algorithm: reject                       # reject | fifo | lru | lfu．默认：reject
  #   ttl: 60                                 # 秒．默认：60
  #   retention: 86400                        # 秒．默认：86400
  #   enable-sliding: true                    # 使用时续期映射．默认：true
  #   capacity: 65536                         # 域名数量上限．默认：65536
  #   restart-ttl: 60                         # 秒．默认：60
  #   database: ./fake-ip.sqlite              # 将映射保存到该文件．默认：仅在内存中
  # hosts:
  #   enable: false                           # 默认：false
  #   enable-system: false                    # 同时使用系统 hosts 文件．默认：false
  #   enable-config: true                     # 使用 entries．默认：true
  #   entries:                                # 默认：{}
  #     router.example.org: '198.51.100.1'
```

内置的 Fake-IP DNS 服务，在同一地址上监听 TCP 和 UDP．两者共享限额：最多 128 个 TCP 会话和 256 个并发查询．

**`enable`**: `boolean`

是否启用内置 DNS 监听和 Fake-IP 分配．默认为 `true`．

**`listen`**: `IP:port`

TCP 和 UDP 的监听地址．默认为 `127.0.0.1:1053`．不能与入站或 API 的监听地址冲突．

**`enable-ipv6`**: `boolean`

是否启用 IPv6 解析．默认为 `true`．设为 `false` 时会清空 `ipv6-range`，并置 `prefer: default`，AAAA 查询返回空的 `NOERROR`．

**`mode`**: `string`

DNS 工作模式．固定为 `fake-ip`．

**`prefer`**: `string`

`DIRECT` 连接时地址的排序偏好．可选值为 `default`、`ipv4` 和 `ipv6`．默认为 `default`．

**`enable-dns-hijack`**: `boolean`

是否透明劫持进入内核、目标端口为 53 的 TCP 和 UDP 流量，不论目标地址．默认为 `true`．同时使用 TUN 时，`ns` 应填写 `local`、`system` 以外的服务器，见下文的[注意事项](#enable-dns-hijack-组合)．

**`interface-name`**: `string`

上游 DNS 套接字绑定的网卡名，长度为 `1–15` 字节．可选．对全部上游生效，包括 `base-ns`．

**`fake-ip-filter`**: `字符串列表`

不分配 Fake-IP 的域名列表，命中时返回真实 IP．默认为 `[]`．每项为域名模式或规则：

- 域名模式：精确域名、匹配单层子域的 `*.` 或匹配后缀的 `+.`，如 `+.lan`．
- 规则：写法同 [`route`](/docs/config/route/)，但不带目标，如 `GEOSITE,cn`．可用类型：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`GEOSITE`、`RULE-SET`、`AND`、`OR` 和 `NOT`．

只支持域名条件．`IP-CIDR`、`GEOIP` 和包含 IP 地址的规则集会报错．

**`base-ns`**: `字符串列表`

引导 DNS，用于解析其他上游的域名．默认取 `ns` 中的 IP 地址、`local` 和 `system` 条目，没有时使用系统解析器．不能填写域名，可以填写如 `223.5.5.5`、`tls://1.1.1.1` 或 `local`．解析结果缓存 `300s`．

**`ns`**: `字符串列表`

供 `DIRECT` 与 `fake-ip-filter` 使用的上游．默认为 `[]`，此时使用系统解析器．`local` 也表示系统解析器，用于 A 和 AAAA 查询，与 `system` 相同．

**`proxy-ns`**: `字符串列表`

直接拨号时，解析 HY2、VLESS 和 ADTP 节点 `server` 域名所用的上游．默认为 `ns`．该字段不受 `dns.enable` 影响．

**`update-ns`**: `字符串列表`

供 `config.updates` 使用的上游．默认为 `ns`．

**`ns-concurrency-policy`**: `字符串`

`ns`、`base-ns`、`proxy-ns` 和 `update-ns` 中多个服务器的查询方式．默认为 `race`．

- `race`：同时查询列表中的全部服务器，采用最先返回的有效应答．
- `fallback`：按顺序查询．当前服务器失败、返回 `SERVFAIL` 等错误、应答被 `dns-filter` 判为无效，或超过 `ns-fallback-timeout` 时，才查询下一个．

**`ns-fallback-timeout`**: `整数`

`fallback` 等待单个服务器的毫秒数．默认为 `2000`，范围 `100–5000`．最后一个服务器固定等待 `5s`．解析服务器自身域名的时间不计入．

**`dns-filter`**: `字符串列表`

将应答判为无效的规则，写法同 [`route`](/docs/config/route/)，但不带目标．默认为 `[]`．

逐个检查应答中的地址：域名条件匹配所查询的域名，IP 条件匹配该地址．任意一条命中即整个应答无效：`race` 继续等待其他服务器，`fallback` 查询下一个．没有服务器给出有效应答时，解析失败．

可用类型：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`GEOSITE`、`IP-CIDR`、`IP-CIDR6`、`GEOIP`、`RULE-SET`、`AND`、`OR` 和 `NOT`．端口、进程、来源地址等连接条件会报错．

过滤对四个列表都生效，因此单独写 `GEOIP,CN` 也会拒绝域名解析到中国大陆地址的代理服务器和 DNS 服务器，可与域名条件组合以缩小范围．对 `hosts`、Fake-IP 和不含地址的应答不生效．

**`fake-ip`**: [`object`](#dns-fake-ip)

Fake-IP 地址池配置．

**`cache`**: [`object`](#dns-cache)

Fake-IP 租约的缓存与持久化配置．

**`hosts`**: [`object`](#dns-hosts)

静态 Hosts 映射配置．

### `dns.fake-ip`

```yaml
dns:
  fake-ip:
    ipv4-range: ['198.18.0.0/15']
    ipv6-range: ['2001:2::/64']
    mode: random
```

每个网段保留开头 2 个地址和末尾 1 个地址，因此 IPv4 前缀最长为 `/30`，IPv6 前缀最长为 `/126`．至少要有一个非空的地址池．

**`ipv4-range`**: `字符串列表`

IPv4 地址池，由互不重叠的 CIDR 组成．默认为 `['198.18.0.0/15']`．前缀最长为 `/30`．设为空数组时停用 IPv4 Fake-IP．

**`ipv6-range`**: `字符串列表`

IPv6 地址池，由互不重叠的 CIDR 组成．默认为 `['2001:2::/64']`．前缀最长为 `/126`，不能使用 IPv4-mapped 地址．

**`mode`**: `string`

地址分配方式．可选值为 `random` 和 `sequential`．默认为 `random`．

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

同一域名可以同时持有 1 个 IPv4 地址和 1 个 IPv6 地址，两者只占用 `capacity` 中的 1 个名额．连接的目标落在地址池内但没有有效租约时，`restore` 会报错．

**`algorithm`**: `string`

地址池已满时的淘汰策略．可选值为 `reject`、`fifo`、`lru` 和 `lfu`．默认为 `reject`．

**`ttl`**: `integer`

DNS 应答的 TTL，单位为秒．默认为 `60`，必须 `> 0`．

**`retention`**: `integer`

租约的保留时间，单位为秒．默认为 `86400`，必须 `>= cache.ttl`．

**`enable-sliding`**: `boolean`

反查命中时是否按 `retention` 续期．默认为 `true`．

**`capacity`**: `integer`

活跃域名租约的数量上限．默认为 `65536`，必须 `> 0`．

**`restart-ttl`**: `integer`

进程内重启时，已保存的快照在多长时间内可以恢复，单位为秒．默认为 `60`．

**`database`**: `string`

SQLite 持久化文件的路径，使用 WAL 模式．可选，省略时只保存在内存中．相对路径以 YAML 文件所在目录为基准．

更换 `ipv4-range` 或已有的 `ipv6-range` 时，必须同时更换数据库文件．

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

是否启用静态 Hosts．默认为 `false`．启用后优先于 Fake-IP．

**`enable-system`**: `boolean`

启动时是否读取系统 Hosts 文件．默认为 `false`．文件路径为 `/etc/hosts`，在 Android 上为 `/system/etc/hosts`．

**`enable-config`**: `boolean`

是否启用 `entries`．默认为 `true`．`entries` 会覆盖系统 Hosts 中的同名记录．

**`entries`**: `object`

域名到 IP 的映射，值可以是单个 IP 或 IP 列表．默认为 `{}`．IP 不能落在活跃的 Fake-IP 池内．

## 上游 URL 语法

| 协议 | 默认端口 | 说明 |
| --- | :---: | --- |
| `udp://host[:port]` 或 `IP[:port]` | `53` | 收到 `TC=1` 时自动改用 TCP |
| `tcp://host[:port]` | `53` | RFC 1035 两字节长度前缀 |
| `tls://host[:port]` | `853` | DoT（ALPN `dot`） |
| `https://host[:port][/path]` / `http://...` | `443` / `80` | DoH（HTTP/1.1 `POST`，默认 `/dns-query`） |
| `quic://host[:port]` | `853` | DoQ（ALPN `doq`） |
| `system` | — | 系统解析器（仅支持 IN 类 A/AAAA） |

TLS 上游支持查询参数 `?sni=<host>&ca=<path>&skip-cert-verify=true`．配置多个上游时会并发查询，采用首个非 `SERVFAIL` 的应答．

`DIRECT` 的解析结果最多缓存 `30s`．出站 DNS 套接字会自动带上 `routing-mark`．

调用 `POST /cache/fakeip/flush` 会立即解除域名绑定．旧 IP 会一直隔离到原定的 `expires`．

## `enable-dns-hijack` 组合

| `enable` | `enable-dns-hijack` | 独立监听与反查 | 任意目标 TCP/UDP 53 | TUN 本机或对端 `:53` |
| :---: | :---: | --- | --- | --- |
| `true` | `false` | 开启 | 走 `route` | 交给内置 DNS |
| `true` | `true` | 开启 | 截获并走内置 DNS | 交给内置 DNS |
| `false` | `false` | 关闭 | 走 `route` | 不接管 |
| `false` | `true` | 关闭 | 查 `ns` 返回真实 IP | 查 `ns` 返回真实 IP |

> 注意：同时开启 TUN 和 `enable-dns-hijack: true` 时，请不要将 `dns.ns` 留空，或设为 `local`、`system`．系统解析器发出的查询不带 `routing-mark`，会形成递归环路．

## `systemd-resolved` 接管

在 Linux 上，同时满足以下条件时，内核会接管 `systemd-resolved`：

- `proxy.tun.enable-auto-route: true`．
- `dns.enable: true`．
- `/etc/resolv.conf` 指向 `127.0.0.53` 或 `127.0.0.54`．

内核通过 `/run/dbus/system_bus_socket` 为 TUN link 注册 DNS 和路由域 `~.`，认证方式为 SASL EXTERNAL，不依赖 `resolvectl`．`systemd-resolved` 重启后会自动重新注册．正常退出时调用 `RevertLink` 还原．
