---
title: dns / 域名解析
sidebar_position: 7
---

# dns / 域名解析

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

内置 Fake-IP DNS 监听（同地址 TCP/UDP），共享限额：128 个 TCP 会话、256 个并发查询。

**`enable`**: `bool`

默认 `true`。启停内置 DNS 监听与 Fake-IP 分配。

**`listen`**: `SocketAddr`

默认 `127.0.0.1:1053`。TCP/UDP 监听地址，不可与入站或 API 冲突。

**`enable-ipv6`**: `bool`

默认 `true`。设为 `false` 时清空 `ipv6-range`、置 `prefer: default`，AAAA 返回空 `NOERROR`。

**`mode`**: `string`

固定 `fake-ip`。

**`prefer`**: `string`

默认 `default`。取值 `default` | `ipv4` | `ipv6`，影响 `DIRECT` 地址排序。

**`enable-dns-hijack`**: `bool`

默认 `false`。透明劫持进入核心的任意目标 TCP/UDP 53 流量。

**`interface-name`**: `string`

可选。`1..=15` 字节网卡名，绑定全部上游 DNS 套接字（含 `core-ns`）。

**`fake-ip-filter`**: `[string]`

默认 `[]`。精确、`*.` 单层、`+.` 后缀（禁 IP）；命中返回真实 IP。

**`core-ns`**: `[string]`

默认 `[]`。引导 DNS（仅纯 `IP[:port]` 或 `system`），用于解析其他上游域名，缓存 `300s`。

**`ns`**: `[string]`

默认 `[]`。`DIRECT` 与 `fake-ip-filter` 上游；空则回落系统解析器。

**`proxy-ns`**: `[string]`

默认 `[]`。直拨 HY2 / VLESS / ADTP `server` 域名上游，独立于 `dns.enable`。

**`update-ns`**: `[string]`

默认 `[]`。`config.updates` 上游；空按 `ns` → `core-ns` → 系统回退。

**`fake-ip`**: [FakeIpObject](#fakeipobject)

Fake-IP 地址池配置。

**`cache`**: [CacheObject](#cacheobject)

Fake-IP 租约缓存与持久化配置。

**`hosts`**: [HostsObject](#hostsobject)

静态 Hosts 映射表配置。

### FakeIpObject

```yaml
dns:
  fake-ip:
    ipv4-range: ['198.18.0.0/15']
    ipv6-range: ['2001:2::/64']
    mode: random
```

每网段保留开头 2 个与末尾 1 个地址（v4 最长 `/30`、v6 最长 `/126`），至少保留一个非空池。

**`ipv4-range`**: `[string]`

默认 `['198.18.0.0/15']`。无重叠 CIDR，最长 `/30`；空数组停用 IPv4 Fake-IP。

**`ipv6-range`**: `[string]`

默认 `['2001:2::/64']`。无重叠 CIDR，最长 `/126`，禁 IPv4-mapped。

**`mode`**: `string`

默认 `random`。取值 `random` | `sequential`。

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

同一域名可同时持有 1 个 v4 和 1 个 v6，共享 `capacity` 1 个名额。命中池但无有效租约的连接在 `restore` 时报错。

**`algorithm`**: `string`

默认 `reject`。池满淘汰策略：`reject` | `fifo` | `lru` | `lfu`。

**`ttl`**: `u32`

默认 `60`。应答 TTL 秒数（`> 0`）。

**`retention`**: `u32`

默认 `86400`。租约保留秒数（`>= cache.ttl`）。

**`enable-sliding`**: `bool`

默认 `true`。反查命中时是否续期 `retention`。

**`capacity`**: `u32`

默认 `65536`。最大活跃域名租约数（`> 0`）。

**`restart-ttl`**: `u32`

默认 `60`。进程内重启快照恢复 TTL（秒）。

**`database`**: `string`

可选。SQLite 持久化文件路径（WAL，相对 YAML 目录）；省略为纯内存。更换 `ipv4-range` 或已有 `ipv6-range` 须更换数据库文件。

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

默认 `false`。启用后优先于 Fake-IP。

**`enable-system`**: `bool`

默认 `false`。启动时读取 `/etc/hosts`（Android `/system/etc/hosts`）。

**`enable-config`**: `bool`

默认 `true`。启用 `entries`（覆盖系统 hosts 同名记录）。

**`entries`**: `map<string, string | [string]>`

默认 `{}`。域名到单 IP 或多 IP 列表映射，禁落入活跃 Fake-IP 池。

## 上游 URL 语法

| 协议 | 默认端口 | 说明 |
| --- | :---: | --- |
| `udp://host[:port]` 或 `IP[:port]` | `53` | 收到 `TC=1` 自动回退 TCP |
| `tcp://host[:port]` | `53` | RFC 1035 两字节长度前缀 |
| `tls://host[:port]` | `853` | DoT（ALPN `dot`） |
| `https://host[:port][/path]` / `http://...` | `443` / `80` | DoH（HTTP/1.1 `POST`，默认 `/dns-query`） |
| `quic://host[:port]` | `853` | DoQ（ALPN `doq`） |
| `system` | — | 系统解析器（仅 IN 类 A/AAAA） |

TLS 上游支持查询参数：`?sni=<host>&ca=<path>&skip-cert-verify=true`。多上游并发查询取首个非 `SERVFAIL` 应答；`DIRECT` 缓存上限 `30s`；出站 DNS 套接字自动附加 `routing-mark`。`POST /cache/fakeip/flush` 立即解绑域名，旧 IP 隔离至原 `expires`。

## `enable-dns-hijack` 组合

| `enable` | `enable-dns-hijack` | 独立监听 & 反查 | 任意目的 TCP/UDP 53 | TUN 本机/对端 `:53` |
| :---: | :---: | --- | --- | --- |
| `true` | `false` | 开启 | 走 `route` | 交给内置 DNS |
| `true` | `true` | 开启 | 截获并走内置 DNS | 交给内置 DNS |
| `false` | `false` | 关闭 | 走 `route` | 不接管 |
| `false` | `true` | 关闭 | 查 `ns` 返回真实 IP | 查 `ns` 返回真实 IP |

> 注意：开启 TUN + `enable-dns-hijack: true` 时，避免将 `dns.ns` 设为 `system`（系统解析未带 `routing-mark` 会引发递归环路）。

## `systemd-resolved` 接管

Linux 开启 `proxy.tun.enable-auto-route: true` 与 `dns.enable: true` 且 `/etc/resolv.conf` 指向 `127.0.0.53` / `127.0.0.54` 时，直接通过 `/run/dbus/system_bus_socket`（SASL EXTERNAL，不依赖 `resolvectl`）注册 TUN link DNS 与路由域 `~.`；`systemd-resolved` 重启时自动重注册；正常退出时 `RevertLink`。
