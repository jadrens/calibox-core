---
title: dns
sidebar_position: 5
---

# dns

`dns` 配置内置 Fake-IP DNS 监听（同地址 TCP/UDP）、上游解析器、`hosts` 与 53 端口劫持。共享限额：128 个 TCP 会话、256 个并发查询。

## 参数表

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `enable` | `bool` | `true` | 启停内置 DNS 监听与 Fake-IP 分配 |
| `listen` | `SocketAddr` | `127.0.0.1:1053` | TCP/UDP 监听地址，不可与入站或 API 冲突 |
| `enable-ipv6` | `bool` | `true` | `false` 时清空 `ipv6-range`、置 `prefer: default`，AAAA 返回空 `NOERROR` |
| `mode` | `string` | `fake-ip` | 仅支持 `fake-ip` |
| `prefer` | `string` | `default` | `default` / `ipv4` / `ipv6`，影响 `DIRECT` 地址排序 |
| `enable-dns-hijack` | `bool` | `false` | 透明劫持进入核心的任意目标 TCP/UDP 53 |
| `interface-name` | `string` | — | `1..=15` 字节网卡名，绑定全部上游 DNS 套接字（含 `core-ns`） |
| `fake-ip-filter` | `string[]` | `[]` | 精确、`*.` 单层、`+.` 后缀（禁 IP）；命中返回真实 IP |
| `core-ns` | `string[]` | `[]` | 引导 DNS（仅纯 `IP[:port]` 或 `system`），解析其他上游域名，缓存 `300s` |
| `ns` | `string[]` | `[]` | `DIRECT` 与 `fake-ip-filter` 上游；空则回落系统解析器 |
| `proxy-ns` | `string[]` | `[]` | 直拨 HY2 / VLESS / ADTP `server` 域名上游（独立于 `dns.enable`） |
| `update-ns` | `string[]` | `[]` | `config.updates` 上游；空按 `ns` → `core-ns` → 系统回退 |
| `fake-ip.ipv4-range` | `string[]` | `['198.18.0.0/15']` | 无重叠 CIDR，最长 `/30`；空数组停用 v4 Fake-IP |
| `fake-ip.ipv6-range` | `string[]` | `['2001:2::/64']` | 无重叠 CIDR，最长 `/126`，禁 v4-mapped |
| `fake-ip.mode` | `string` | `random` | `random` / `sequential` |
| `cache.algorithm` | `string` | `reject` | 池满策略：`reject` / `fifo` / `lru` / `lfu` |
| `cache.ttl` | `u32` | `60` | 应答 TTL 秒数（`> 0`） |
| `cache.retention` | `u32` | `86400` | 租约保留秒数（`>= cache.ttl`） |
| `cache.capacity` | `u32` | `65536` | 最大活跃域名租约数（`> 0`） |
| `cache.enable-sliding` | `bool` | `true` | 反查命中时是否续期 `retention` |
| `cache.restart-ttl` | `u32` | `60` | 进程内重启快照恢复 TTL（秒） |
| `cache.database` | `string` | 内存 | SQLite 文件路径（WAL，相对 YAML 目录） |
| `hosts.enable` | `bool` | `false` | 启用静态 Hosts（优先于 Fake-IP） |
| `hosts.enable-config` | `bool` | `true` | 启用 `hosts.entries`（覆盖系统 hosts 同名记录） |
| `hosts.enable-system` | `bool` | `false` | 启动时读取 `/etc/hosts`（Android `/system/etc/hosts`） |
| `hosts.entries` | `map` | `{}` | `域名: IP \| [IP, ...]`；禁落入活跃 Fake-IP 池 |

## 上游 URL 语法

| 协议 | 默认端口 | 说明 |
| --- | :---: | --- |
| `udp://host[:port]` 或 `IP[:port]` | `53` | 收到 `TC=1` 自动回退 TCP |
| `tcp://host[:port]` | `53` | RFC 1035 两字节长度前缀 |
| `tls://host[:port]` | `853` | DoT（ALPN `dot`） |
| `https://host[:port][/path]` / `http://...` | `443` / `80` | DoH（HTTP/1.1 `POST`，默认 `/dns-query`） |
| `quic://host[:port]` | `853` | DoQ（ALPN `doq`） |
| `system` | — | 系统解析器（仅 IN 类 A/AAAA） |

TLS 上游支持查询参数：`?sni=<host>&ca=<path>&skip-cert-verify=true`。多上游并发查询取首个非 `SERVFAIL` 应答；`DIRECT` 缓存上限 `30s`；出站 DNS 套接字自动附加 `routing-mark`。

## Fake-IP 池与淘汰策略

- 每网段保留开头 2 个与末尾 1 个地址（因此 v4 最长 `/30`、v6 最长 `/126`），至少保留一个非空池。
- 同一域名可同时持有 1 个 v4 和 1 个 v6，共享 `capacity` 1 个名额与过期时间。
- 命中 Fake-IP 池但无有效租约的连接在 `restore` 时直接报错。
- `POST /cache/fakeip/flush` 立即解绑域名，但旧 IP **隔离至原 `expires`** 防串流。
- 更换 `ipv4-range` / 已有 `ipv6-range` 须更换 `cache.database` 文件。

## `enable-dns-hijack` 组合矩阵

| `enable` | `enable-dns-hijack` | 独立监听 & 反查 | 任意目的 TCP/UDP 53 | TUN 本机/对端 `:53` |
| :---: | :---: | --- | --- | --- |
| `true` | `false` | 开启 | 走 `route` | 交给内置 DNS |
| `true` | `true` | 开启 | 截获并走内置 DNS | 交给内置 DNS |
| `false` | `false` | 关闭 | 走 `route` | 不接管 |
| `false` | `true` | 关闭 | 查 `ns` 返回真实 IP | 查 `ns` 返回真实 IP |

开启 TUN + `enable-dns-hijack: true` 时，**避免将 `dns.ns` 设为 `system`**（系统解析未带 `routing-mark` 会引发递归环路）。

## `systemd-resolved` 接管

Linux 开启 `proxy.tun.enable-auto-route: true` 与 `dns.enable: true` 且 `/etc/resolv.conf` 指向 `127.0.0.53` / `127.0.0.54` 时，直接通过 `/run/dbus/system_bus_socket`（SASL EXTERNAL，不依赖 `resolvectl`）注册 TUN link DNS 与路由域 `~.`；`systemd-resolved` 重启时自动重注册；正常退出时 `RevertLink`。

## 示例

```yaml
dns:
  enable: true
  listen: '127.0.0.1:11053'
  enable-ipv6: true
  mode: fake-ip
  prefer: default
  enable-dns-hijack: false
  fake-ip-filter: ['localhost', '*.office.example.org', '+.home.arpa']
  core-ns: ['198.51.100.53']
  ns: ['https://dns.example.org/dns-query', 'tls://dot.example.org:853']
  proxy-ns: ['quic://doq.example.org:853']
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
    database: ./fake-ip.sqlite
  hosts:
    enable: true
    enable-system: false
    enable-config: true
    entries:
      router.example.org: '198.51.100.1'
```
