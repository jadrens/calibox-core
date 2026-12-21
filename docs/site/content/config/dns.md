---
title: DNS
sidebar_position: 2
---

# DNS

`dns` 块管理内置 Fake-IP DNS 监听（同地址同时提供 TCP 与 UDP）、双栈租约池、静态 `hosts`、上游解析器及 53 端口劫持。根引擎创建单个 `Resolver`，显式监听与各入站劫持共享同一组并发限额（128 个 DNS TCP 会话、256 个并发查询）和租约池。

## 参数表

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enable` | `bool` | `true` | 布尔 | 启用内置 DNS 监听、Fake-IP 分配、反查与租约数据库 |
| `listen` | `SocketAddr` | `127.0.0.1:1053` | 端口非 `0`，不可与 TCP/UDP 入站或 API 冲突 | 内置 DNS TCP/UDP 监听地址 |
| `enable-ipv6` | `bool` | `true` | 布尔 | 为 `false` 时规范化清空 `ipv6-range` 与 `prefer`（置 `default`），AAAA 返回空 `NOERROR`，`DIRECT` 仅解析 IPv4 |
| `mode` | `string` | `fake-ip` | 仅支持 `fake-ip` | 工作模式 |
| `prefer` | `string` | `default` | `default` / `ipv4` / `ipv6` | `DIRECT` 拨号目标地址族排序偏好；TCP 依次尝试，UDP 取首项 |
| `enable-dns-hijack` | `bool` | `false` | 布尔 | 透明劫持进入核心的任意目标 TCP/UDP 53 查询 |
| `interface-name` | `string` | 无 | `1..=15` 字节合法网卡名 | 将上游 DNS 查询套接字（含 `core-ns`）绑定到指定物理网卡（Linux/Android `SO_BINDTODEVICE`） |
| `fake-ip-filter` | `string[]` | `[]` | 精确、`*.` 单层、`+.` 后缀（不含 IP 字面量） | 命中域名跳过 Fake-IP，查询上游返回真实 IP |
| `core-ns` | `string[]` | `[]` | 仅允许纯 IP(`:port`) 或 `system` | 引导 DNS，用于解析 `ns`、`proxy-ns`、`update-ns` 中的域名，防止引导环路 |
| `ns` | `string[]` | `[]` | 见上游语法表；空则回落系统解析器 | `DIRECT`、`fake-ip-filter` 与 `enable: false` 劫持使用的上游 |
| `proxy-ns` | `string[]` | `[]` | 格式同 `ns` | 直拨 HY2、VLESS（DirTLS）及 ADTP 出站 `server` 域名时使用的上游；空则按 `ns` -> `core-ns` -> 系统回退 |
| `update-ns` | `string[]` | `[]` | 格式同 `ns` | `config.updates` 更新请求使用的上游；空则按 `ns` -> `core-ns` -> 系统回退 |
| `fake-ip.ipv4-range` | `string[]` | `['198.18.0.0/15']` | 无重叠 IPv4 CIDR，前缀最长 `/30` | A 查询分配池；空数组停用 IPv4 Fake-IP |
| `fake-ip.ipv6-range` | `string[]` | `['2001:2::/64']` | 无重叠 IPv6 CIDR，前缀最长 `/126`，禁 IPv4 映射 | AAAA 查询分配池；空数组停用 IPv6 Fake-IP |
| `fake-ip.mode` | `string` | `random` | `random` / `sequential` | 新地址分配策略 |
| `cache.algorithm` | `string` | `reject` | `reject` / `fifo` / `lru` / `lfu` | 活跃域名达 `capacity` 时的淘汰策略 |
| `cache.ttl` | `uint32` | `60` | `> 0` | 返回给客户端的 DNS 应答 TTL（秒） |
| `cache.retention` | `uint32` | `86400` | `>= cache.ttl` | 域名-Fake-IP 租约保留时长（秒） |
| `cache.capacity` | `uint32` | `65536` | `> 0` | 最大活跃域名租约数（同时受地址池可用地址数限制） |
| `cache.enable-sliding` | `bool` | `true` | 布尔 | 成功反查时是否续期 `retention`（关闭时仍会在 DNS 查询命中时续期） |
| `cache.restart-ttl` | `uint32` | `60` | 整数（秒） | 进程内重启内存池快照恢复时的 TTL 配置 |
| `cache.database` | `string` | 内存 | 可选 SQLite 文件路径（相对配置目录解析） | 持久化租约与隔离记录；父目录须存在且可写 |
| `hosts.enable` | `bool` | `false` | 布尔 | 启用内置静态域名解析表 |
| `hosts.enable-config` | `bool` | `true` | 布尔 | 启用 `hosts.entries`（优先级高于系统 hosts，按域名整体覆盖） |
| `hosts.enable-system` | `bool` | `false` | 布尔 | 启动时读取系统 hosts（Linux `/etc/hosts`、Android `/system/etc/hosts`） |
| `hosts.entries` | `map` | `{}` | `域名: IP \| [IP, ...]`；禁落入活跃 Fake-IP 池 | 静态记录；大小写不敏感，忽略末尾根点 |

`GET /configs` 返回生效的 `dns` 快照，但省略 `cache.database` 路径与 `hosts.entries` 条目；四组上游 URL 仅展示协议、主机与显式端口（省略路径、查询参数与片段）。

## 上游语法与 `proxy-ns`

| 协议前缀 | 默认端口 | 传输与行为 |
| --- | --- | --- |
| `udp://host[:port]` 或裸 IP / `IP:port` | `53` | 标准 UDP；收到 `TC=1` 截断应答自动回退同地址 TCP 重试 |
| `tcp://host[:port]` | `53` | RFC 1035 两字节长度前缀 DNS-over-TCP |
| `tls://host[:port]` | `853` | RFC 7858 DNS-over-TLS（DoT，ALPN `dot`） |
| `https://host[:port][/path]` / `http://...` | `443` / `80` | RFC 8484 DNS-over-HTTPS（DoH，HTTP/1.1 `POST application/dns-message`，默认路径 `/dns-query`，ID 置 0 后还原） |
| `quic://host[:port]` | `853` | RFC 9250 DNS-over-QUIC（DoQ，ALPN `doq`，两字节长度前缀，ID 置 0 后还原） |
| `system` | 无 | 调用操作系统解析器；与网络上游并用时仅参与 IN 类 A/AAAA 查询 |

TLS 类上游（`tls://`、`https://`、`quic://`）支持以下 URL 查询参数：

- `sni=<hostname>`：覆盖 TLS 校验主机名。
- `ca=<path>`：自定义 CA PEM 路径（相对 YAML 配置文件所在目录解析）。
- `skip-cert-verify=true`：跳过服务端证书校验。

上游行为要点：

- 配置多个上游时，在支持当前记录类型的上游间**并发查询**，取首个非 `SERVFAIL` 应答。
- 应答、权威区与附加区的地址记录自动过滤活动 Fake-IP 网段；`enable-ipv6: false` 时剔除 AAAA。
- 上游域名通过 `core-ns` 引导解析（缓存 300 秒），未配置 `core-ns` 时回落系统解析器。
- `DIRECT` 网络解析按应答链最短 TTL 缓存，上限 30 秒（TTL 为 0 不缓存）。`POST /cache/dns/flush` 同时清空普通解析缓存与引导缓存，但保留 Fake-IP 租约。
- `proxy-ns` 独立于 `dns.enable`：即使 `dns.enable: false`，直拨 HY2、VLESS（DirTLS）与全部 `adtp-*` 出站仍会使用 `proxy-ns`（或按 `ns` -> `core-ns` -> 系统顺序回退）解析服务器域名；经 `dialer-proxy` 链式拨号时原域名直接交给前置代理。
- 所有出站 DNS 套接字自动附加 `routing-mark`（防 TUN/TPROXY 回环），配置 `dns.interface-name` 时另绑定物理出口网卡。

## `fake-ip-filter`

模式按标签 Trie 匹配，忽略大小写与单个末尾根点，禁止 IP 字面量：

| 模式 | 示例 | 匹配范围 |
| --- | --- | --- |
| 精确 | `printer.lan` | 仅 `printer.lan` |
| 单层通配 | `*.office.example.org` | `a.office.example.org`，不匹配 `office.example.org` 或 `a.b.office.example.org` |
| 后缀 | `+.home.arpa` | `home.arpa` 及其任意层子域 |

命中 `fake-ip-filter` 时返回 `dns.ns`（未配置时回落系统解析器）的真实应答（含 HTTPS/SVCB/TXT 等非 A/AAAA 记录），失败返回 `SERVFAIL`。未命中 `fake-ip-filter` 且处于 Fake-IP 模式时，非 A/AAAA 查询直接返回空 `NOERROR`，不向上游 `ns` 泄露。

## 双栈 Fake-IP 地址池

- 每个网段保留**开头 2 个**和**最后 1 个**地址（因此 IPv4 前缀最长 `/30`，IPv6 最长 `/126`）。例：`198.18.0.0/30` 仅分配 `198.18.0.2`，`2001:2::/64` 从 `2001:2::2` 起分配。
- 至少保留一个非空地址池；配置检查拒绝重叠网段及 IPv4 映射的 IPv6 网段。
- 每个域名可按需同时持有 1 个 IPv4 与 1 个 IPv6，两者共享同一到期时间与 1 个 `capacity` 配额。
- `random`：先独立随机抽样最多 16 次，连续冲突后从随机起点线性扫描空位；内存中仅存网段边界，支持 `/64` 大网段。
- `sequential`：按数组顺序递增分配并持久化游标，到末尾回绕，跳过已分配与隔离地址。
- 反查（`restore`）：TCP 新连接 / UDP 新会话命中 Fake-IP 池但无有效租约时直接报错（含 IPv4 映射 IPv6 地址）。

## `cache` 算法与 SQLite 持久化

| `cache.algorithm` | 满容量（`active == capacity`）时的行为 |
| --- | --- |
| `reject`（默认） | 拒绝为新域名分配租约，返回 `SERVFAIL` |
| `fifo` | 删除最早分配（`slot` 最小）的域名租约 |
| `lru` | 删除最久未使用（逻辑序号 `last_used` 最小）的域名租约 |
| `lfu` | 删除访问次数（`hits`）最少的域名租约，同次数淘汰 `last_used` 最小者 |

要点：

- DNS 分配、复用和成功反查均计为一次访问；满容量淘汰直接删除被淘汰租约以便其 Fake-IP 可立即复用，若后续分配失败则整个 SQLite 事务回滚。
- 主动调用 `POST /cache/fakeip/flush` 会立即解除域名绑定，但将旧地址**隔离保留至原 `expires` 到期**以防客户端缓存串流；小地址池在清空后可能暂时耗尽。
- 启用 `cache.database` 时 SQLite 使用 `WAL` + `synchronous=NORMAL` + `busy_timeout=5000`。写入通过独立批处理线程合并（每批最多 128 条）。
- 更换 `ipv4-range` 或已有 `ipv6-range` 时须更换对应数据库文件；启动校验不匹配会拒绝启动。首次由 IPv4 单栈库增加 IPv6 地址池可自动迁移；关闭 `enable-ipv6` 会保留库内已有 IPv6 租约。

## `hosts` 静态解析

- 启用 `dns.hosts.enable: true` 后，优先查询 `hosts` 表再走 Fake-IP 分配。
- `enable-config: true` 时，`entries` 按完整域名整体覆盖系统 hosts 记录；若命中域名缺少所查询地址族（如仅有 A 而查 AAAA），直接返回空 `NOERROR` 应答，不回退 Fake-IP。
- `hosts` 地址禁止落入活跃 `fake-ip` 网段。
- `DIRECT` 拨号域名时同样先查同一张 `hosts` 表；系统 hosts 仅在启动时读取一次，修改后需重启生效。
- `dns.enable: false` 时，53 端口劫持查询跳过内置 `hosts` 表（系统解析器自身仍遵循本机 NSS）。

## `enable-dns-hijack` 与有/无 TUN 组合表

| `dns.enable` | `dns.enable-dns-hijack` | 独立 `dns.listen` 与 Fake-IP 反查 | 进入核心的任意目的 TCP/UDP 53 | 发往 TUN 本机及对端地址 `:53` |
| --- | --- | --- | --- | --- |
| `true` | `false` | 开启 | 按原目的地址走 `route` 规则 | 自动交给内置 DNS（`dns_intercept_ips`） |
| `true` | `true` | 开启 | 截获并交给内置 DNS（共用 Fake-IP 映射） | 自动交给内置 DNS |
| `false` | `false` | 关闭 | 按原目的地址走 `route` 规则 | 不接管 |
| `false` | `true` | 关闭 | 截获并查 `dns.ns`（空则系统解析器），返回真实 IP（系统回落 TTL 为 0） | 按 `dns.ns` 返回真实 IP |

注意事项：

- 在 Linux 上开启 `proxy.tun.enable-auto-route` 且 `dns.enable && dns.enable-dns-hijack` 为真时，策略路由优先级 `8798` 会使用 `not dport 53 lookup main suppress_prefixlength 0`，使未打标的局域网/ULA `:53` 查询也进入 TUN 接受劫持（详见 [TUN 与透明代理](/docs/config/tun)）。
- 开启 TUN 与 `enable-dns-hijack: true` 时，**避免将 `dns.ns` 设为 `system`**，因为系统 `getaddrinfo` 未携带 `routing-mark`，容易形成递归环路；应显式配置 IP 或 DoH/DoT/DoQ 上游。

## `systemd-resolved` D-Bus 自动接管与恢复

在 Linux 上启用 `proxy.tun.enable-auto-route: true` 且 `dns.enable: true` 时，若检测到 `/etc/resolv.conf` 指向 `systemd-resolved` stub（`127.0.0.53` / `127.0.0.54`），`calibox-tun` 通过纯 Rust Unix Domain Socket（`/run/dbus/system_bus_socket`，SASL EXTERNAL 认证）直接调用 `org.freedesktop.resolve1.Manager`，**不依赖 `resolvectl` 或 libdbus**：

1. **接管**：为 TUN 网卡注册非排除的合成对端 DNS IP（`tun_dns_peers`，跳过落在 `route-exclude-address` 内的地址）、路由域 `~.` 与默认 DNS 路由，并刷新 `systemd-resolved` 缓存。
2. **重启自愈**：后台监听 D-Bus 信号；若 `systemd-resolved` 在 TUN 运行期间重启，自动重新注册上述 link DNS 与路由域。
3. **退出恢复**：服务正常停止或 `Drop` 时调用 `RevertLink` 回滚并刷新缓存。`SIGKILL` 等强制退出会跳过回滚，重启服务或重建 TUN 接口可恢复。

## 完整示例

```yaml
dns:
  enable: true
  listen: '127.0.0.1:11053'
  enable-ipv6: true
  mode: fake-ip
  prefer: default
  enable-dns-hijack: false
  # interface-name: eth0
  fake-ip-filter:
    - localhost
    - printer.lan
    - '*.office.example.org'
    - '+.home.arpa'
  core-ns:
    - '198.51.100.53'
    - 'tls://203.0.113.53:853?sni=dns.example.org'
  ns:
    - 'https://dns.example.org/dns-query'
    - 'tls://dot.example.org:853'
  proxy-ns:
    - 'quic://doq.example.org:853'
  update-ns:
    - 'https://dns.example.org/dns-query'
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
      dual.example.org: ['198.51.100.10', '2001:db8::10']
```
