# calibox-dns

`Pool` 在 SQLite 中管理域名租约。`serve` 在同一地址和端口提供 UDP 和 TCP DNS。每个域名可按需获得一个 IPv4 和一个 IPv6，两个地址共用到期时间和一个域名配额。根程序创建一个 `Resolver`，显式监听和各入站截获的 DNS 共享同一组并发限制和租约。

## 参数

| `dns` 字段 | 默认值 | 语义 |
| --- | --- | --- |
| `enable` | `true` | 启用内置 DNS 监听、Fake-IP 分配、反查和持久化 |
| `mode` | `fake-ip` | `fake-ip` 分配虚拟地址。`redir-host` 返回真实地址。两种模式都会记录真实地址对应的域名，供规则匹配，连接仍使用该地址 |
| `prefer` | `default` | DIRECT 解析目标时的地址优先级，可选 `ipv4`、`ipv6`、`default` |
| `enable-dns-hijack` | `true` | 在所有支持的入站截获进入核心的 TCP/UDP 53 查询 |
| `listen` | `127.0.0.1:1053` | 内置 DNS 的 TCP 和 UDP 监听地址 |
| `enable-ipv6` | `true` | 控制 AAAA 应答、IPv6 地址池和 DIRECT 域名解析的 IPv6 候选 |
| `ns` | `[]` | 上游 DNS 服务器列表，支持 `udp://`（或裸 IP/`IP:port`）、`tcp://`、`tls://`（DoT）、`https://` / `http://`（DoH）、`quic://`（DoQ）与 `local`（系统解析器，同 `system`）；留空时使用系统解析器 |
| `dns-route` | `follow-route` | `ns` 查询经由的出站：与 `route` 对该域名的结果相同，或使用带目标的域名规则列表。`base-ns`、`proxy-ns`、`update-ns` 始终直连 |
| `base-ns` | `ns` | 引导（bootstrap）DNS 服务器列表，仅允许 IP 地址、`local` 或 `system`。留空时取 `ns` 中的这类条目，没有时使用系统解析器，用于解析 `ns`、`proxy-ns` 和 `update-ns` 中的域名 |
| `proxy-ns` | `ns` | 直拨 HY2 或 VLESS（DirTLS）服务器域名使用的上游，格式同 `ns`。留空时与 `ns` 相同 |
| `update-ns` | `ns` | 核心、Geo 和 UI 更新请求使用的上游，格式同 `ns`。留空时与 `ns` 相同 |
| `ns-concurrency-policy` | `race` | 四个上游列表的查询方式：`race` 并发查询并取首个有效应答，`fallback` 按顺序查询 |
| `ns-fallback-timeout` | 2000 | `fallback` 等待单个服务器的毫秒数，范围 100–5000，最后一个服务器固定 5 秒 |
| `proxy-relookup` | `false` | 应用连接从 `ns` 得到的真实 IP 且出站为代理时，发送域名由代理重新解析，而不是发送 IP。`hosts` 中的域名除外 |
| `dns-filter` | `[]` | 不带目标的路由规则，如 `DST-IP-CIDR,0.0.0.0/8`。应答中任一地址命中时，整个应答无效。末尾可加响应码（`NXDOMAIN` 默认、`REFUSED`、`NOTIMP`、`SERVFAIL`、`FORMERR`），在所有应答都被拒绝时返回 |
| `fake-ip.ipv4-range` | `[198.18.0.0/15]` | A 查询的 IPv4 CIDR 数组 |
| `fake-ip.ipv6-range` | `['2001:2::/64']` | AAAA 查询的 IPv6 CIDR 数组 |
| `hosts.enable` | `false` | 启用内置静态域名表 |
| `hosts.enable-config` | `true` | 优先匹配 `hosts.entries` 中的域名和单个 IP 或 IP 数组 |
| `hosts.enable-system` | `false` | 从平台读取系统 hosts 和别名 |
| `cache.algorithm` | `reject` | 满容量时支持 `reject`、`fifo`、`lru`、`lfu` |
| `fake-ip.mode` | `random` | 新地址分配策略，支持 `random` 和 `sequential` |
| `cache.ttl` | 60 | DNS 应答有效秒数，必须为正 |
| `cache.retention` | 86400 | 映射保留秒数，至少等于 `cache.ttl` |
| `cache.enable-sliding` | `true` | 成功反查时续期，关闭时仍会在每次 DNS 应答时续期 |
| `cache.capacity` | 65536 | 活跃域名上限，受地址空间大小进一步限制 |
| `cache.database` | 内存 | 指定 SQLite 文件可跨重启恢复，父目录需存在且可写 |

## 查询入口

`enable-dns-hijack` 开启后，根引擎在普通选路前处理 53 端口。`enable` 关闭时跳过监听和数据库，截获查询使用配置的上游。未配置上游时由系统解析器回答 A、AAAA，返回真实 IP，TTL 为 0，查询失败返回 `SERVFAIL`，其他记录类型返回空应答。四种组合见[配置说明](../../docs/configuration.md)。

UDP 监听和接管入口按请求的 EDNS 容量应答，默认 512 字节。超出容量时保留问题并设置 `TC=1`，客户端可通过 TCP 获取完整结果。TCP 使用两字节长度前缀，可在同一连接上顺序发送多次查询。所有入口共享 128 个 DNS TCP 会话和 256 个并发查询额度。

## 上游传输协议

配置 `ns` 后，`DIRECT` 域名解析、`fake-ip-filter` 命中域名（含非 A/AAAA 记录如 TXT、MX、SRV、CNAME、HTTPS）及 `enable: false` 时的 53 端口劫持查询均通过上游转发，不再受限于系统 NSS。开启 Fake-IP 模式且域名未命中 `fake-ip-filter` 时，非 A/AAAA 查询直接返回空 `NOERROR` 应答，不向上游 `ns` 泄露。所有出站套接字均调用 `calibox_transport::net::mark` / `calibox_transport::net::connect` 避免 TUN/TPROXY 回环。

- `udp://host[:53]`（或裸 `1.1.1.1`、`1.1.1.1:53`、`[2606:4700:4700::1111]:53`）：标准 UDP DNS，收到 `TC=1` 截断应答时自动回退到同地址 TCP 重试。
- `tcp://host[:53]`：RFC 1035 两字节长度前缀 DNS-over-TCP。
- `tls://host[:853]`：RFC 7858 DNS-over-TLS（ALPN `dot`）。
- `https://host[:443][/dns-query]` / `http://host[:80][/dns-query]`：RFC 8484 DNS-over-HTTPS（HTTP/1.1，`POST application/dns-message`，默认路径 `/dns-query`，请求 ID 置 0 并在返回时还原客户端 ID）。
- `quic://host[:853]`：RFC 9250 DNS-over-QUIC（ALPN `doq`，两字节长度前缀，请求 ID 置 0 并还原）。
- `local`（或 `system`）使用本机系统解析器。和网络上游并用时，仅参与 IN 类 A/AAAA 查询。
- TLS 类协议（`tls://`、`https://`、`quic://`）支持可选查询参数 `sni=<域名>`、`ca=<PEM 路径>`（相对配置文件目录解析）和 `skip-cert-verify=true`。
- 配置多个 `ns` 时，默认并发查询并取首个有效应答，`ns-concurrency-policy: fallback` 改为按顺序查询。`SERVFAIL` 等错误和命中 `dns-filter` 的应答无效。应答、权威和附加区的地址记录均过滤活动 Fake-IP 网段，并在 `enable-ipv6: false` 时剔除 AAAA。
- DIRECT 网络解析按应答链最短 TTL 缓存至多 30 秒，TTL 为 0 时跳过缓存。清缓存后，已在途的地址和引导查询无法回填旧结果。
- `ns`、`proxy-ns`、`update-ns` 使用域名时，通过 `base-ns` 解析其 IP（缓存 300 秒，`POST /cache/dns/flush` 一并清空）；未配置 `base-ns` 时使用 `ns` 中的 IP、`local` 和 `system` 条目，没有时使用系统解析器。

## Fake-IP 分配

```yaml
dns:
  mode: fake-ip
  fake-ip:
    ipv4-range: [198.19.0.0/30, 198.18.0.0/29]
    ipv6-range: ['2001:2::/64']
    mode: sequential
```

每个网段保留开头两个和最后一个地址。IPv4 前缀最长 `/30`，IPv6 最长 `/126`。配置检查会拒绝重叠网段和 IPv4 映射的 IPv6 区间。显式将某一地址族的数组设为空时，对应查询返回空应答。

- `random` 对该地址族的可用地址空间随机抽样。遇到占用时重新抽样，连续冲突后从随机位置查找空位。大网段按可用地址数参与抽样，内存中只保存网段边界。
- `sequential` 按每个地址族在数组中的出现顺序分配。上例的 IPv4 依次为 `198.19.0.2`、`198.18.0.2`、`198.18.0.3`，IPv6 从 `2001:2::2` 开始。到末尾后回绕，跳过已分配和隔离中的地址。

旧配置中的混合网段按地址族拆分，各族内保持原顺序。旧 SQLite 数据库会在首次启动时按原网段迁移，包括清缓存后尚在隔离期的地址。切换分配策略保留有效租约和顺序游标。关闭 `dns.enable-ipv6` 时保留库里的 IPv6 地址，重新启用时可继续复用有效租约。原 IPv4 单栈库可首次增加 IPv6 地址段。更换已有地址段或族内顺序时需使用匹配的数据库。

## Fake-IP 生命周期

1. 收到已配置地址族的 IN A 或 AAAA 查询时，将域名转成小写并去除末尾的点。先检查已启用的 hosts，命中时返回同族真实地址，跳过租约分配。其他记录类型返回空应答。
2. 在同一事务中清除到期租约、查找已有域名、按需分配对应地址族并续期。达到容量仍可复用已有域名。新域名按缓存策略拒绝或淘汰，淘汰与清缓存使用相同的地址隔离机制。分配失败时回滚淘汰。请求的地址族耗尽或存储失败时返回 `SERVFAIL`。
3. 每个 TCP 新连接或 UDP 新会话通过 `restore` 反查。池外地址和普通域名原样传递。池内缺少有效租约就报错，含 IPv4 映射的 IPv6 地址。
4. `POST /cache/fakeip/flush` 立即解除域名绑定，旧地址保留到原到期时间。小地址池在清空后可能暂时耗尽。过期后地址可复用，请按客户端实际缓存周期设置 `cache.retention`。
5. 内存模式重启会丢失全部映射和隔离记录。客户端会跨重启缓存地址时配置 `cache.database`。文件中含域名，存放在私有可写目录。更换网段需改用对应的数据库，启动时会校验地址范围。

## 验证

`cargo test -p calibox-dns` 覆盖同名并发、双栈、过期、清缓存隔离、容量与重启恢复，以及 `tests/transports.rs` 中的 UDP（含 `TC=1` TCP 回退）、DNS-over-TCP、DoT（自定义 CA 与证书校验拒绝）、DoH（HTTPS 与 HTTP）、DoQ、`base-ns` 引导、并发故障转移和 Fake-IP 泄露过滤。`cargo test -p calibox-core --test contract` 通过真实监听端口验证两种 DNS 传输和切换策略组后的目标域名。
