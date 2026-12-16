# Linux 与 Android 配置

从 [Linux 完整示例](../examples/linux.yaml) 或 [Android 原生 CLI 示例](../examples/android.yaml) 开始。命令行默认读取 `config.yaml`，`-c` 指定路径。当前支持 `.yaml` 和 `.yml`。`--check` 解析配置、校验节点、证书、规则、组和平台引用，启用内置 DNS 时用内存池验证租约参数。实际端口绑定、设备权限和持久化文件在启动时检查。

## 入口与出口

`inbounds` 至少声明一项，各项使用唯一 `name`、协议 `type` 和 `listen` 套接字地址。`outbounds` 可省略。远端节点填写 `name`、`type`、`server` 与 `port`。**内核杂项开关收拢在 `config` 块，控制器与面板配置收拢在 `api` 块，根目录仅允许 `config`、`api`、`users`、`inbounds`、`outbounds`、`groups`、`dns`、`sniffer`、`proxy`、`route` 十个顶级配置块，拒绝任何散落根层的杂项或未知字段。**

下例可以替换示例中的同名顶层字段，运行时需有对应 SOCKS5 服务。

```yaml
outbounds:
  - { name: upstream, type: socks5, server: 127.0.0.1, port: 2080 }
groups:
  - { name: default, type: select, proxies: [upstream, REJECT] }
route:
  - DOMAIN-SUFFIX,example.org,default
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - MATCH,REJECT
```

| 协议 | 传输与参数 |
| --- | --- |
| [http、https、socks5](../crates/proxy/README.md) | HTTP/1、CONNECT、TLS 到代理、SOCKS5 TCP 和 UDP。HTTPS 入站配置 `tls.cert` 和 `tls.key`，出站可配置 `tls.server-name`、`tls.ca-file` |
| `mixed` | 仅入站。同端口区分 HTTP 和 SOCKS5，沿用 `auth` 或全局用户，可用 SOCKS5 UDP ASSOCIATE |
| `tproxy` | 仅 Linux 入站。管理员提供 TPROXY 和策略路由。`tcp`、`udp` 默认均开启，至少开一项。`max-udp-sessions` 默认 2048，须为正值。`endpoint-independent-nat` 默认关闭 |
| `ss`、`ss2022` | TCP 和持续 UDP。两端使用同一组 `cipher`、`password`。`udp` 默认 true。可选 `tfo`、`plugin`、`plugin-opts`。出站 `udp-over-tcp` 支持 v1 和 v2 |
| [hy2](../crates/hy2/README.md) | QUIC，TCP 和 UDP，入站提供证书及私钥，出站可指定 `sni` 和 `ca` |
| [vless](../crates/dirtls/README.md) | `security.type: dirtls-reality-vision`，自动处理 TLS 1.3、其他 TCP 和 UDP |
| `direct`、`reject` | 内置行为类型，可用于自定义命名直连/拒绝节点，或在 `outbounds` 中同名覆盖内置的 `DIRECT`、`REJECT`（不允许 `dialer-proxy` / `allowed-dialer-group`） |

证书、CA、`dns.cache.database` 和 `data-dir` 相对 YAML 所在目录解析。默认 `DIRECT` 优先使用已启用的 hosts，未命中时查询 `dns.nameserver`，省略上游时使用操作系统解析器，结果过滤本池地址（该解析器应能返回真实 IP，代理服务器自身也需要可达的地址）。默认 `REJECT` 终止请求。**`DIRECT` 与 `REJECT` 始终作为内置出站存在，即使省略或未在 `outbounds` 中列出也可在规则、分组及 `dialer-proxy` 中使用；同时支持在 `outbounds` 里以同名 `DIRECT` / `REJECT`（`type: direct`、`type: reject` 或任意代理类型如 `socks5`、`vless`、`hy2` 等）显式声明或覆盖默认行为。** 未被覆盖的出站省略 `dialer-proxy` 时仍直接走物理套接字出站，即使 `DIRECT` 已被代理类型覆盖也不会循环拨号。

## 出站拨号代理

路由选中 `edge` 后，calibox-core 先通过 `a` 连接 `edge.example:1080`，再由 `edge` 连接业务目标。以下片段中的地址需要替换为实际服务地址。

```yaml
outbounds:
  - { name: a, type: socks5, server: a.example, port: 1080 }
  - { name: b, type: socks5, server: b.example, port: 1080, allowed-dialer-group: [] }
  - name: edge
    type: socks5
    server: edge.example
    port: 1080
    dialer-proxy: pool
    allowed-dialer-group: [pool]
groups:
  - { name: pool, type: dialer, proxies: [a, b] }
route:
  - MATCH,edge
```

- 出站的 `dialer-proxy` 可写出站名、拨号组名或 `DIRECT`，省略时直接连接该出站的服务器。代理建连失败时返回错误。
- `type: dialer` 的 `proxies` 至少包含一个出站或 `DIRECT`，默认采用首项。组内不能嵌套组。出站自身可以再指定上游。启动校验包含默认拨号组的所有成员，拒绝未知引用、环路和超过 16 个出站的链路。
- 拨号组默认隐藏，普通路由、策略组、`/proxies`、`/group` 和自动 `GLOBAL` 均排除隐藏组。设置 `hidden: false` 后该组同时作为普通选择组，沿用成员选择持久化规则。
- `allowed-dialer-group` 限定 API 可切换的组及其成员，省略时授权所有拨号组，空数组禁止覆盖。配置默认值独立生效。只有授权组显式包含 `DIRECT` 时，API 才能直接选它。

控制器沿用 REST 鉴权。查询 `GET /dialers/edge` 后，向 `PUT /dialers/edge` 发送 `{"name":"b"}` 将该出站固定到成员 b，发送 `{"name":"pool"}` 恢复跟随组。选择成员只覆盖该出站。可见组还可用 `PUT /proxies/{组名}` 改变所有跟随者的上游。`DELETE /dialers/edge` 恢复配置默认值。`PUT/DELETE /dialers/{name}` 覆盖默认实时持久化到 `data-dir/select.db`；启动或重载时按当前授权与无环规则校验，失效或产生环路时忽略并回退配置默认值。[控制器字段](../crates/webapi/README.md#拨号选择)

切换时，依赖该节点的新连接和新 UDP 会话同时采用新链路。已有连接和 UDP 会话继续使用原链路。HTTP(S)、VLESS（含 XUDP）、SS 的 UoT 通过 TCP 拨号。SOCKS5 UDP 需要 TCP 控制通道及 UDP 数据通道，SS 和 SS2022 原生 UDP 也需要上游支持 UDP。HY2 的所有业务都通过 UDP 建立 QUIC。链式 HY2 不支持跳端口，链式 SS 不支持外部 SIP003 客户端。上游无法承载时，配置检查、切换或实际建连会返回错误。

## 协议后端

`--check` 和运行时使用同一组 Rust 适配器。默认只需一个 calibox-core 可执行文件。SS 和 SS2022 的 `obfs`、`v2ray-plugin` 和 `shadow-tls` 在进程内运行。显式指定其他 SIP003 程序名时需另行提供该可执行文件，出站构建时可能启动它。入站将客户端地址、逻辑入口和目标直接提交给核心。配置检查失败时返回错误，连接失败时沿用已选节点的错误处理策略。

HY2 客户端默认使用 Chrome Parrot，启用 0-RTT 或设 `quic.disable-chrome-parrot: true` 时关闭。两端 `congestion: bbr` 支持 `standard`、`aggressive`、`conservative`。握手后可应用自定义窗口和双向流数。Chrome Parrot 的 `max-idle-timeout` 固定 30 秒，冲突值会产生警告。两端 `enable-zero-rtt` 默认关闭。持有票据时可提前发送认证、TCP 请求和数据，拒绝早期数据后最多重发一次，每条流最多 64 KiB，含请求头。

两端可以设置 `obfs.type: salamander` 和相同的 `obfs.password`。出站 `ports` 配合 `hop-interval` 每次跳跃同步轮换本地临时 UDP 套接字，入站 `hop-ports` 额外监听。HY2 UDP 两端支持 Fullcone（入站按会话共享端点；出站让同一本地端点的数字 IP 目标共用会话，并保留真实回包来源；域名目标各用独立会话）。出站默认验证证书，`skip-cert-verify: true` 与 `ca` 互斥，`pin-sha256` 钉住叶证书。入站 `masquerade.type` 可选 `404`、`string`、`file`（静态目录，带路径穿越防护与 `index.html`）或 `proxy`（支持 HTTP/HTTPS/Unix 套接字、上游连接复用及 `Upgrade: websocket`）。未实现项包括跨进程 0-RTT 票据持久化、ECH、客户端证书（mTLS）、自定义 ALPN 与其他 finalmask 伪装。完整示例见 [Linux 配置](../examples/linux.yaml)。

以下片段追加到相应的私有节点中。完整字段和作用范围见 [HY2](../crates/hy2/README.md) 和 [VLESS dirtls](../crates/dirtls/README.md)。

```yaml
type: hy2
enable-zero-rtt: false
quic:
  congestion: bbr
  bbr-profile: standard
  max-idle-timeout: 30
  keep-alive-period: 10
```

```yaml
type: vless
security:
  type: dirtls-reality-vision
  config:
    vision-seed:
      regular-min: 8
      regular-max: 16
      long-min: 16
      long-max: 32
      delay-min-ms: 0
      delay-max-ms: 1
      interval-ms: 1
      packets: 2
      scheme: ['0=128-256', 'stop=2']
```

`config` 可省略。`vision-seed` 只在 Vision 安全配置中有效。入站用户可以省略继承的 `security.type`，通过 `users[].security.config.vision-seed` 整体覆盖入站默认值。顶层种子、字符串形式的 `security` 和其他安全类型会在检查时被拒绝。

出站 `flow` 默认 `xtls-rprx-vision-udp443`，支持通过 UDP/443 代理 HTTP/3。显式指定 `xtls-rprx-vision` 会拒绝 UDP/443。入站使用 `xtls-rprx-vision`。`udp: false` 关闭该节点的 UDP 转发。

VLESS 出站默认启用 `support-x25519mlkem768`，`client-fingerprint` 仅支持 `chrome`（Chrome 155），省略时默认使用 `chrome`，可选 `mldsa65-verify` 验证服务端 ML-DSA-65 证书扩展。出站 `encryption` 与入站 `decryption` 除 `none` 外均支持 Xray v26 的 VLESS 后量子加密（`mlkem768x25519plus`，含 `native`/`xorpub`/`random`、`1rtt`/`0rtt`、服务端票据 TTL、自定义 padding 与 X25519/ML-KEM-768 密钥链）。入站支持单值 `server-name` 或多域名 `server-names`（互斥，普通 REALITY 证书与回落使用实际命中的域名），可选 `mldsa65-seed` 与 `min-client-ver` / `max-client-ver`（这三项与 `mldsa65-verify` 只作用于普通 REALITY 握手，ECH 拼接与原地升级不受其约束，版本不符的连接透明回落）；并支持未授权流量透明回落到 `target`、`xver`（`0`/`1`/`2` PROXY protocol，同时作用于回落与借证书建连）、`fallbacks`（`name`/`alpn`/`path`/`dest`/`xver`）以及 `limit-fallback-upload`/`limit-fallback-download` 限速。两端可选 `tfo: true`，仅 Linux 和 Android 支持。TLS 1.2 和 HelloRetryRequest 可在同一 TCP 连接上升级，失败时回落。Linux 下经由 `tproxy`、TUN `auto-redirect` 或 `socks5`/`mixed` 等内核 TCP 入站直连 `dirtls`（无 `dialer-proxy` 与账号配额）时，客户端侧同样启用两阶段 `splice(2)` 零拷贝（下行立即切入，上行经 `guard::Tracker` 判健康后切入，并兼容嗅探）。出站 `xudp-reuse-mode` 可选 `source`（默认，按源、账号和入出站复用隧道，IP 与首个活跃域名共享）或 `multi-session`（基于多 `SessionID` 复用的隧道池，配合 `xudp-max-sessions` 设定单隧道会话上限，默认 `16`）。详见 [dirtls](../crates/dirtls/README.md)。

### HY2 Brutal

入站和出站共用 `quic` 结构。`brutal-up` 始终指本端发出的速率，`brutal-down` 指本端愿意接收的速率。示例中客户端向服务器最多按 16 Mbps 调度，反向按 32 Mbps 调度，另有可选的丢包补偿。

```yaml
# 客户端节点
quic:
  congestion: brutal
  brutal-up: 64 Mbps
  brutal-down: 32 Mbps
  brutal-disable-loss-compensation: false
```

```yaml
# 服务端节点
quic:
  congestion: brutal
  brutal-up: 48 Mbps
  brutal-down: 16 Mbps
```

- `brutal` 至少填一个方向。认证时用 `Hysteria-CC-RX` 通告接收字节数每秒。本端发送取本端 `up` 与对端 `down` 的较小值。任一缺失或对方通告 `auto`、零、无法解析的值时，该方向回落到 Quinn 标准 BBR。
- `force-brutal` 要求 `brutal-up`，始终按本端上行值调度。`brutal-down` 仍可通告给对端。`bbr-profile` 仅用于 `congestion: bbr`。其他控制器拒绝 Brutal 专用字段。
- 速率使用字符串。单位为 `bps`、`kbps`、`Mbps`、`Gbps`、`Tbps`，大小写均可，缺省按 bit/s。沿用 Xray 的 1024 进制，`1 Mbps` 为 131072 B/s。允许小数，配置下限为 `0.5 Mbps`。显式零、负数、越界或未知单位会被拒绝。省略对应字段表示该方向未设置。
- 默认按最近五个一秒桶的 ACK 和丢包数量补偿，至少需要 50 个样本，最高提高发送目标 25%。设置 `brutal-disable-loss-compensation: true` 可关闭。该速率用于 QUIC 发包调度，应用有效吞吐还受协议开销、RTT 和丢包影响。

### Shadowsocks

入站设置 `listen`，出站设置 `server` 和 `port`。两端支持 IPv4、IPv6 和域名目标。`udp: false` 限定 TCP。UDP 有效期按空闲 120 秒计算。每个节点使用一个口令或密钥。

| type | cipher | password |
| --- | --- | --- |
| `ss` | `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305` | 非空口令 |
| `ss2022` | `2022-blake3-aes-128-gcm` | Base64 编码的 16 字节密钥 |
| `ss2022` | `2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305` | Base64 编码的 32 字节密钥 |

`--check` 校验协议与算法配对、端口和密钥长度。SS2022 要求双方时钟同步。可选传输参数见 [SS 配置](../crates/ss/README.md)和 [Linux 模板](../examples/linux.yaml)。

## DNS

```yaml
dns:
  listen: '127.0.0.1:11053'
  enable: true
  ipv6: true
  mode: fake-ip
  prefer: default
  dns-hijack: false
  default-nameserver:
    - 223.5.5.5
    - tls://1.1.1.1:853?sni=cloudflare-dns.com
  nameserver:
    - https://dns.google/dns-query
    - tls://dns.alidns.com:853
    - quic://dns.adguard-dns.com:853
  fake-ip:
    ipv4-range: [198.18.0.0/15]
    ipv6-range: ['2001:2::/64']
    mode: random
  cache:
    algorithm: reject
    ttl: 60
    retention: 86400
    sliding: true
    capacity: 65536
  hosts:
    enable: false
    use-system: false
    use-config: true
    entries:
      demo.test: [127.0.0.1, '::1']
```

`dns.fake-ip-filter` 默认为空。`['printer.lan', '*.office.example', '+.home.arpa']` 分别匹配完整名称、一层子域、后缀本身及任意层子域，忽略大小写和末尾根点。hosts 优先，命中后从已配置的 `dns.nameserver`（未配置时使用系统解析器）取得真实 IP，解析失败返回 SERVFAIL。未命中时沿用 Fake-IP 分配流程。过滤器对独立 DNS 监听、53 端口接管和面板查询使用同一套规则。`POST /cache/dns/flush` 清理普通解析缓存与上游引导缓存，清除 Fake-IP 租约请调用 `POST /cache/fakeip/flush`。

`dns.nameserver` 默认为空（沿用系统解析器），支持 `udp://`（或裸 IP/`IP:port`，收到 `TC=1` 自动回退 TCP）、`tcp://`、`tls://`（DoT）、`https://` / `http://`（DoH，默认路径 `/dns-query`）、`quic://`（DoQ）和 `system`。TLS 类地址支持可选查询参数 `sni`、`ca`（相对 YAML 所在目录解析）和 `skip-cert-verify`。配置多个上游时，在支持该记录类型的上游间并发查询并取首个非 `SERVFAIL` 结果。`system` 只参与 IN 类 A/AAAA 查询。`dns.default-nameserver` 仅允许 IP 或 `system`，用于解析 `nameserver` 中的域名，避免引导环路。

`dns.proxy-server-nameserver`（可选，格式同 `nameserver`）用于直拨 HY2 和 VLESS（DirTLS）节点的 `server` 域名，IP 地址跳过解析。留空时按 `nameserver`、`default-nameserver`、系统解析器的顺序选择可用配置。即使 `dns.enable: false`，节点直拨仍会使用配置的代理 DNS。每个引擎独立持有解析器，热重载或回滚时随引擎切换。DirTLS 每次直拨和重拨都调用该解析器，可命中缓存。经 `dialer-proxy` 拨号时，两种协议都把原域名交给上游。详见 [DNS 上游传输](../crates/dns/README.md)。

`enable` 默认开启，`dns-hijack` 默认关闭。`mode` 目前只支持 `fake-ip`。升级旧配置时把模式字段改为 `mode`。需要沿用 TUN 接管 53 端口的行为时显式写 `dns-hijack: true`。

| `enable` | `dns-hijack` | 独立 DNS 监听和 Fake-IP 反查 | 从代理入站或 TUN 进入核心的 TCP/UDP 53 |
|---|---|---|---|
| `true` | `false` | 开启 | 按原目的地址走路由规则 |
| `true` | `true` | 开启 | 交给内置 DNS，和独立监听共用 Fake-IP 映射 |
| `false` | `false` | 关闭 | 按原目的地址走路由规则，本机应用沿用系统解析 |
| `false` | `true` | 关闭 | 截获后查询配置的上游，未配置时使用系统解析器，A/AAAA 返回真实地址 |

显式发往 `listen` 的查询由开启的内置 DNS 应答。普通连接在启用时先反查 Fake-IP，再按原始域名选路。关闭后跳过反查。域名目标交给命中的节点。拦截范围是进入 calibox-core 的明文 TCP/UDP 53 流量。绕过所有入站的 DNS 由系统处理。`GET /configs` 在 `dns` 下展示生效配置，省略数据库路径和 hosts 条目。`nameserver`、`default-nameserver` 和 `proxy-server-nameserver` 列出上游地址，URL 只展示协议、主机和显式端口。

### 双栈地址池

`dns.ipv6` 默认 `true`。A 使用 `fake-ip.ipv4-range`，AAAA 使用 `fake-ip.ipv6-range`。两者都接受同族 CIDR 数组，省略时使用示例中的默认值。空数组停用该地址族的 Fake-IP 分配，至少保留一个可用地址池。`random` 对新地址随机抽取，`sequential` 按各数组顺序分配。有效租约重复查询复用原地址。

`dns.prefer` 默认为 `default`，DIRECT 使用返回顺序。设为 `ipv4` 或 `ipv6` 后，指定地址族优先，族内顺序保持。TCP 依次尝试候选地址，UDP 使用首个候选。代理节点接收原始域名，自行决定解析顺序。

`dns.ipv6: false` 时内核处理的 AAAA 返回 `NOERROR` 空应答，包括 hosts 和截获后交给本机的查询。DIRECT 解析域名时只用 IPv4。控制器显示 `prefer: default` 和 `ipv6-range: []`。显式 IPv6 目标仍走常规路由。

### 静态解析

开启 `dns.hosts.enable` 后，`use-config` 和 `use-system` 分别选择 `entries` 和系统 hosts。默认仅选择配置来源。启动时读取一次系统文件，Linux 使用 `/etc/hosts`，Android 使用 `/system/etc/hosts`。修改后需重启。`entries` 的值可以是单个 IP 或地址数组。按完整域名匹配，忽略大小写和末尾的点。配置按域名整体覆盖系统记录。已命中域名缺少所查地址族时返回空应答。未命中才分配 Fake-IP。

hosts 直接返回真实 IP，客户端后续按 IP 连接时使用 IP 路由规则。DIRECT 收到域名时先查同一张表，未命中按上游配置解析。网络上游的地址缓存最多保留 30 秒，受应答链最短 TTL 限制，TTL 为 0 时仅用于当前查询。`dns.enable: false` 时截获查询跳过内置 hosts 表。系统解析器仍按本机 NSS 配置处理 hosts。

### 租约缓存

`dns.cache.algorithm` 在活跃域名达到 `capacity` 时生效。`reject` 默认拒绝新域名，`fifo` 淘汰最早分配的域名，`lru` 淘汰最久未使用的域名，`lfu` 淘汰访问次数最少的域名，同次数优先淘汰最久未使用的域名。DNS 分配、复用和成功反查都算访问。淘汰会立即停止旧地址的反查，保留地址至租约过期。若新地址分配失败，整个操作回滚并返回 `SERVFAIL`。

`ttl` 和 `retention` 单位为秒，满足 `0 < ttl <= retention`。DNS 命中会续期，`sliding` 控制反查续期。指定 `database: leases.sqlite` 可持久化租约和隔离地址。升级配置时将原 `range` 按地址族拆成两个数组，并将原 DNS 下的 `ttl`、`retention`、`capacity`、`sliding`、`database` 移到 `dns.cache`。详见 [DNS 生命周期](../crates/dns/README.md)。

## Sniffer（协议嗅探）

```yaml
sniffer:
  enable: true
  parse-pure-ip: true
  force-dns-mapping: true
  override-destination: true
  timeout: 100
  sniff:
    http:
      ports: [80, 8080-8880]
      override-destination: false
    tls:
      ports: [443, 8443]
    quic:
      ports: [443, 8443]
  force-domain:
    - '+.v2ex.com'
  skip-domain:
    - '*.push.apple.com'
  skip-src-address:
    - 192.168.0.3/32
  skip-dst-address:
    - 192.168.0.4/32
```

- `enable` 默认 `false`。未显式配置 `sniff` 时默认启用 `http`（`80`、`8080-8880`）、`tls`（`443`、`8443`）与 `quic`（`443`、`8443`）；显式配置 `sniff` 时仅启用已声明且端口非空的协议。
- `parse-pure-ip`（默认 `true`）控制是否嗅探纯 IP 目标，`force-dns-mapping`（默认 `true`）控制是否对 Fake-IP 还原后的域名继续嗅探。`force-domain` 强制嗅探命中域名，`skip-domain` 同时跳过入站与嗅探结果中的命中域名（支持精确、`*.` 单层与 `+.` 后缀模式），`skip-src-address` / `skip-dst-address` 跳过指定源/目的 IP 或 CIDR。
- `override-destination`（默认 `true`）控制是否用嗅探域名覆盖出站目标，各协议可单独设置。设为 `false` 时，域名只参与选路，出站沿用原始 IP 或还原后的域名。原始真实 IP 仍可参与 IP 规则，按规则顺序取首个命中。`/connections` 的 `metadata.host` 显示实际出站目标，`metadata.sniffHost` 显示嗅探域名，未命中时为空字符串。
- `timeout`（默认 `100` ms，范围 `1..=10000`）从进入 TCP 嗅探起计时，后续分片共用同一截止时间。TCP 最多缓冲 16 KiB，HTTP/1.x 在前 8 KiB 中查找 Host。超时、达到上限仍无法识别、协议不匹配或提前半关闭时按原目标选路，缓冲数据按序转发一次。服务端先发的协议可能增加一次等待。
- UDP 每个会话只检查首个数据报开头的 QUIC v1/v2 Initial，可在该包内重组 CRYPTO 帧。ClientHello 跨包时按原目标选路。首包原样转发，后续包沿用该出站。TCP 和 UDP 的 DNS 接管均优先于嗅探。
- 对符合嗅探条件的 TCP 连接，入站可先向客户端确认建连，再根据首包选路。此时拒绝规则或拨号失败会关闭已确认的连接。

## 路由与策略组

[Fake-IP 参数和生命周期](../crates/dns/README.md) 说明如何选择双栈、过期、滑动续期和持久化。顶层 `route` 是必填的非空规则列表。按顺序取首条命中，未命中则拒绝。还原为域名后，目标 `GEOIP`、`IP-CIDR` 缺少真实 IP 时跳过，域名匹配使用 `DOMAIN` 系列和 `GEOSITE`。`data-dir` 指向本地 DAT、MMDB 或规则集目录。进程查找失败时继续匹配后续规则。[规则类型与格式](../crates/route/README.md)

`select` 默认选 `proxies` 中第一项，成员可引用其他组。缺失引用或环导致启动失败。控制器切换只影响新建的 TCP 连接与 UDP 会话，选择实时写入 `data-dir/select.db`（WAL 模式，首次自动迁移旧 `data-dir/selections.json`），写入失败保留旧选择。启动或重载时恢复仍在组内的成员，失效记录退回第一项。

### LuaJIT 选路

```yaml
config:
  data-dir: .
route:
  - DOMAIN,localhost,DIRECT
  - LUA,choose.lua,process,DIRECT
  - MATCH,REJECT
```

将以下内容保存为 `choose.lua`，路径相对 `data-dir`，也可使用绝对路径。`LUA` 作为顶层规则按声明顺序执行。`--check` 和启动都会读取 UTF-8 源码、执行文件并检查返回的函数，静态目标必须存在。替换脚本后重启生效。

```lua
return function(f)
    if f.host == 'example.org' then return 'DIRECT' end
    if f.process_name == 'client' and f.network == 'tcp' then return true end
    return nil
end
```

- `LUA,文件,目标` 使用常规流信息。`host` 是 Fake-IP 还原后的域名或地址，`ip` 为可用的目标 IP 字符串，`port`、`source_port` 为数字，`source_ip`、`inbound`、`network` 为字符串，网络取 `tcp` 或 `udp`。
- `LUA,文件,uid,目标` 请求 `uid`。`LUA,文件,process,目标` 另请求 `process_name` 和 `process_path`。进程查询按整个路由表的最高需求执行，缺失值为 `nil`。
- `true` 命中本行目标，非空字符串按出站名或策略组解析，`false` 和 `nil` 继续下一条。脚本异常、非法返回、未知动态目标或无命中会拒绝此次请求。动态返回只在运行时验证。每个 TCP 连接、UDP 会话只选路一次。
- 只加载可信的本地脚本。无 `LUA` 规则时不创建 VM。每个路由器共用一个进程内 LuaJIT VM，按规范路径缓存闭包。调用在阻塞线程执行，同一 VM 串行进入，闭包状态可跨请求保留。提供基础函数、`math`、`string`、`table`、`bit` 和 `jit_version`，省略 `io`、`os` 和 `require`。没有执行时间或内存配额，死循环会阻塞脚本选路。

## Android

在 Linux x86-64 主机安装 Rust 的 `aarch64-linux-android` 目标，将 `ANDROID_NDK_HOME` 指向 NDK。以下命令在工作区根目录执行，使用 API 29 链接器，已在 Android 15 ARM64 真机上验证。

```sh
ndk="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CC_aarch64_linux_android="$ndk/aarch64-linux-android29-clang"
export AR_aarch64_linux_android="$ndk/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
mkdir -p target
cat > target/luajit-library.mk <<'MAKE'
ifneq ($(findstring luajit-build/src,$(CURDIR)),)
.DEFAULT_GOAL := libluajit.a
endif
MAKE
export MAKEFILES="$PWD/target/luajit-library.mk"
export TARGET_AR="$ndk/llvm-ar rcus"
cargo rustc --locked --bin calibox-core --target aarch64-linux-android -- \
  -C link-arg="$("$CC_aarch64_linux_android" --print-libgcc-file-name)"
"$ndk/llvm-strip" -o target/calibox-core-android target/aarch64-linux-android/debug/calibox-core
adb push target/calibox-core-android /data/local/tmp/calibox-core-android
adb push examples/android.yaml /data/local/tmp/calibox-core-android.yaml
adb shell chmod 700 /data/local/tmp/calibox-core-android
adb shell /data/local/tmp/calibox-core-android --check -c /data/local/tmp/calibox-core-android.yaml
adb shell /data/local/tmp/calibox-core-android -c /data/local/tmp/calibox-core-android.yaml
```

客户端手动指定 SOCKS5 `127.0.0.1:17891`，需要内置 DNS 时向 `127.0.0.1:11053` 查询。SIGINT 和 SIGTERM 触发正常退出。Android CLI 在 `--check` 阶段拒绝 `proxy.tun` 和 `proxy.system-proxy`。APK 接入使用下文的 VpnService 共享库接口。

```yaml
route:
  - 'PROCESS-NAME,org.example.app:worker,REJECT'
  - 'PROCESS-NAME-REGEX,^org\.example\.app(:.*)?$,DIRECT'
  - 'UID,10123/110000-119999,REJECT'
  - 'MATCH,DIRECT'
```

- `PROCESS-NAME` 使用 Android Runtime 的进程名，通常为包名或带 `:worker` 等后缀的名称。自定义进程名可能与包名不同。`PROCESS-PATH` 匹配真实可执行路径，多个应用可能共用 `/system/bin/app_process64`。原生程序按可执行文件名匹配。
- `UID` 在 Linux 和 Android 上都匹配内核套接字 UID。十进制数值支持 `/` 分隔和闭区间。Android 多用户环境用完整 UID，共享 UID 的应用会命中同一条件。
- CLI 查询需要能读取本机连接表。进程名和路径还依赖目标进程的 `fd`、`cmdline` 或 `exe` 权限。普通 APK 受沙箱和 SELinux 限制，adb shell 的测试只覆盖同一 shell 用户。信息缺失时对应基础条件为假，仍可按可用 UID 或后续规则选路。示例的兜底为 `DIRECT`。

### VpnService 宿主

在上文 NDK 环境中执行以下命令。生成的 `libcalibox.so` 可由 ARM64 宿主通过 JNI 加载。C 声明见 [calibox.h](../include/calibox.h)，可运行的宿主测试见 [vpn_host.c](../tests/interop/vpn_host.c)。

```sh
cargo rustc --locked --lib --crate-type cdylib --target aarch64-linux-android -- \
  -C link-arg="$("$CC_aarch64_linux_android" --print-libgcc-file-name)"
"$ndk/llvm-strip" -o target/libcalibox.so target/aarch64-linux-android/debug/libcalibox.so
```

1. 在 APK 取得 VPN 授权后，由 `VpnService.Builder` 设置地址、路由、DNS、与 `proxy.tun.mtu` 一致的 MTU（如 1420）和非阻塞模式，调用 `establish()`。展开 [Android 示例](../examples/android.yaml) 的 `proxy.tun`，`inbound` 引用已声明入站。仅支持 `smoltcp`。保持 `auto-route: false`、`route-exclude-address: []`，省略 `proxy.system-proxy`。排除网段由宿主设置。将被截获的 DNS 地址路由进 VPN，并按需启用 `dns-hijack`。系统解析器的套接字由平台管理，宿主需确保其上游解析使用底层网络。
2. 建立停止管道，在独立线程调用 `calibox_run_v1(path, tun_fd, stop_read_fd, &host)`。每个库实例同时运行一个核心。传入 UTF-8 配置路径、原始 IP 描述符和管道读端。调用期间保持两个原始描述符有效，核心只关闭自己的副本。
3. `protect` 对收到的借用描述符调用 `VpnService.protect(fd)`，成功返回 1，失败返回 0，核心将中止该出站。`resolve_uid` 可将协议号及原始源、目标端点传给 Android 10+ 的 `ConnectivityManager.getConnectionOwnerUid`。`resolve_package` 可使用 `PackageManager.getPackagesForUid`，歧义时返回 0。`UID` 使用数值结果，`PROCESS-NAME` 使用返回的 UTF-8 包名。宿主不提供进程路径或子进程后缀。缺失归属时相应条件无法命中。
4. 回调可并发执行。JNI 层要将 Rust 工作线程附加到 JVM，并保证对象引用有效。向停止管道写一个字节，等待阻塞入口返回，再关闭原始 fd。如果提供 `release`，每次传入非空回调表都调用一次，包括启动失败。返回码和缓冲区约定见头文件。当前提供核心和 C ABI，APK 负责 JNI、VPN 授权与服务生命周期。

## 平台接入

以下 TUN 和 GNOME 系统代理配置适用于 Linux。

```yaml
proxy:
  tun:
    inbound: local-socks
    stack: mixed
    auto-route: true
    routing-mark: 2022
    route-exclude-address: [172.31.0.0/16, 'fd31::/64']
    device: calibox0
    addresses: [172.19.0.1/32, 'fd00:19::1/128']
  system-proxy:
    inbound: local-http
```

两个模块可分别省略。启用时 `inbound` 必须引用已声明的入站。TUN 把该名称写入 `Flow.inbound`，直接交给引擎，路由可用 `IN-NAME` 匹配。TUN 设备地址必须在 Fake-IP 池外。设备需要 `/dev/net/tun` 和 `CAP_NET_ADMIN`。DNS 拦截由根引擎的 `dns.dns-hijack` 统一控制。详见 [TUN](../crates/tun/README.md)。

`proxy.tun.stack` 在启动时选择协议栈。省略时使用 `smoltcp`。`GET /configs` 的 `tun.stack` 和 `tun.device` 显示启用的配置。

| `stack` | TCP | UDP |
|---|---|---|
| `smoltcp` | Rust 用户态 smoltcp | Rust 用户态拆包和组包 |
| `mixed` | Linux 内核 TCP | Rust 用户态拆包和组包 |
| `system` | Linux 内核 TCP | Linux 内核 UDP |

`system` 和 `mixed` 至少需要一个 TUN 单播地址。每个需要内核处理的地址族都要配置对应地址，并让目标路由指向该设备。仅用 IPv4 时可只配置 `172.19.0.1/32`。双栈时按示例加入 IPv6 地址，手动路由模式下需导入两个 Fake-IP 地址池。`dns.ipv6` 单独控制 DNS 解析。当前用户态实现使用 Rust，`gvisor` 作为配置值会在 `--check` 时报错。三种模式均按源、目的 IP 和端口复用 UDP 会话，可连续发送和接收异步回包。默认空闲 60 秒释放 UDP 会话。

`mtu` 默认 1500，支持 1420，IPv4 最小 576、IPv6 最小 1280。栈支持双栈分片重组和出向分片。`icmp` 默认在本地响应 Echo，因此 ping 延迟只反映本地协议栈。`max-tcp-sessions`、`max-udp-sessions` 默认分别为 8192、2048，设 0 取消对应会话限额。达到限额会记录节流告警。TCP 上限与透明重定向共享。

Linux `auto-redirect` 经 nftables 或 iptables 接管 TCP。`strict-route` 依赖 `auto-route`，对未配置地址族安装不可达路由。`exclude-interface` 可排除热点接口，`exclude-uid`、`exclude-uid-range` 接受 UID 和闭区间列表。macOS utun 和 Windows Wintun 使用 `smoltcp`，实际系统路由仍需在对应平台验证。详见 [TUN](../crates/tun/README.md)。

`proxy.tun.endpoint-independent-nat` 默认 `false`。启用后，发往 IP 地址且最终命中 `DIRECT` 的 UDP 流按来源 IP、端口和目标地址族共享一个出站套接字。映射存续期间可以接收新对端的报文，应用看到实际回包地址。每个目标仍独立选路、计量和占用一个会话，最后一个会话关闭时回收映射。Fake-IP 还原后的域名、DNS 截获和代理出站使用原有路径。上游 NAT 仍可能限制外部回包。

`auto-route` 默认 `false`，由外部管理路由。设为 `true` 时需要 iproute2。按 `addresses` 的地址族在表 2022 建立默认路由，优先级 9000 的策略将未携带指定标记的流量送进 TUN。原有本地路由和更高优先级规则先处理。启用自动路由时 `addresses` 至少包含一个地址。`route-exclude-address` 仅在自动路由下可填非空数组。每项必须是与 TUN 地址族对应的网络 CIDR，禁止重复、带主机位或使用 `/0`。例如上方配置使 `172.31.0.0/16` 继续按后续系统规则选路，`172.17.0.0/24` 由 TUN 接管。管理网络和需要从原接口回包的远端可在这里排除。

`routing-mark` 默认 2022，允许 1–2147483647。选择本机空闲的标记。DIRECT 和代理服务器连接使用此标记绕过自动路由，代理服务器换 IP 后也按套接字生效。标记只针对这些连接，其他应用访问同一 IP 仍可进入 TUN。主路由表需要有真实上行。系统解析器的套接字由系统创建，启动时从 `/etc/resolv.conf` 和 `/run/systemd/resolve/resolv.conf` 提取非回环上游，以优先级 8999 对这些地址的目标端口 53 先查主表。这也影响应用直发这些上游的 DNS。系统 DNS 切换后需重启，其他自定义上游请显式排除。

表 2022 或优先级 8999、9000 已占用会拒绝启动。安装失败按逆序回滚。正常退出清理本次规则、排除网段和路由。`SIGKILL` 或崩溃可能留下规则与排除路由，重启前用 `ip -4 rule`、`ip -6 rule` 和相应地址族的 `ip route show table 2022` 核对归属。

GNOME 系统代理接受 `http` 或 `socks5` 监听地址。正常退出时恢复原设置。强制终止进程会跳过清理。详见 [Linux](../crates/linux/README.md)。

## 全局用户

顶层 `users` 每项以唯一 `name` 标识，可附唯一 `id`（字符串或非负整数，按字符串比较）。节点用 `user: alice`、`user: {name: alice}` 或 `user: {id: 7}` 引用。独立配置继续使用协议原有字段。同一节点的单账号引用和内联认证互斥。HTTP(S)、SOCKS5、HY2、VLESS 入站的 `users` 可以混用 `{user: alice}` 和各自的内联用户。SS 和 SS2022 每节点一个账号。

- HTTP(S) 和 SOCKS5 取 `username`（默认 `name`）及 `short-password`（缺省取 `password`）。
- HY2、SS 和 SS2022 取 `password`，SS2022 仍校验算法所需的密钥长度。
- VLESS 取 `uuid`。可选 `short-id` 必须符合节点的显式允许列表。每用户 `security.config.vision-seed` 可单独设置。

`traffic-limit` 为正整数字节，省略时不限量。认证入站的 TCP 与 UDP 共用上下行合计额度，出站引用仅用于登录。TCP 可以使用最后一部分额度，UDP 按整包计量。`GET /users` 按名称返回 `id`、`name`、`upload`、`download`、`limit`、`remaining`、`active`。无限额的 `limit` 与 `remaining` 为 null。重载或进程内重启时，名称、ID、上限均相同的账号保留计量。进程退出后归零。

内核杂项配置字段 `data-dir`、`mode`、`find-process-mode`、`persist-runtime-config`、`save-test-history` 与 `updates` 位于顶层 `config:` 块下；控制器与面板配置位于独立的顶层 `api:` 块下（`listen`、`secret`、`ui`）。

## 控制器与面板（`api`）

`api.listen` 启用 HTTP/WS 控制器。非回环监听需设置非空 `api.secret`。`api.ui` 指定控制面板静态文件目录（相对配置文件所在目录解析，省略时不挂载前端）；配置后浏览器访问 `GET /ui/` 加载 `index.html` 与静态资源，支持无扩展名 SPA 路由回退，免除前端资源请求的 REST token 校验并拦截路径穿越与根目录外符号链接，而 REST/WS 接口仍受 `api.secret` 保护。示例在本机使用免认证回环地址，以下命令查询策略、临时拒绝新连接、恢复直连并清理 Fake-IP 映射。

```sh
curl -fsS http://127.0.0.1:19090/proxies/default
curl -fsS -X PUT -H 'Content-Type: application/json' -d '{"name":"REJECT"}' http://127.0.0.1:19090/proxies/default
curl -fsS -X PUT -H 'Content-Type: application/json' -d '{"name":"DIRECT"}' http://127.0.0.1:19090/proxies/default
curl -fsS -X POST http://127.0.0.1:19090/cache/fakeip/flush
```

`/version`、`/configs`、`/proxies`、`/rules`、`/connections` 和 `/traffic` 提供查询。`DELETE /connections/{id}` 取消单个 TCP 或 UDP 转发任务，未知 ID 返回 404。`DELETE /connections` 取消当前全部任务。任务退出时归并字节数。

`PATCH /configs` 接收 `mode`、`find-process-mode` 和 `sniffing` 的任意非空组合。所有字段通过校验后一次生效，未知字段或非法值返回 400。只影响新建会话；默认不持久化（重载或重启后恢复 YAML 配置），开启 `config.persist-runtime-config: true` 后持久化到 `data-dir/config.db`。

- `GET /proxies/{name}/delay`、`GET /group/{name}/delay` 默认仅在内存中保留最近 10 次测速历史；开启 `config.save-test-history: true` 后持久化到 `data-dir/history.db`。

- `GET /configs` 返回布尔值 `sniffing`，初始值取自 `sniffer.enable`。可用 `PATCH /configs` 传入 `{"sniffing":true}` 开启，传入 `{"sniffing":false}` 关闭。
- `rule`（默认）按 `route` 首次命中选路。`direct` 选 DIRECT。`global` 选 GLOBAL。未声明同名组或节点时，自动按配置顺序加入可见组、全部节点、DIRECT 和 REJECT。
- `always` 尝试为每条连接获取进程信息，启用控制器时默认使用。`strict` 仅按规则需求查询，关闭控制器时默认使用。权限不足时进程字段可能为空。

`PUT /configs` 传空对象或启动文件的 `path` 时重读磁盘，也接受 `{"payload":"<完整 YAML>"}` 临时替换。`POST /restart` 在进程内重新读取启动文件并重建服务。绑定失败时回滚。成功后旧连接与订阅关闭。修改路由标记需重新启动进程。

`updates` 位于 `config.updates` 下，每个条目要求 `url` 和 `sha256`，仅允许 HTTPS 或回环 HTTP，禁止重定向。启动后更新源固定。`POST /upgrade` 替换 CLI 可执行文件，下次启动加载。`POST /upgrade/geo` 成对替换启动数据目录中的 GeoIP 与 GeoSite，随后重载配置生效。`POST /upgrade/ui` 将 ZIP 解包并替换 `api.ui`（未配置时回落 `data-dir/ui`）目录。详见 [Web API](../crates/webapi/README.md)。


### 流量口径

`GET /connections` 的 `connections` 列出活跃 TCP 连接和 UDP 会话，`metadata.network` 区分两者。`chains` 首项为实际出站，随后从内到外列出策略组。`rule` 与 `rulePayload` 记录创建会话时命中的规则。`inbounds`、`outbounds` 按名称汇总 `upload` 和 `download`，包含已结束会话。`uploadTotal`、`downloadTotal` 是当前运行配置实例的总字节数。连接关闭或会话回收时移除明细，重启清零。切换策略组只影响新会话。

按成功交给出站的应用负载和从出站读回的应用负载计量。TCP 部分写按实际写入计，失败发送计零。排除握手、加密和封装开销。内置 DNS 监听和劫持在出站统计前处理，正常转发的 DNS 报文照常计量。`/traffic` 返回最近一次约一秒采样窗口的上下行字节增量，订阅者共享样本。
