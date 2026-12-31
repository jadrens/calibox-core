# calibox-hy2

Rust 2024 的 Hysteria 2 入站和出站。传输层使用 Quinn、rustls 和 h3，依赖同级的 calibox-transport。已在 Linux 验证，网络接口只依赖 Tokio 和标准库，便于后续适配 Windows。

## 接入 v1

```rust
pub async fn serve(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> anyhow::Result<()>

impl Outbound {
    pub fn new(config: Proxy) -> anyhow::Result<Self>
}
```

主程序从各节点的 JSON 对象中提取 `type`、`name` 和入站的 `listen`，用 `serde_json::from_value` 将其余字段转为 `Inbound` 或 `Proxy`。在 Tokio 运行时中执行 `serve`，每个出站构造一次 `Outbound` 并以 `Arc<dyn Handler>` 复用。首次请求建立连接，已关闭的连接在下一次请求时重建。

入站把节点名、QUIC 对端地址及目标传给 `Handler`。目标域名原样传递，IPv6 在 `Flow.host` 中不带方括号。根路由负责 Fake-IP 还原、规则匹配和出站选择。适配器只解析代理服务器地址。TCP 连接失败返回协议错误，UDP 处理失败丢弃该报文，均无直连回退。出站的 `connect` 和 `associate` 返回错误给调用方。

## 原生配置

入站示例

```json
{
  "users": [{"auth": "<由调用方填入>"}],
  "tls": {
    "certs": [
      {
        "cert-file": "/etc/calibox-core/fullchain.pem",
        "key-file": "/etc/calibox-core/key.pem"
      }
    ]
  },
  "allow-udp": true
}
```

出站示例

```json
{
  "server": "192.0.2.10",
  "port": 443,
  "tls": {"server-name": "proxy.example.org"},
  "password": "<由调用方填入>",
  "allow-udp": true
}
```

| 字段 | 类型 | 含义 |
| --- | --- | --- |
| 入站 `users` | 非空对象数组，必填 | 每项为 `{"auth": "<由调用方填入>"}`，同一入站内的认证值不得重复 |
| 出站 `password` | 字符串，必填 | 单个认证值。长度 1–4096 字节，须可用作 HTTP 头且无首尾空白。占位符由调用方替换。 |
| 两端 `allow-udp` | 布尔，默认 true | 两端开启且 QUIC 支持 DATAGRAM 时可用 |
| 入站 `tls.certs` | 非空对象数组，必填 | 每项支持 `cert-file`/`key-file` 或内联 `cert`/`key`，并可选 `server-names` 覆盖自动解析的证书 DNS SAN/CN；支持多证书按 SNI 选择 |
| 入站 `tls.alpn` | 字符串数组，可选 | 自定义服务端 ALPN 协议列表，默认 `["h3"]`；设置时列表与各元素均不得为空 |
| 入站 `tls.client-ca-file`、`tls.client-ca` | 路径 / PEM 字符串数组，可选 | 启用 mTLS 客户端证书校验的 CA 证书来源（PEM 文件或内联 PEM 行），两者互斥 |
| 出站 `server` | 字符串，必填 | 代理域名或无方括号 IP |
| 出站 `port` | u16，必填 | 代理 UDP 端口，1–65535 |
| 出站 `tls.server-name` | 字符串，默认等于 server | TLS 校验名称 |
| 出站 `tls.ca-file`、`tls.ca` | 路径 / PEM 字符串数组，可选，两者互斥 | PEM 信任证书集合，设置时替换内置 webpki-roots，适合私有 CA 或自签证书 |
| 出站 `tls.alpn` | 字符串数组，可选 | 自定义客户端 ALPN 协议列表，默认 `["h3"]`；设置时列表与各元素均不得为空 |
| 出站 `tls.client-cert-file`、`tls.client-key-file`、`tls.client-cert`、`tls.client-key` | 路径 / PEM 字符串数组，可选 | 出站 mTLS 客户端证书与私钥；不启用时四项均不填，启用时证书（file/内联二选一）与私钥（file/内联二选一）必须成对提供 |
| 出站 `tls.ech-config` | 字符串，可选 | Base64 编码的 TLS ECHConfigList（允许包含空白字符）；启用时自动关闭 Chrome Parrot 以避免 GREASE ECH 与真实 ECH 冲突 |
| 出站 `tls.disable-cert-verify` | 布尔，默认 false | 为 true 时不校验证书链和域名，仍校验握手签名。不能与 `ca-file`、`ca` 同时设置，构造时输出一条警告 |
| 出站 `tls.pin-sha256` | 字符串，可选 | 叶证书 DER 的 SHA-256，64 位十六进制，可带冒号。在原有校验之外附加，与 `disable-cert-verify` 同用时只认指纹 |
| 两端 `security` | 对象，可选（默认 `{"type": "none"}`） | 通过 `type` 从结构上统一混淆与伪装：`none`（无额外处理）、`obfs`（两端可用，`config` 为 `{"type": "salamander", "password": "<由调用方填入>", "header": "srtp", "max-packet-size": 1452}`，口令 4–4096 字节，`header` 可选 `srtp`、`wechat`、`dtls`、`utp`、`wireguard`，也可用 `{"type": "header", "header": "srtp"}` 只加包头，`max-packet-size` 可选，至少为 1200 加混淆增加的长度，限制加密后 UDP 负载并收敛 QUIC MTU 上限）或 `masque`（仅入站，`config` 省略时默认 `404`） |
| 出站 `ext.hop-ports` | 字符串，可选 | 跳跃端口集合，如 `20000-20100,443`。设置后只向集合内端口发包，`port` 仍必填，作为 QUIC 逻辑对端端口 |
| 出站 `ext.hop-interval` | 秒，默认 30 | 换端口间隔，至少 5，要求同时设置 `hop-ports` |
| 入站 `ext.hop-ports` | 字符串，可选 | 在 `listen` 的地址上额外监听这些 UDP 端口，最多 256 个 |

## 入站和 QUIC 参数

入站仅支持非空 `users` 数组，每项填写 `auth`，认证值必须唯一。`udp-idle-timeout` 控制入站 UDP 会话，0 或省略使用 60 秒，显式值为 2–600 秒。出站复用 QUIC 连接，UDP 支持 Fullcone：出站通过 `Datagram::reply_peer()` 保留服务端回包中的真实来源地址（按地址族校验，域名目标返回 `None` 以保留 Fake-IP 映射）；同一本地端点（入站名、账号、来源地址相同）发往数字 IP 目标的流共用一个 HY2 `session`，在服务端保持同一外部映射，第三方来包交给同族最小目标的流；域名目标，以及同一端点到同一目标的重复流，各用独立会话。入站按 HY2 `session` 复用 `Handler::udp_endpoint` 共享 Fullcone 套接字，支持同会话向多目标发包并回传第三方来包。直拨时通过 `calibox_transport::net::resolve_host` 使用当前引擎注入的独立解析器（优先 `dns.proxy-ns`，未设时使用 `dns.ns`，两者都未设时使用系统解析器），避免 TUN 模式下 DNS 回环。

入站必须通过 `tls.certs` 提供一组或多组证书与私钥（不支持顶层 `cert`、`key`）。`cert-file` 和 `key-file` 指向 PEM 文件，`cert` 和 `key` 各自接受 PEM 文本行数组，每项材料只选一种来源。配置多组证书时支持按客户端 SNI 自动选择证书：可显式填写 `server-names`（支持精确域名和单层通配符如 `*.example.org`），省略时自动从叶证书提取 DNS SAN（无 DNS SAN 时回退读取 Subject CN）；匹配优先级为精确域名 > 单层通配符 > 默认回落第一组证书，同一入站内各证书绑定的域名模式不能重复。

## 伪装（`security.type: masque`）

入站通过 `security.type: masque` 应答未认证的 HTTP/3 请求（与 `security.type: obfs` 通过 `security.type` 互斥）；未设置 `security` 或设 `security.type: none` 时未认证请求默认返回 404。`security.config.type` 可选 `404`、`string`、`file` 或 `proxy`（省略 `config` 时默认 `404`）。`string` 需要 `content`，可设置 `headers` 和 `status-code`（200–599，保留认证成功码 233）。

`file` 将静态目录提供给未认证请求（支持 `GET`/`HEAD`、目录默认 `index.html`、常见扩展名 `Content-Type`，并阻止 `..`、编码穿越及越界软链接）。

```json
{"security": {"type": "masque", "config": {"type": "file", "dir": "/var/www/site"}}}
```

`proxy` 把请求反向代理到 HTTP/1.1 源站，例如现网的 nginx。

```json
{"security": {"type": "masque", "config": {"type": "proxy", "url": "http://127.0.0.1:1444"}}}
```

| `proxy` 子项 | 取值和作用 |
| --- | --- |
| `url` | 必填。`http://`、`https://`，或 Unix 套接字 `unix:/run/site.sock`（也可直接写绝对路径）。可带路径前缀，不接受查询串和用户信息 |
| `rewrite-host` | 默认 false，源站收到客户端原始 Host。true 时改为 `url` 的主机 |
| `x-forwarded` | 默认 false。true 时写入 `X-Forwarded-For`、`X-Forwarded-Proto: https` 和 `X-Forwarded-Host` |
| `disable-cert-verify` | 默认 false，仅 `https://` 可用，true 时不校验源站证书 |

行为与 Go `httputil.ReverseProxy` 的 Rewrite 模式一致。客户端自带的 `Forwarded` 和 `X-Forwarded-*` 一律丢弃，逐跳头不转发（携带 `Upgrade` 头的请求按 RFC 9114 §4.2 以 `H3_MESSAGE_ERROR` 拒绝），请求体和响应体流式转发。源站不可达返回 502。普通 HTTP/1.1 源站连接按池复用（空闲保留 30 秒，最多 16 条）。同一 QUIC 连接最多并行 32 个伪装请求。未认证连接 10 秒内没有在途请求即关闭。响应头已发出后源站出错会重置该流。

## 0-RTT

两端的 `ext.send-earlydata` 默认关闭，开启时客户端不使用 Chrome Parrot。客户端持有上次连接的会话票据时，认证请求、TCP 请求帧和随后写入的业务数据都随 ClientHello 发出，`connect` 不等服务器应答就返回，目标不可达改在首次读取时报错。入站开启后在握手完成前就处理这些早期数据（0.5-RTT）；`auth::server` 会在 `send-earlydata` 开启时先按 QUIC 变长整数预读首个帧类型，若并发乱序到达的 `0x401` TCP 请求流早于 `POST /auth`（流 0），则连同已读前缀一并暂存（每连接最多 64 条），待认证通过后统一交给服务端转发，未认证即关闭或超时则丢弃，不送入 `h3` 也不向目标建连。没有票据或握手已确认的连接走原有流程，`connect` 等到 TCP 应答。UDP 始终等认证完成；入站通过独立的连接级下行发送任务写回 `reply_rx`（会话采用非阻塞 `try_send`），避免拥塞或 Brutal 限速导致主循环的 `accept_bi` 和上行收包阻塞；UDP 分片重组表在满 64 项时淘汰最旧未完成条目，多端口跳跃 `hop::Listener` 路由表按 LRU 与 180 秒空闲过期维护 16384 项，不再整表清空。

服务器拒绝早期数据时（重启、票据过期），它没有收到其中任何内容。客户端在完整握手后重新认证，把每条早期流已写入的数据在新流上重发一次，上限 64 KiB（含请求帧）。超过上限的流返回错误，不重发也不丢弃后静默继续。认证失败时连接关闭，早期流读写报错。

服务端 TLS 使用 rustls 默认的无状态 `Ticketer`，在进程内存中轮转密钥并跨重连复用票据，**不**在服务端维护单次票据防重放状态表（安全基线与 Xray 一致；开启 0-RTT 时早期数据无前向保密和重放防护，进程重启后票据失效）。

| `quic` 子项 | 取值和作用 |
| --- | --- |
| `congestion` | 默认 `bbr`，也可选 `cubic`、`reno`、`brutal` 和 `force-brutal` |
| `brutal` | 仅两种 Brutal 模式接受；子字段 `up`、`down` 分别为发送速率和接收通告（每项至少 65536 B/s），`disable-loss-compensation` 默认 `false`，设为 `true` 固定发包目标。详见[带宽协商](../../docs/configuration.md#hy2-brutal) |
| `bbr-profile` | 要求 `congestion: bbr`（含省略时默认），默认 `standard`，另可选 `aggressive` 和 `conservative` |
| `init-stream-receive-window`、`max-stream-receive-window` | 单流接收窗口，非零值至少 16384 字节，初始值不得大于最大值。握手通告初始值，握手后改用最大值，只设一项时两者相同 |
| `init-connection-receive-window`、`max-connection-receive-window` | 连接接收窗口，规则同上 |
| `max-idle-timeout`、`keep-alive-period` | 非零时分别为 4–120 秒、2–60 秒，客户端保活默认 10 秒 |
| `max-incoming-streams` | 非零时允许 8 至 2³⁰ 条双向流 |
| `cwnd` | 非零时指定初始拥塞窗口（单位：包，范围 4–20000，按 `udp-mtu` 或 1200 字节折算），不可与 `brutal`/`force-brutal` 同时使用 |
| `udp-mtu` | 非零时指定 QUIC 初始及路径探测上限 MTU（范围 1200–1452；启用 Salamander 时上限为 `min(security.config.max-packet-size, 1452) - 8`），优先级高于 Chrome Parrot 默认初始包长 |
| `disable-path-mtu-discovery`、`disable-gso` | 分别关闭路径 MTU 探测和分段卸载 |
| `disable-chrome-parrot` | 客户端默认 `false`，`true`、开启 `send-earlydata` 或配置 `ech-config` 时使用普通 QUIC。入站不接受显式 `false` |

本模块固定使用 Rust 的 xray-quinn、xray-h3 与 shaped-rustls 分支。[源码授权](THIRD-PARTY.md)覆盖本地适配的 BBR 和 ClientHello。Chrome Parrot 对 TLS 1.3 ClientHello、QUIC 参数、Initial 分片与填充生效。客户端启用时握手固定通告单流 6 MiB、连接 15 MiB、最大空闲 30 秒、双向流 100、单向流 103、Initial 1250 字节。配置的窗口和 `max-incoming-streams` 在握手完成后生效，可与 Chrome Parrot 并存。已通告的额度不能收回，所以小于 6 MiB 的单流窗口要等该流读完初始额度后才起作用。`max-idle-timeout` 属于握手指纹，启用 Chrome Parrot 时固定为 30 秒，配置了其他值或 `keep-alive-period >= 30` 会在构造时输出警告。TLS 扩展由 Rust 随机洗牌，未逐字节复现同一随机种子的 Go 输出。

## 拥塞控制

两端 `standard` 使用该 Quinn 分支内置 BBR，分支修正了采样和 pacing。其余两档按 QUIC ACK、丢包和 RTT 事件驱动 Rust 状态机，连接建立时直接安装。`aggressive` 启动速率增益 3、启动窗口增益 2.25、稳定窗口增益 2.5，启动期采用 4 轮判据和 ACK 聚合，丢包倍率 2。底层定时由 Quinn 调度。

## 混淆和端口跳跃

Salamander 与官方实现一致，每个 UDP 包为 8 字节随机盐加上载荷与 BLAKE2b-256(口令 ‖ 盐) 的异或。BLAKE2b 在本模块内实现，用 Python hashlib 的结果作测试向量。开启后关闭分段卸载，路径 MTU 探测上限减 8 字节。开启混淆的端口不再像 HTTP/3，伪装对未持有口令的探测无效。

端口跳跃时客户端每隔 `hop-interval` 换一个集合内的随机目标端口（相邻两次不重复），同时通过 `calibox_transport::net::udp_socket` 分配新的本地临时 UDP 套接字（保持 Linux fwmark / Android VPN 保护），旧套接字短时排空在途回包后平滑关闭，QUIC 连接不中断。服务端可用 `hop-ports` 自行监听这些端口，按各客户端最近来包的端口回包，也可以不设该项而用 DNAT 把端口段转到 `listen`。超过 256 个端口请用 DNAT。

## 尚未实现

- 0-RTT 票据跨进程持久化，以及握手已确认连接上的 TCP fast open。
- finalmask 的其他伪装。

未知字段由 `--check` 拒绝。认证请求和应答带 `Hysteria-Padding`，TCP 请求和应答带随机填充，长度范围与 reference 相同。回环测试在 `tests/loopback.rs` 和 `tests/protocol.rs`，协议测试见[调试日志](../../docs/debug-log.md)。
