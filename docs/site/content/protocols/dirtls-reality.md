---
title: "DirTLS 与 REALITY 协议实现"
sidebar_position: 3
---

# calibox-dirtls

VLESS 入站和出站统一通过 `transport` 配置传输与安全模式：`transport.type` 支持 `dirtls-reality-vision`、`reality-vision`、`tls`、`ws`、`wss`、`xhttp`、`adtp-udp`、`adtp-ftcp-mimic`、`adtp-ftcp-tun` 与 `tcp`（省略 `transport` 时默认 `tcp`），对应参数集中在 `transport.config` 下，完整层级见配置说明。

```yaml
type: vless
transport:
  type: dirtls-reality-vision
  config:
    # 入出站各自的 REALITY/DirTLS 字段集中在 transport.config
    vision-seed:
      packets: 2
      scheme: ['0=128-256', 'stop=2']
```

## 传输与安全模式配置

| 字段 | 作用域 | 说明 |
| --- | --- | --- |
| `transport.type` | 入站 / 出站 | `dirtls-reality-vision`（REALITY + DirTLS 拼接 + Vision）、`reality-vision`（标准 REALITY + Vision）、`tls`（标准 TLS 1.2/1.3）、`ws`（WebSocket）、`wss`（TLS + WebSocket）、`xhttp`（Xray XHTTP）、`adtp-udp` / `adtp-ftcp-mimic` / `adtp-ftcp-tun`（ADTP 抗丢包多流复用传输）或 `tcp`（裸 TCP，默认） |
| `transport.config` | 入站 / 出站 | 随 `transport.type` 变化；`tcp` 模式下须省略或为空 |
| `encryption` / `decryption` | 出站 / 入站 | Xray v26 VLESS 后量子加密字符串 `mlkem768x25519plus.<native|xorpub|random>...` 或 `none`，支持全部传输模式 |

### 标准 TLS / WebSocket（`tls` / `ws` / `wss` / `tcp`）

- **标准 TLS（`transport.type: tls`）**：
  - **入站 `transport.config`（必填）**：
    - `certs`（必填非空数组）：每项通过 `cert` / `cert-file` 与 `key` / `key-file` 提供 PEM 证书链与私钥，可选 `server-names` 覆盖 SNI 匹配规则；省略 `server-names` 时自动提取叶证书 DNS SAN（无 DNS SAN 时回落到 CN）。按精确域名 > 单级通配符 `*.example` > 首个默认证书匹配，跨证书禁止重复域名。
    - `alpn`（可选非空字符串数组，元素非空）：配置服务端协商 ALPN。
    - `client-ca` / `client-ca-file`（可选，二选一互斥）：启用 mTLS 客户端证书校验（`WebPkiClientVerifier`）。
  - **出站 `transport.config`（可省略）**：
    - `server-name`（可选）：TLS SNI 与证书校验主机名，默认使用出站 `server`。
    - `ca` / `ca-file`（可选，互斥）与 `disable-cert-verify`（默认 `false`，与 `ca`/`ca-file` 互斥）。
    - `alpn`（可选非空字符串数组，元素非空）。
    - `client-cert` / `client-cert-file` 与 `client-key` / `client-key-file`（可选，证书与私钥须成对提供且各来源互斥）：mTLS 客户端身份。
    - `ech-config`（可选）：Base64 编码的 RFC 9460 `ECHConfigList`（自动忽略 ASCII 空白），使用 `aws-lc-rs` HPKE 套件启用标准 TLS 1.3 ECH。
- **WebSocket（`transport.type: ws` / `wss`）**：
  - `transport.config.path`（默认 `"/"`，必须以 `/` 开头；入站校验请求路径匹配，忽略 `?query`）
  - `transport.config.headers`（自定义 HTTP 请求头，校验合法 Header 名与值；入站核对 `Host` 与其他请求头）
  - `transport.config.max-early-data`（范围 `1..=65536`）与 `transport.config.early-data-header-name`（默认 `Sec-WebSocket-Protocol`）
  - `transport.type: wss` 时在 `transport.config.tls` 内填写入站/出站标准 TLS 参数（入站必填 `tls`，出站可省略）。
- **模式互斥限制**：`tls` / `ws` / `wss` / `tcp` 模式下禁止设置 `transport.config.flow`、用户级 `transconf-override` / `flow` 以及顶层 `flow`；各传输模式的 `transport.config` 严格隔离，禁止写入 `security`、顶层 `tls` 或跨模式字段。

### XHTTP（`transport.type: xhttp`）

与 Xray-core `xhttp`（splithttp）传输互通，`transport.config` 字段与 Xray `xhttpSettings` 一一对应（camelCase 改为 kebab-case，默认值与校验规则相同）：

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `host` / `path` | 空 / `/` | 请求 Host 与路径前缀；入站不匹配返回 404 |
| `mode` | `auto` | `auto` / `packet-up` / `stream-up` / `stream-one`；出站 `auto` 等同 `packet-up`，入站 `auto` 接受全部模式 |
| `headers` | 空 | 附加 HTTP 头（出站请求 / 入站响应） |
| `x-padding-bytes` | `100-1000` | 填充长度范围（整数或 `"a-b"`） |
| `x-padding-obfs-mode`、`x-padding-key`、`x-padding-header`、`x-padding-placement`、`x-padding-method` | `false`、`x_padding`、`X-Padding`、`queryInHeader`、`repeat-x` | 填充位置（`queryInHeader` / `query` / `header` / `cookie`）与生成方式（`repeat-x` / `tokenish`），后四项仅在 obfs 模式生效 |
| `uplink-http-method` | `POST` | 上行方法；`GET` 仅限 `packet-up` |
| `session-id-placement` / `session-id-key`、`seq-placement` / `seq-key` | `path` | 会话 ID 与序号位置：`path` / `query` / `header` / `cookie`。放在 `cookie` 的键名（含 `uplink-data-key`、`x-padding-key`）必须是 HTTP token 且不含 `&` `%` `+` |
| `session-id-table` / `session-id-length` | 空 | 自定义会话 ID 字符表与长度范围 |
| `uplink-data-placement` / `uplink-data-key` / `uplink-chunk-size` | `auto`（body） | `packet-up` 上行数据位置：`auto` / `body` / `header` / `cookie` |
| `no-grpc-header` / `no-sse-header` | `false` | 关闭 `Content-Type: application/grpc` / `text/event-stream` 伪装头 |
| `sc-max-each-post-bytes` | `1000000` | `packet-up` 单次上行字节上限。上行数据放在 `header` / `cookie` 时自动压到 `(server-max-header-bytes − 1024 − x-padding-bytes 上限) × 3/4`（默认 4626），保证请求头不超限 |
| `sc-min-posts-interval-ms` | `30` | `packet-up` 上行最小间隔 |
| `sc-max-buffered-posts` | `30` | 入站乱序包缓存上限 |
| `sc-stream-up-server-secs` | `20-80` | 入站 `stream-up` 响应填充间隔 |
| `server-max-header-bytes` | `8192` | 入站请求头上限 |
| `xmux` | 见下 | `max-concurrency`、`max-connections`、`c-max-reuse-times`、`h-max-request-times`（默认 `600-900`）、`h-max-reusable-secs`（默认 `1800-3000`）、`h-keep-alive-period`；`max-connections` 与 `max-concurrency` 互斥 |
| `h2-params` | 空 | HTTP/2 参数（`max-concurrent-streams`、`max-read-frame-size`、`ping-timeout` 等） |
| `download-settings` | 空 | 仅出站：`{ server, port, config }`，下行 GET 走另一组 XHTTP/TLS 配置 |
| `tls` | 空 | 标准 TLS 参数块（同 `wss`），入站与出站均可省略 |

- HTTP 版本选择同 Xray：无 `tls` 用 HTTP/1.1，`tls.alpn` 仅 `http/1.1` 用 HTTP/1.1，其余 TLS 用 HTTP/2；入站同时接受 HTTP/1.1 与 h2c/h2。
- 可与 VLESS PQ `encryption` / `decryption` 及 XUDP 组合；禁止 `flow`。
- 暂不支持：HTTP/3（`alpn: [h3]` 报错）、REALITY 承载、入站 `download-settings`。

### ADTP 多流抗丢包传输（`adtp-udp` / `adtp-ftcp-mimic` / `adtp-ftcp-tun`）

- **三种传输类型**：
  - `adtp-udp`：标准 UDP 封装，跨平台免特权，仅监听/连接 UDP 端口。
  - `adtp-ftcp-mimic`：Linux 内置 eBPF `TCX`/`XDP`（5.10–6.5 自动回退 `tc clsact`）零拷贝 20B Fake-TCP 封装（需 `root` 或 `CAP_BPF + CAP_NET_ADMIN`）。支持可选 `ebpf-iface`（默认按路由自动探测，显式指定时绑定 `SO_BINDTODEVICE`）与 `ebpf-object`（默认 `built-in` 使用内嵌 `adtp_mimic.o`，或指定相对配置文件解析的自定义 `.o` 路径）。
  - `adtp-ftcp-tun`：Linux 内置点对点 `/30` `tun-rs` 虚拟网卡 + 纯 Rust `NETLINK_NETFILTER` `nf_tables` 状态 NAT Fake-TCP 封装（需 `root` 或 `CAP_NET_ADMIN`）。支持可选 `tun-name` 与 `tun-ip`（CIDR `'IP/xx'` 如 `'100.127.250.1/30'`，禁止 `0.0.0.0` 及网络/广播地址；斜杠前主机 IP 赋给内核 TUN 网卡，相邻主机 IP 由 ADTP 用户态 Fake-TCP 栈使用；省略自动分配 `100.127.x.1/30`）。
- **域名动态解析与 XUDP 承载**：出站 `server` 为域名时自动调用引擎 `dns.proxy-ns` 解析，按 30 秒 TTL 缓存 `ClientPool` 并在连接异常时立即重解析；VLESS 的 TCP 与 XUDP（`source` 或 `multi-session`）流量统一复用在 ADTP 多路复用流上转发，支持 0-RTT 首包与全局 `perf` 单节点字段级覆盖（详见 ADTP 规范）。ADTP 出站自身不支持 `dialer-proxy`。

## 配置（`dirtls-reality-vision`）

直拨 VLESS 节点时，引擎用 `dns.proxy-ns` 解析 `server` 域名，IP 地址跳过解析。普通 TCP、Linux TCP splice、XUDP 新建隧道及升级失败后的重拨都使用当前引擎的解析器。复用已有 TCP 连接时无需重新解析。配置 `dialer-proxy` 时，上游接收原始 `server` 和 `port`。独立使用本库时可通过 `Outbound::with_resolver` 注入解析器，省略时直拨使用系统解析。

- `transport.type: dirtls-reality-vision` 下的 REALITY / DirTLS / Vision 专属参数全部收口在 `transport.config` 中（节点顶层只保留 `listen`/`server`/`port`/`enable-tfo`/`users`/`uuid`/`enable-udp`/`encryption`/`decryption`/`xudp-reuse-mode`/`xudp-max-sessions`）。两端都需要 `transport.config.splice-secret` 与伪装域名。出站配置单个 `transport.config.server-name`；入站使用 `transport.config.server-name` 或非空 `transport.config.server-names` 数组（二选一互斥，逐项校验并规范化为小写、去除末尾根点）。ECH 拼接、原地升级和普通 REALITY 握手都按大小写无关且忽略末尾根点的域名集合匹配 SNI；普通 REALITY 握手的证书与回落分流使用实际命中的域名（不限于首项），SNI 不在集合内的连接走透明回落。`enable-udp` 默认开启。节点密钥和用户身份由部署者单独配置。
- 出站在节点顶层配置 `server`、`port`、`uuid`，在 `transport.config` 下配置 `public-key`、`server-name`、`splice-secret` 及可选 `short-id`、`flow`。可选 `transport.config.mldsa65-verify`（无填充 Base64URL 编码的 1952 字节 ML-DSA-65 公钥，用于校验服务端 REALITY 证书扩展）。`encryption` 默认 `none`，支持 Xray v26 的 VLESS 后量子加密字符串 `mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>[.<padding>...].<公钥...>`（Base64 RawURL 编码的 32 字节 X25519 公钥或 1184 字节 ML-KEM-768 封装密钥，支持多密钥级联）。`transport.config.flow` 默认 `xtls-rprx-vision-udp443`，显式选择 `xtls-rprx-vision` 会拒绝 UDP/443。
- 入站在节点顶层配置 `listen` 与非空 `users` 数组，在 `transport.config` 下配置 `private-key`、`target`（`host:port`、本地端口或 Unix 套接字路径）与 `splice-secret`。`transport.config` 还支持 `flow`、`mldsa65-seed`（无填充 Base64URL 编码的 32 字节 ML-DSA-65 种子，不得与 `private-key` 相同）与 `ver-limit`（`{ enable, min, max }`，其中 `enable` 默认 `true`；`min`/`max` 为 1–3 段十进制数字如 `1.8.0` 或 `26.3.27`，每段 `0–255` 且校验 `min <= max`；仅 `enable: true` 时在握手期拦截）。`users[]` 每项需要 `uuid`，可在 `users[].transconf-override` 中覆盖 `flow` 与 `vision-seed`（整体覆盖节点默认值）。入站 `transport.config.flow` 允许 `xtls-rprx-vision`，`decryption` 默认 `none`，支持 `mlkem768x25519plus.<native|xorpub|random>.<Ns|from-tos>[.<padding>...].<私钥...>`（Base64 RawURL 编码的 32 字节 X25519 私钥或 64 字节 FIPS 203 ML-KEM-768 seed）。启用 `encryption`/`decryption` 时自动绕过 dirtls 原始拼接与 Linux 内核直通 `splice(2)`，在 REALITY 传输层之上完成加密握手后再进行 VLESS/Vision/XUDP 转发；当内层为 TLS 1.3 时 Vision 仍正常发射并接收 `CommandPaddingDirect (0x02)`，但仅穿透 `EncryptedStream` 的 AEAD 记录封装（`random` 模式继续保留头部 `XorHalf` 混淆），保持外层 REALITY 加密不断开，与 Xray v26 的 `UnwrapRawConn` 语义一致。
- `transport.config.mldsa65-seed` / `mldsa65-verify` 与 `transport.config.ver-limit` 只作用于普通 REALITY 握手（含原地升级失败后重拨的 REALITY 连接，以及启用 `encryption`/`decryption` 时的全部连接）。ECH 拼接与原地升级由 `splice-secret` 认证，不携带 REALITY 版本号，也不签发或校验 ML-DSA-65 扩展，与 Xray-core `ech_in_place_tls13.go` 一致。版本不在范围内的 REALITY 连接按未授权流量透明回落。本项目出站固定上报版本 `1.8.0`。
- 入站支持未授权流量透明回落：任何未通过 dirtls 拼接与 REALITY 认证的连接（含非 TLS 明文探测、SNI 不匹配、shortId/身份校验失败、重放等）均保留已读首包字节并原样透明转发到 `transport.config.target`（或 `transport.config.fallbacks` 中按 `name` 精确匹配的项）。`read_initial` 支持跨多条 TLS 握手记录分片的 `ClientHello`（上限 16384 字节）重组用于身份与 SNI 校验，同时完整保留未修改的原始分片线缆字节供透明回落使用。
- 入站 `transport.config` 可选 `xver`（`0` 关闭、`1` PROXY protocol v1、`2` PROXY protocol v2，默认 `0`），同时作用于未授权流量回落和 REALITY 认证通过后向 `target` 借证书模板时的建连。REALITY 模板采集采用干净的纯 X25519 TLS 1.3 `probe_client_hello` 按命中 SNI 惰性探测并缓存 300 秒（避免每条连接重拨 `target` 与 HRR）；会采集全部初始加密握手记录（最多 4 条分片或单条合包），若 `target` 返回 HRR 或不可达则短暂负缓存 30 秒并回落默认填充模式，不阻断合法 REALITY 握手。
- 入站 `transport.config` 可选 `fallbacks` 数组，每项支持 `name`（SNI）、`alpn`、`path`（须以 `/` 开头）、`dest`（`host:port`、本地端口或 Unix 套接字路径）、`xver`（`0`/`1`/`2`，默认 `0`）以及单条回落的令牌桶限速 `rxcap`（上行）与 `txcap`（下行，均支持 `after` 累计字节阈值、`rate` 与 `burst-rate`，支持 `bps`/`kbps`/`Mbps`/`Gbps`/`Tbps`/`kibps`/`mibps`/`gibps`/`tibps` 与 `B`/`KB`/`KiB`/`MB`/`MiB`/`GB`/`GiB`/`TB`/`TiB`，速率可带可不带 `/s` 或填纯数字字节）；省略 `name`/`alpn`/`path` 时作为兜底回落规则，覆盖按 SNI 分流的 TLS 回落及 REALITY 握手后非合法 VLESS 首包的回落。
- 入站 `transport.config` 可填 `short-id` 或 `short-ids`。每个 ID 为偶数个十六进制字符，上限 16。REALITY 的 `transport.config.max-time-diff` 以毫秒计，默认 60000，时间戳精度为秒。
- `transport.config.vision-seed` 可省略，仅适用于 `dirtls-reality-vision`。`packets` 上限 64，`regular-min`、`regular-max`、`long-min`、`long-max` 上限 2048 字节，`delay-min-ms`、`delay-max-ms` 和 `interval-ms` 上限 100 毫秒。`scheme` 支持从零开始的包索引、固定长度或长度区间及 `stop`。禁止将 `vision-seed` 直接放在节点或用户顶层。
- 出站 `transport.config` 可填 `enable-x25519mlkem768`（布尔，默认 `true`）：REALITY ClientHello 先发 X25519MLKEM768 再发 X25519，REALITY 认证使用普通 X25519。仅在对端早于该密钥交换的 REALITY 版本时设为 `false`。
- 出站 `transport.config` 可填 `client-fingerprint`：仅支持 `chrome`（Chrome 155），省略时默认使用 `chrome`。该选项控制回落时新建的 REALITY ClientHello，拼接和原地升级使用应用的 ClientHello。
- 出站可填 `xudp-reuse-mode`：`source`（默认）或 `multi-session`。开启 `multi-session` 时可填 `xudp-max-sessions`（`1..=65535`，默认 `16`）限定单条底层 VLESS Mux 隧道复用的最大并发会话数；`source` 模式下不允许设置 `xudp-max-sessions`。
- 入站与出站分别设置 `enable-tfo`，默认关闭。Linux、Android 可启用，内核需要支持对应方向。启用时监听套接字设置 `TCP_FASTOPEN`，拨号在出站标记和 VPN 保护后设置 `TCP_FASTOPEN_CONNECT`。系统调用失败时返回错误。

- 入站 `vless::accept` 与出站 `vision::Reader` 均按 Protobuf wire 格式解码 VLESS v0 请求与响应 `addons`（解析字段 1 `Flow` 与字段 2 `Seed`、跳过未知有效字段并拒绝畸形编码），兼容带额外 `Seed` 或非空响应 `addons` 的 Xray v26 实现；畸形请求按配置走 `fallbacks` 回落。

## TCP 握手和回落

对明文端口（21、22、23、25、80、110、143、587、3306、5432、6379、11211、27017）和已识别的服务端先发目标，客户端直接走 REALITY/Vision。其他连接最多等 350 毫秒收集首部。符合条件的 TLS 连接使用应用的 ClientHello 尝试拼接。

- 源站返回 TLS 1.3 ServerHello 时，服务端发回已读响应，开始双向转发。
- 源站返回 TLS 1.2 ServerHello 或 HelloRetryRequest 且双方支持 UpgradeTag 时，复用客户端和源站两条已有连接。服务端返回含标签的合成 ServerHello，原地完成 REALITY TLS 1.3。Vision 使用按连接派生的 ID，在握手后转发源站首包，关闭直通。升级失败时客户端重拨 REALITY 并重发保留的首部。
- 每个出站按主机和端口缓存非 TLS 1.3 目标 10 分钟，无响应目标从 30 秒起倍增退避到 10 分钟。ServerHello 后的告警特征或 5 秒内早断用于估计失败。30 秒内两次失败触发熔断，首次 30 秒，最长 5 分钟。每类状态最多 4096 项。

Vision 支持命令 0、1、2。仅内层 TLS 1.3 使用非 CCM_8 套件、处在密文记录边界且外层明文已排空时，命令 2 才会切换到直通。两个方向分别切换，上行继续验证 TLS 记录。

## Linux 内核复制

- **服务端**：入站经引擎选中 DIRECT 且统计层内为裸 TCP 时，TLS 1.3 拼接在 ServerHello 后可双向使用 `splice(2)`。Vision 在下行直通帧写完并刷新后可切到下行 `splice(2)`。
- **客户端**：当入站为真实内核 TCP 套接字（`tproxy`、TUN `auto-redirect`、`socks5`/`mixed` 的 SOCKS5 CONNECT）且未启用账号配额与 `dialer-proxy` 时，引擎通过 `relay_tcp` / `relay_direct_tcp` 直接将入站 `TcpStream` 交给 `dirtls` 出站（或 `DIRECT` 双向 `splice(2)`），移除中间 `duplex` 内存管道并兼容嗅探首包；当预读首包包含完整 `ClientHello`（`5 + n` 字节）及紧随其后的尾字节时，出站按单条 `ClientHello` 切片进行 `mask`，并在 TLS 1.3 直通（经 `guard::Tracker` 观察后切 `splice(2)`）或原地升级时把尾字节无缝透传给源站，不触发不必要的 REALITY 回落或重复计量。每条连接在开始时固定当时的拨号图，之后切换 `dialer-proxy` 只影响新连接：
  - TLS 1.3 拼接成功后，下行在写入 ServerHello 后立即切入内核 `splice(2)`；
  - 上行分两阶段：阶段 1 在用户态将前几个 TLS 记录喂给 `guard::Tracker` 保留熔断观察，一旦判定 `Healthy` 立即切入内核 `splice(2)` 零拷贝直至连接结束。

每次向目标套接字成功交付后累计字节，两个方向独立处理半关闭并共享连接取消令牌。管道或复制描述符创建失败时继续异步读写。账号配额包装、协议转换、原地升级、拨号代理链和用户态内存流（如纯 smoltcp TUN）使用普通读写路径。

## XUDP

出站通过 `xudp-reuse-mode` 选择 UDP 隧道复用策略，入站同时兼容单会话和多会话 Mux 帧（`New`/`Keep`/`End`/`KeepAlive`）：

- `source`（默认，对齐 Xray 语义）：同一出站下，入站名、认证用户序号和客户端源地址相同的 IP 目标与首个活跃域名目标共用一条隧道并携带 8 字节 GlobalID，后续帧可携带不同目标；仅当同一源地址同时并发第二个域名目标时，为避免回包归属冲突才单独开启不带 GlobalID 的私有隧道。精确命中的回包计入原目标，第三方回包计入同一端点、同一地址族内按 IP 和端口排序的第一条活跃关联。多个 IP 目标共享隧道时，缺失来源的回包会被丢弃。 回包先按来源地址精确匹配 IP 目的地，未登记的第三方来源归同地址族的 IP 目的地，来源端口等于域名目的端口时归域名会话，没有同族 IP 目的地时回落域名会话。
- `multi-session`：基于 VLESS Mux 16 位 `SessionID` 的多会话隧道池。不同域名或不同客户端源端口的 UDP 关联均可复用同一条底层 VLESS/REALITY 隧道，单条隧道上限由 `xudp-max-sessions`（默认 `16`，范围 `1..=65535`）控制，满载后自动新开隧道；关联关闭时发送 `End` 帧释放槽位供后续关联复用，回包严格按 `SessionID` 路由，避免 Fake-IP/域名回包冲突，并对并发同源会话去重 GlobalID 以兼容 Xray 服务端。

关联在隧道握手期间被取消时，已登记的回包队列、会话槽位和 GlobalID 随之释放，已发出 `New` 的会话补发 `End`。入站向每个会话的队列非阻塞投递，队列满时丢弃该数据报。

KeepAlive 帧连同负载丢弃。每个目标独立选路、计量、检查配额。回包携带实际来源地址。

入站 DIRECT 的端口映射按入站名、认证用户序号、GlobalID 和地址族隔离。最后一个目标释放后，映射表不超过 2048 项时保留端口 60 秒用于重连。没有 GlobalID 的连接使用普通 UDP 关联。

## 互通验证

`cargo test -p calibox-dirtls -p calibox-reality --locked` 覆盖直通、原地升级、升级失败回落和指纹设置。`upgrade_tests` 按连接计数核对复用：TLS 1.3 直通、TLS 1.2 升级和 HRR 升级各占一条客户端到代理的 TCP 和一条代理到源站的 TCP，源站只收到一次应用的 ClientHello，REALITY 目标不被拨号。同一出站对同一源站连续三条连接都保持原地升级。升级握手损坏时才出现第二条代理连接和一次 REALITY 目标拨号。`python3 tests/interop/native.py` 检查源站连接次数、多目标 UDP、第三方回包和账号计量。独立 fork 测试的前提与结果见`调试日志`。


---

# calibox-reality

REALITY 客户端与服务端的 TLS 1.3 记录层和握手，改编自 shoes 0.3.2（见 LICENSE）。

## 密钥交换

- `RealityClientConnection::new(config)` 与 `with_hybrid(config, hybrid)` 默认使用 `Fingerprint::Chrome`（uTLS `HelloChrome_155` / `HelloChrome_Auto`），并在 `supported_groups` 和 `key_share` 中先发 X25519MLKEM768（0x11ec），再发 X25519（0x001d）。两个份额使用同一个 X25519 密钥，REALITY 认证由普通 X25519 份额派生，与 xtls/reality 的选择一致。
- 客户端第二跳（无论标准 REALITY 还是 `RealityClientConnection::in_place` 原地升级）在发送加密 `Client Finished`（`0x17`）之前均先发送 6 字节 RFC 8446 Appendix D.4 Middlebox Compatibility Mode 假 `ChangeCipherSpec`（`14 03 03 00 01 01`），与 Chrome 155及 `xtls/reality` 一致。
- `RealityClientConnection::with_hybrid(config, false)` 只发 X25519，用于旧版服务端。
- 服务端选中 0x11ec 时，握手密钥为 ML-KEM-768 共享密钥后接 X25519 共享密钥（64 字节）；选中 0x001d 时为 32 字节。服务端选中未提供的组会报错。
- `RealityServerConnection` 接受两种份额。两者都有时用普通 X25519 做认证，TLS 密钥交换优先用混合组；只有混合份额时用其中的 X25519 部分认证。
- ML-KEM 来自 `aws-lc-rs`，没有新增依赖。

## 原地升级（第二阶段）

`in_place::InPlace::new(shared, salt, masked_record)` 按 fork 的 `ech_in_place_tls13.go` 派生 UpgradeTag、认证密钥和 Vision ID；`matches(record)` 判断一条 ServerHello 记录是否带标签。

- `RealityServerConnection::in_place(masked, ephemeral_pub, keys)`：对掩码 ClientHello 直接生成 ServerHello（随机数前 16 字节为标签，回显 session ID，取客户端第一个 0x1301–0x1303 套件和第一个 0x11ec/0x001d 份额组）、ChangeCipherSpec 和一条填充到 2400–4200 字节的加密握手记录。混合组的 ML-KEM 密文是随机填充，握手密钥由 `X25519(服务端临时, 掩码临时) || 掩码共享密钥` 派生，长度等于套件哈希长度。
- `RealityClientConnection::in_place(masked, ephemeral_priv, keys)`：从等待 ServerHello 开始，要求标签匹配和 session ID 回显，其余证书 HMAC、CertificateVerify、Finished 校验与普通 REALITY 相同。

## ML-DSA-65 证书扩展签名与校验

- `RealityServerConfig.mldsa65_seed` 可配置 32 字节 FIPS 204 种子（`MLDSA65_SEED_LEN`），在普通 REALITY 握手中通过 `aws-lc-rs` 对 `HMAC-SHA512(auth_key, ed25519_public_key || ClientHello || ServerHello)` 计算 ML-DSA-65 签名（3309 字节，空上下文），并写入叶证书首个扩展 `Extensions[0]`（OID `0.0`，省略 SAN 扩展以确保位置对齐 `xtls/reality` / `Xray-core`）。
- `RealityClientConfig.mldsa65_verify` 可配置 1952 字节 ML-DSA-65 公钥（`MLDSA65_PUBLIC_KEY_LEN`），校验证书 HMAC 后进一步验签 `Extensions[0]`。省略该字段的客户端仍兼容携带 ML-DSA-65 扩展的服务端。
- `RealityServerConnection::in_place` 与 `RealityClientConnection::in_place`（ECH 拼接原地升级）不使用 ML-DSA-65 扩展，与 `Xray-core` 的 `ech_in_place_tls13.go` 一致。

## 指纹

`RealityClientConnection::new`、`with_hybrid` 与 `with_fingerprint(config, hybrid, Fingerprint::Chrome)` 默认按 uTLS `HelloChrome_155` / `HelloChrome_Auto`（`Chrome 155.0.8059.40` macOS）生成 ClientHello：包含套件表、GREASE 与首尾 GREASE 扩展、随机排列的 17 个中间扩展、ML-DSA（0x0904–0x0906）签名算法、28 个 Chrome Root Store `trust_anchors`（0xca34）、新版 ALPS（0x44cd）与 GREASE ECH（0xfe0d，含新 X25519 密钥与 144/176/208/240 字节随机负载），首条记录版本为 0x0301。`Fingerprint::parse` 只接受 `chrome`。

## 握手后 `0x16` 记录处理

- `RealityClientConnection`：握手完成后收到服务端加密的 `CONTENT_TYPE_HANDSHAKE`（`0x16`）记录时，按 TLS 1.3 握手消息头分片/粘连重组，安全消费并忽略 `NewSessionTicket`（`0x04`，兼容 Xray v26 等服务端），对未支持的 `KeyUpdate`（`0x18`）或其他握手类型以及跨不完整消息穿插的 `ApplicationData` 返回 `InvalidData` 错误（不再 `unreachable!()` panic）。
- `RealityServerConnection`：握手完成后拒绝客户端发来的任何 `0x16` 记录并返回 `InvalidData`（不再触发可被已认证客户端利用的 `unreachable!()` panic）。

## 测试

`cargo test -p calibox-reality`：76 项。`hybrid_tests` 4 项；`in_place_tests` 4 项（3 种套件 × 2 种份额组的握手与 ServerHello 字段、密钥对共享密钥/盐/ClientHello 的绑定、HRR/截断/改 session ID/改份额/改密文/错误 Finished 的拒绝、不可用的 ClientHello）；`fingerprint_tests` 4 项（Chrome 155 布局与默认构造逐字段、关闭混合组、与服务端及原地升级握手、不支持的名称）；`mldsa65_tests` 4 项（Go 1.27 `crypto/mldsa` FIPS 204 公钥向量、`Extensions[0]` OID `0.0` 编码与篡改拒绝、ML-DSA-65 握手互通与兼容性、客户端版本上下界检查）。

未与 Go 实现的 xtls/reality 在线实测互通；公钥派生已在 `mldsa65_tests` 对照 Go 1.27 实测向量。
