# calibox-dirtls

VLESS 入站和出站使用同一个安全配置。以下片段补入节点，完整层级见[配置说明](../../docs/configuration.md#协议后端)。

```yaml
type: vless
security:
  type: dirtls-reality-vision
  config:
    vision-seed:
      packets: 2
      scheme: ['0=128-256', 'stop=2']
```

## 配置

直拨 VLESS 节点时，引擎用 `dns.proxy-server-nameserver` 解析 `server` 域名，IP 地址跳过解析。普通 TCP、Linux TCP splice、XUDP 新建隧道及升级失败后的重拨都使用当前引擎的解析器。复用已有 TCP 连接时无需重新解析。配置 `dialer-proxy` 时，上游接收原始 `server` 和 `port`。独立使用本库时可通过 `Outbound::with_resolver` 注入解析器，省略时直拨使用系统解析。

- 两端都需要 `splice-secret` 和 `security`。出站配置单个伪装域名 `server-name`；入站使用 `server-name` 或非空 `server-names` 数组（二选一互斥，逐项校验并规范化为小写、去除末尾根点）。ECH 拼接、原地升级和普通 REALITY 握手都按大小写无关且忽略末尾根点的域名集合匹配 SNI；普通 REALITY 握手的证书与回落分流使用实际命中的域名（不限于首项），SNI 不在集合内的连接走透明回落。`udp` 默认开启。节点密钥和用户身份由部署者单独配置。
- 出站配置 `server`、`port`、`public-key`、`uuid`，可填 `short-id`。可选 `mldsa65-verify`（无填充 Base64URL 编码的 1952 字节 ML-DSA-65 公钥，用于校验服务端 REALITY 证书扩展）。`encryption` 默认 `none`，支持 Xray v26 的 VLESS 后量子加密字符串 `mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>[.<padding>...].<公钥...>`（Base64 RawURL 编码的 32 字节 X25519 公钥或 1184 字节 ML-KEM-768 封装密钥，支持多密钥级联）。`flow` 默认 `xtls-rprx-vision-udp443`，显式选择 `xtls-rprx-vision` 会拒绝 UDP/443。
- 入站配置 `listen`、`private-key` 和 `target`（`host:port`、本地端口或 Unix 套接字路径）。可选 `mldsa65-seed`（无填充 Base64URL 编码的 32 字节 ML-DSA-65 种子，不得与 `private-key` 相同）与 `min-client-ver` / `max-client-ver`（1–3 段十进制数字如 `1.8.0` 或 `26.3.27`，每段 `0–255` 且下限不大于上限）。使用单个 `uuid` 或非空 `users` 数组。每项需要 `uuid`，可在 `security.config.vision-seed` 整体覆盖节点默认值。入站 `flow` 允许 `xtls-rprx-vision`，`decryption` 默认 `none`，支持 `mlkem768x25519plus.<native|xorpub|random>.<Ns|from-tos>[.<padding>...].<私钥...>`（Base64 RawURL 编码的 32 字节 X25519 私钥或 64 字节 FIPS 203 ML-KEM-768 seed）。启用 `encryption`/`decryption` 时自动绕过 dirtls 原始拼接与 Linux 内核直通 `splice(2)`，在 REALITY 传输层之上完成加密握手后再进行 VLESS/Vision/XUDP 转发；当内层为 TLS 1.3 时 Vision 仍正常发射并接收 `CommandPaddingDirect (0x02)`，但仅穿透 `EncryptedStream` 的 AEAD 记录封装（`random` 模式继续保留头部 `XorHalf` 混淆），保持外层 REALITY 加密不断开，与 Xray v26 的 `UnwrapRawConn` 语义一致。
- `mldsa65-seed` / `mldsa65-verify` 与 `min-client-ver` / `max-client-ver` 只作用于普通 REALITY 握手（含原地升级失败后重拨的 REALITY 连接，以及启用 `encryption`/`decryption` 时的全部连接）。ECH 拼接与原地升级由 `splice-secret` 认证，不携带 REALITY 版本号，也不签发或校验 ML-DSA-65 扩展，与 Xray-core `ech_in_place_tls13.go` 一致。版本不在范围内的 REALITY 连接按未授权流量透明回落。本项目出站固定上报版本 `1.8.0`。
- 入站支持未授权流量透明回落：任何未通过 dirtls 拼接与 REALITY 认证的连接（含非 TLS 明文探测、SNI 不匹配、shortId/身份校验失败、重放等）均保留已读首包字节并原样透明转发到 `target`（或 `fallbacks` 中按 `name` 精确匹配的项）。`read_initial` 支持跨多条 TLS 握手记录分片的 `ClientHello`（上限 16384 字节）重组用于身份与 SNI 校验，同时完整保留未修改的原始分片线缆字节供透明回落使用。
- 入站可选 `xver`（`0` 关闭、`1` PROXY protocol v1、`2` PROXY protocol v2，默认 `0`），同时作用于未授权流量回落和 REALITY 认证通过后向 `target` 借证书模板时的建连。REALITY 模板采集采用干净的纯 X25519 TLS 1.3 `probe_client_hello` 按命中 SNI 惰性探测并缓存 300 秒（避免每条连接重拨 `target` 与 HRR）；会采集全部初始加密握手记录（最多 4 条分片或单条合包），若 `target` 返回 HRR 或不可达则短暂负缓存 30 秒并回落默认填充模式，不阻断合法 REALITY 握手。
- 入站可选 `fallbacks` 数组，每项支持 `name`（SNI）、`alpn`、`path`（须以 `/` 开头）、`dest`（`host:port`、本地端口或 Unix 套接字路径）和 `xver`（`0`/`1`/`2`，默认 `0`）；覆盖按 SNI 分流的 TLS 回落及 REALITY 握手后非合法 VLESS 首包的回落。
- 入站可选 `limit-fallback-upload` 与 `limit-fallback-download`，支持 `after-bytes`、`bytes-per-sec`、`burst-bytes-per-sec`，对回落连接进行令牌桶限速。
- 入站可填 `short-id` 或 `short-ids`。每个 ID 为偶数个十六进制字符，上限 16。REALITY 的 `max-time-diff` 以毫秒计，默认 60000，时间戳精度为秒。
- `vision-seed` 可省略，仅适用于包含 Vision 的安全类型。`packets` 上限 64，`regular-min`、`regular-max`、`long-min`、`long-max` 上限 2048 字节，`delay-min-ms`、`delay-max-ms` 和 `interval-ms` 上限 100 毫秒。`scheme` 支持从零开始的包索引、固定长度或长度区间及 `stop`。禁止将 `vision-seed` 直接放在节点或用户顶层。
- 出站可填 `support-x25519mlkem768`（布尔，默认 `true`）：REALITY ClientHello 先发 X25519MLKEM768 再发 X25519，REALITY 认证使用普通 X25519。仅在对端早于该密钥交换的 REALITY 版本时设为 `false`。
- 出站可填 `client-fingerprint`：仅支持 `chrome`（Chrome 155），省略时默认使用 `chrome`。该选项控制回落时新建的 REALITY ClientHello，拼接和原地升级使用应用的 ClientHello。
- 出站可填 `xudp-reuse-mode`：`source`（默认）或 `multi-session`。开启 `multi-session` 时可填 `xudp-max-sessions`（`1..=65535`，默认 `16`）限定单条底层 VLESS Mux 隧道复用的最大并发会话数；`source` 模式下不允许设置 `xudp-max-sessions`。
- 入站与出站分别设置 `tfo`，默认关闭。Linux、Android 可启用，内核需要支持对应方向。启用时监听套接字设置 `TCP_FASTOPEN`，拨号在出站标记和 VPN 保护后设置 `TCP_FASTOPEN_CONNECT`。系统调用失败时返回错误。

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

`cargo test -p calibox-dirtls -p calibox-reality --locked` 覆盖直通、原地升级、升级失败回落和指纹设置。`upgrade_tests` 按连接计数核对复用：TLS 1.3 直通、TLS 1.2 升级和 HRR 升级各占一条客户端到代理的 TCP 和一条代理到源站的 TCP，源站只收到一次应用的 ClientHello，REALITY 目标不被拨号。同一出站对同一源站连续三条连接都保持原地升级。升级握手损坏时才出现第二条代理连接和一次 REALITY 目标拨号。`python3 tests/interop/native.py` 检查源站连接次数、多目标 UDP、第三方回包和账号计量。独立 fork 测试的前提与结果见[调试日志](../../docs/debug-log.md#dirtls-与-xudp-互通)。
