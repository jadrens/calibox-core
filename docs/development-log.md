# 开发日志

## 2026-12-15 · Linux 第一阶段

### 共享边界

建立 Rust 2024 工作区，根程序组装 13 个库 crate。先定义 `Flow`、`Stream`、`Handler`，再并行开发 HTTP(S)/SOCKS5、HY2、路由、Web API、Linux 与 TUN。全部模块共享 `source`、`inbound`、`host` 和 `port` 的语义。根引擎一次处理一个 TCP 连接或一次 UDP 问答。[接口契约](contracts.md)

`Config::load` 读取 YAML，处理相对路径和引用关系。`Node::decode` 将协议选项交给强类型配置。未来 JSON 和 TOML 入口可复用反序列化后的验证与组装。平台差异集中在 `src/platform.rs`、Linux crate 与 TUN 的 `PacketDevice` 实现。

### DNS 和策略

采用 Fake-IP 单模式，A 和可选 AAAA 共用租约。TTL、保留时间、反查续期、容量和持久化可分别设置。清缓存操作解除域名绑定，保留地址到期时间。SQLite 事务同时维护活跃数量与占用槽位，避免每次新增域名扫描整个表。TCP 和 UDP 监听分别限制并发，数据库操作放到阻塞线程。

`Engine::dispatch` 先还原域名，再取得所需进程信息，按规则顺序返回首个目标。嵌套 `select` 在同一读锁下解析到最终出站。启动检查覆盖未选中的组成员和循环引用。规则缺失、映射失效及出站错误直接结束请求。`DIRECT` 仅在策略选中时负责系统解析并过滤 Fake-IP 地址。

### 传输与控制

HTTP(S) 和 SOCKS5 共用适配器。HY2 使用 Quinn、rustls 和 h3。dirtls 以本机 Xray 的协议实现为参考，移植域名词表、原始 ClientHello 恢复和身份校验。两端在进入双向转发前验证 TLS 1.3 ServerHello，支持跨记录读取。

TUN 使用逻辑入站名交付 TCP/UDP 流量，53 端口也交给根引擎。HTTP/SOCKS5 在发布到 GNOME 之前完成 TCP 绑定。控制器共享引擎的组、DNS 池和连接状态。按连接使用原子字节计数，查询快照时才组装 JSON，避免每次收发都锁定全局连接表。

### 集成验证

正式二进制的回环测试覆盖相同 Fake-IP 的策略重选、原始域名、存量连接、流量查询、清缓存和平台引用。另保留真实 Linux TUN 测试、Go dirtls 互测和 TLS 1.3 双向回显测试。运行方法及限制见 [调试日志](debug-log.md)。


### 2026-12-15 DNS 开关拆分

模式字段统一为 `dns.mode`。`dns.enable` 控制监听、租约库和反查，`dns.dns-hijack` 单独控制所有入站 TCP/UDP 53 的接管。拦截判断移到根 Handler，TUN 只传递原始流量。独立监听和拦截入口复用 Resolver，开启内置 DNS 时共享同一 Fake-IP 池。关闭后由本机解析被截获的地址查询，清缓存接口返回 501。控制器公开两个开关与模式。

### 2026-12-15 地址族偏好

`dns.prefer` 使用枚举校验 `default`、`ipv4` 和 `ipv6`。DIRECT 过滤池内地址后对候选地址稳定排序，TCP 和 UDP 共用同一顺序。配置省略时沿用系统顺序。控制器通过 `GET /configs` 返回生效值。

### 2026-12-15 Fake-IP 多网段分配

原分配器仅首次随机初始化游标。`dns.fake-ip` 将网段配置和分配模式放在同一对象中。默认每个新地址随机抽取，`sequential` 按网段顺序使用每个地址族的独立游标。IPv4 和 IPv6 按需分配，共享域名配额、续期与隔离。SQLite 使用唯一地址索引反查，在事务中将旧槽位转换成原有地址。控制器输出网段和分配模式。

## DNS 双栈、hosts 和缓存策略

`dns.ipv6` 默认开启，分别用类型化的 IPv4 和 IPv6 数组配置多段地址池。禁用时清空生效的 IPv6 网段并重置偏好，保留数据库里的旧映射。DIRECT 与内置 DNS 共享解析器，直接传入的 IPv6 目标仍可选路。Linux 平台按需读取 hosts，配置域名优先，控制器只公开来源开关。

`dns.cache` 集中保存应答 TTL、保留时间、滑动续期、容量和数据库路径。默认 `reject` 保持原容量行为。增加 `fifo`、`lru`、`lfu` 和持久化的访问顺序及次数。淘汰与分配在同一 SQLite 事务内完成，保留被淘汰地址直到到期。

## 2026-12-16 · Linux TUN 协议栈

`proxy.tun.stack` 由 TUN crate 的 `Stack` 枚举定义。配置加载、`--check`、启动和控制器快照共用类型。默认 `smoltcp` 沿用已有用户态处理。`mixed` 让 Linux 接管 TCP，UDP 复用 Rust 用户态实现。`system` 将 TCP 和 UDP 都送往绑定到 TUN 的内核套接字。

按协议维护有容量上限的双向映射，区分同一客户端端口访问的多个目标。`Flow` 在交给根引擎前恢复原始端点，继续共用 DNS 拦截、Fake-IP 反查和选路。设备和套接字随运行任务释放。本阶段最初使用单次 UDP 问答和手动路由，后续三个栈都接入了持续会话和可选自动路由。

## 2026-12-16 · 路由配置命名

顶层路由字段统一为 `route`。配置模型、引擎、示例和集成测试直接使用该字段。列表按顺序匹配，`route` 必填且至少包含一条规则。
## 2026-12-16 · 进程内协议实现

- 移除外部 Go 协议进程、配置转换、进程间 SOCKS5 转发和外部校验器。HY2 和 VLESS 的 `--check` 与运行共用 Rust 类型化选项。所有入口直接交付原始对端地址。
- dirtls 挂在 `type: vless` 下，`security.type` 统一为 `dirtls-reality-vision`。首部探测失败时走 REALITY/Vision，保留已读取的数据。直通协商失败后重新拨号，按目标记录 60 秒冷却。用户可覆盖 `security.config.vision-seed`。XUDP 每个会话固定一个目标。
- 基于 shoes 0.3.2 的 MIT 源码适配 `calibox-reality`，保留许可证。增加 Tokio 传输适配、握手校验、跨记录解析和分片测试。保留密钥派生字节常量，统一协议名称为 dirtls。
- HY2 通过 Quinn、rustls 和 h3 支持多用户、证书文件及内联 PEM、静态 HTTP/3 应答、QUIC 传输选项和 UDP 空闲时间。未实现的配置在校验阶段报错。详见[支持范围](../crates/hy2/README.md)。
- 增加 `Datagram` 和 `Sessions`，接通 DIRECT、SOCKS5、HY2、VLESS和三种 TUN 协议栈。按会话还原目标与选择出站，按每次发送和接收累计流量。DNS 保留逐次应答。
- Linux 自动路由采用独立表、网段 throw 路由和 SO_MARK。配置按地址族生效。正常退出与安装中断按逆序清理，系统解析上游 53 端口优先查主表。接口与上限见[模块契约](contracts.md)。

## 2026-12-16 · Linux 完整配置示例

按各模块 Serde 结构和路由解析器补全 [Linux 示例](../examples/linux.yaml)。默认启用回环 HTTP、SOCKS5、DNS 与控制器。HTTPS、HY2、VLESS、代理出站、TUN 和系统代理按需取消注释。认证、证书、短标识、组和出站别名标出互斥写法。路由列出 23 种条件、MATCH 兜底、src 和 no-resolve，并附本地规则集内容。

## 2026-12-16 · Android ARM64 原生 CLI 与套接字归属

- Linux 与 Android 复用 procfs 查询和退出信号，按平台读取系统 hosts。Android 配置检查提前拒绝 TUN 与系统代理。新增 [Android 示例](../examples/android.yaml) 和 [NDK 构建步骤](configuration.md#android)。
- `SocketOwner` 分开保存套接字 UID、进程名和可执行路径。Android Runtime 读取完整 argv[0]，保留子进程后缀，读取后复核 fd。路径与名称可以独立缺失。无需启动包管理命令或额外运行时。
- 路由编译器汇总逻辑条件和本地规则集的查询需求，取代引擎对规则文本的关键字搜索。UID 独立支持范围与列表。仅查 UID 时跳过 PID 扫描，纯域名规则集跳过连接表查询。

## 2026-12-16 · 延后需求梳理

将流量统计、删除配置及协议别名、LuaJIT 文件路由、SS 与 SS2022、中转性能基准列入[延后需求](deferred.md)。先保留转发基线，后续按功能开关对照测量。

## HY2 QUIC · 2026-12-16

改用固定版本的 Rust Quinn、H3、rustls 分支。按 MPL 2.0 引入 BBR 发送状态机和握手计划，接入双端 profile 工厂、TLS 与 QUIC 客户端联动。

## 延后需求与跨平台构建

2026-12-16

- 统一 `route`、`groups`、`outbounds` 及协议选项的拼写。协议注册器按 `ss`、`ss2022` 分派 `calibox-ss`，共用 TCP 流和持续 UDP 接口。出站套接字沿用核心网络标记。
- `Stats` 以一个 `Meter` 跟踪每条 TCP 连接或 UDP 会话。在销毁时移除明细并合并入出站累计，减少每次读写对聚合表的访问。控制器显示最终选中的节点。
- `Router` 按顺序编译静态规则和本地 Lua 脚本。只有配置了脚本的路由器才持有 LuaJIT VM。引擎在阻塞线程内还原域名、查询归属并选路，组切换作用于新会话。LuaJIT 以原生库链接进进程，脚本须来自可信来源。
- 扩展 [Linux 模板](../examples/linux.yaml)、[模块契约](contracts.md) 和[验收记录](deferred.md)。中转测试为每跳分配独立控制器，记录 TCP 路径、负载、延迟和进程资源。`--lua` 在每跳加载脚本。
- x86-64 与 ARM64 Linux 部署采用 musl 静态构建。Android ARM64 交叉构建仅构建目标 LuaJIT 静态库，并从 NDK compiler-rt 补齐指令缓存刷新符号。

## 2026-12-16 · UDP 接收、资源耗尽恢复、VpnService 和 HY2 Brutal

参考 [Concord](https://github.com/concord-net/concord/tree/0b9ec3d6200428f03647bda4de7a534878021aa7) 的接收缓冲、资源限制、Android 宿主和 QUIC 控制器设计。该项目采用 GPL-3.0-or-later。以下实现按 calibox 的接口独立编写，未复制 Concord 源码。

- DIRECT 与 SOCKS5 出站通过 `udp::recv_packet` 复用每线程 65535 字节缓冲。借用仅覆盖非阻塞读取和有效负载复制。SOCKS5 在报文原有分配中移除头部，继续监听控制连接并丢弃非法帧。
- 将 Unix 运行期资源退避放在 `calibox_core::net`。多个监听器和拨号路径共享截止时间，避免 UDP 分支取消 `accept` 等待时跳过退避。启动时的端口绑定错误直接返回。
- CLI 和 C 入口共用运行时。新增 [CaliboxHostV1](../include/calibox.h)、继承非阻塞 TUN 的 `smoltcp` 适配和停止管道。宿主管理路由，保护回调覆盖 TCP 和 UDP 出站。平台查询可取得 Fake-IP 还原前的原始目标，UID 与包名按规则需要查询。Android CLI 仍使用 procfs。
- HY2 复用锁定的 Quinn Rust 接口，按连接创建控制器和协商状态。入站与出站均支持 `brutal` 和 `force-brutal`、上下行速率和可关闭的丢包补偿。详见[带宽配置](configuration.md#hy2-brutal)与[模块契约](contracts.md)。

## 2026-12-16 · DNS、全局账号和面板控制

- DNS 加入按标签匹配的 fake-ip-filter，系统解析结果缓存和 Fake-IP 租约单独清理。
- 配置层将全局引用展开为协议登录字段，入站按认证顺序传用户索引。共享计量器处理 TCP 部分写和 UDP 整包预留。保留独立登录方式。
- 接入用户、DNS 调试、日志、内存、节点和组测速接口。每次路由决策保留命中规则、进程元数据和从出站到外层选择组的链路。
- 控制器可取消 TCP 和 UDP，局部切换模式。选择组通过临时文件同步和改名落盘。完整重载、重启及更新操作串行执行。升级源和摘要固定在启动配置。

## 2026-12-16 · TUN 端口复用和多 AI 协作

- `endpoint-independent-nat` 按 TUN 实例、源地址端口和地址族管理 DIRECT 套接字，接收任务跟随最后一个目标释放。三种栈可以按包还原实际发送方。控制器显示开关状态。
- 根目录 AI 指引要求先读 `.agent/logs/`，每个会话独立记录范围、行为、验证和交接。独立工作区的任务随交付同步日志。

## 2026-12-16 · 协议、平台和转发集成

- `crates/reality` 与 `crates/dirtls` 接入 X25519MLKEM768、Chrome 和 Firefox 握手、UpgradeTag、明文端口判断和 ServerHello 后的失败熔断。Vision 命令 2 按方向切换。原地升级保留原 TCP 和已读源站响应。
- `crates/core` 暴露默认关闭的直接 TCP 借用，Linux 在可计量的 DIRECT 路径上使用双向 splice 或 Vision 下行 splice。保留取消和半关闭，账号包装继续检查配额。Linux 与 Android 两端可选 TFO。
- XUDP 为同一入站、认证用户、源地址和出站的 IP 目标复用连接。服务端额外按 GlobalID 和地址族隔离外部端口。`src/fullcone.rs` 和 XUDP 统一第三方回包的计量归属，转发保留真实端点。
- `crates/hy2` 支持 0-RTT TCP 业务数据、早期数据被拒后的 64 KiB 重放、自定义窗口、HTTP 反代、Salamander、跳端口和证书选项。Chrome Parrot 在握手后应用自定义接收窗口，空闲超时固定 30 秒，冲突值触发警告。启用 0-RTT 时使用普通 QUIC。
- `crates/tun` 接入可配置 MTU、分片、双栈 Echo、会话上限和告警。Linux 支持自动重定向、严格路由、热点和 UID 排除。`crates/inbound` 支持 mixed 和 TPROXY。Windows 和 macOS 分别增加 Wintun 和 utun 接口。
- 同步 `examples/linux.yaml`、`examples/android.yaml`、配置说明和核心契约。SS 并行回环测试用 `prepare` 先绑定，再将端口交给客户端。外部插件另等监听就绪，空闲用例等待计时器和端口释放。
- `crates/core/src/udp.rs` 提供 `same_reply_family`，Fullcone 和 XUDP 只在同族目标内分配第三方回包，IPv4 映射地址与原生 IPv6 单独处理。
- `tests/interop/tls_echo.py` 在配置生成期间去重回环端口，并检查同一地址上的 TCP 和 UDP 可用性。子进程提前退出时报告退出码。`tests/interop/native.py` 将 HTTP/3 转发线程异常传回测试主线程，报告当前 HY2 档位、curl 状态及 SOCKS5 数据报收发数。
- 工作区 319 项通过，2 项特权测试另验。更新测试脚本后本机 TLS、控制器、原生协议、FD 压力通过。ARM64 静态版完整回环连续五轮通过，先前偶发的 HTTP/3 超时保留为待定位问题，详见[调试记录](debug-log.md)。

## 2026-12-16 · DNS 上游与验收修复

- 集成 `feat/dns-transports` 的 UDP、TCP、DoT、DoH（HTTP/1.1）、DoQ 和系统解析。`dns.default-nameserver` 负责引导，`dns.nameserver` 服务 DIRECT、过滤域名、接管和面板查询。配置文件目录作为相对 CA 的基准。
- `Resolver::exchange_udp` 用于独立监听与两条 UDP 接管路径，按客户端容量设置截断标志。TCP 和面板沿用完整应答。地址策略覆盖应答、权威和附加区。
- DIRECT 正缓存受应答链 TTL 限制。引导使用独立的 `AnswerCache` 实例，以代次检查阻止清理前的结果回填。`GET /configs` 公开两组上游的协议、主机和显式端口，省略路径和参数。
- 增加混合上游与 UDP 大应答、零 TTL 与引导并发清理回归，更新控制器脱敏和根配置契约测试。详见 [DNS 验收修复记录](../.agent/logs/20261216-devin-2c12c71c-dns-fixes.md)。

## 2026-12-16 · 协议嗅探合并验收

- 在 DNS 修复基线上合并 `feat/sniffer`。引擎先处理 53 端口接管与 Fake-IP 还原，再按配置决定是否从 TLS ClientHello、HTTP/1.x Host 或 QUIC Initial 获取路由域名。各协议可独立控制出站目标覆盖。
- TCP 读写和 flush 共用嗅探截止时间，超时按原目标选路，已缓冲字节通过原计量流发送。UDP 在首次 send 时选择出站，后续数据报复用该会话。出站仍通过 `Handler::connect` 和 `Handler::associate` 建立。
- 控制器支持 `GET/PATCH /configs` 的 `sniffing` 和连接快照的 `metadata.sniffHost`。增加逾期写入、HTTP 版本、UDP 连续包和首包计量回归。详见[嗅探验收记录](../.agent/logs/20261216-devin-17da3343-sniffer-acceptance.md)。

## 2026-12-16 · calibox-core 命名

- 根 Cargo 包、CLI、控制器版本与示例统一使用 `calibox-core`。`crates/core` 提供的基础传输库改名 `calibox-transport`。宿主动态库使用显式库名 `calibox`，导出 `calibox_run_v1`。

## 2026-12-16 · 出站拨号代理

- 新增出站 `dialer-proxy`、`allowed-dialer-group` 和默认隐藏的 `type: dialer`。控制器支持逐出站查询、切换到组或其成员、恢复配置值。可见拨号组复用普通选择组的持久化。
- `src/dialer.rs` 解析引用并校验依赖图，切换时替换上游路径变化的节点及下游协议实例，避免新会话沿用旧 QUIC 连接或 XUDP 隧道。引擎继续通过节点表调用 `Handler`。
- HTTP(S)、SOCKS5、SS、SS2022、HY2 和 VLESS 适配器经 `calibox_transport::Dialer` 连接服务器。SOCKS5 的控制与中继、VLESS 的重拨和 SS 的 UoT 均沿用同一链路。HY2 通过 Quinn 抽象套接字使用上游 UDP 会话。[配置与限制](configuration.md#出站拨号代理)

- 合入 `calibox-core` 主线时同步 `calibox-transport` 导入和 CLI 测试入口，拨号与嗅探共用已验收的引擎接口。

## 2026-12-16 · REALITY 服务端回落

- 集成 `feat/reality-fallback` 的 `6938e2b`，包括服务端回落、多个服务名、PROXY protocol 和上下行限速。配置字段见[配置说明](configuration.md)。

## 2026-12-16 · DirTLS 原地升级连接复用核对

- 原地升级的实现未改。`crates/dirtls/src/upgrade_tests.rs` 增加源站和 REALITY 目标的 TCP 接受计数，新增同一出站连续三条连接的复用用例。行为和配置契约不变，说明见 [dirtls README](../crates/dirtls/README.md#互通验证)。

## 2026-12-16 · VLESS 后量子加密候选集成

- 在独立集成候选分支 `fix/vless-encryption-integration` 上将 `feat/vless-encryption`（`c78a6c8`）合并到 `main`（`872679a`），合并提交为 `357bf42`，保留双方提交历史，无冲突自动合并。
- `crates/dirtls` 接入 Xray v26 的 VLESS 后量子加密（`mlkem768x25519plus`）出站 `encryption` 与入站 `decryption`，涵盖 `native`/`xorpub`/`random`、`1rtt`/`0rtt`、服务端票据 TTL、自定义 padding、X25519/ML-KEM-768 密钥链与 FIPS 203 seed 展开；启用加密时跳过 dirtls 原始拼接与 Linux 内核直通 `splice(2)`。详见 [dirtls README](../crates/dirtls/README.md) 与 [集成日志](../.agent/logs/20261216-devin-81319dab-vless-encryption-integration.md)。

## 2026-12-16 · XUDP 复用模式审核与集成

- 在 `fix/xudp-reuse-integration` 上把 `feat/xudp-reuse-mode`（`9f8f009`）合并到含 VLESS 加密的 `main`（`71b66e7`），保留双方历史。VLESS 出站新增 `xudp-reuse-mode`（`source` 默认、`multi-session`）和 `xudp-max-sessions`（`1..=65535`，默认 `16`），字段见[配置说明](configuration.md)。
- 集成时修复四处：`associate` 被取消时回收预先登记的回包队列、会话槽位和 Global ID；New 帧发出后被取消仍补发 End；source 模式下第三方 IP 回包优先归同地址族 IP 目的地，域名会话只接收目的端口一致的回包；入站 XUDP 对每会话队列改为非阻塞投递，避免一个会话拖住同隧道其他会话。
- source 模式的回包帧不带域名，域名与同族 IP 目的地并存时按端口归属，属于启发式。需要严格归属时使用 `multi-session`。详见[集成日志](../.agent/logs/20261216-devin-d5e31092-xudp-reuse-integration.md)。

## 2026-12-16 · VLESS REALITY 默认 Chrome 155 指纹

- 将 `crates/reality` 的客户端指纹升级为 uTLS `HelloChrome_155`（`HelloChrome_Auto`，`Chrome 155.0.8059.40` macOS）：在 `signature_algorithms` 增加独立 GREASE 与 ML-DSA（`0x0904`–`0x0906`），携带 28 个 Chrome Root Store `trust_anchors`（`0xca34`）、新版 ALPS（`0x44cd`）及带新 X25519 密钥的 GREASE ECH（`0xfe0d`），保留中间 17 个扩展随机洗牌与首条记录版本 `0x0301`。
- 移除 `firefox` 指纹预设与极简非浏览器默认握手；`RealityClientConnection::new` 与 `with_hybrid` 默认生成 Chrome 155 ClientHello，`Fingerprint::parse` 仅接受 `chrome`。
- `crates/dirtls` 出站保留可选字段 `client-fingerprint`，省略时默认使用 `chrome`（Chrome 155），配置 `firefox` 或其他名称在加载阶段拒绝；同步更新配置说明、模块 README 与 Linux 示例模板。

## 2026-12-16 · Chrome 155 默认指纹候选集成

- 在独立分支 `fix/chrome-integration` 上将 `origin/fix/chrome-client-fingerprint`（`572c885`）合并到主线 `9b80a0c`（合并提交 `d145e09`），保留双方提交历史与原日志。
- 7 处文本冲突（`crates/dirtls/src/{lib.rs,config.rs,upgrade_tests.rs}`、`crates/dirtls/README.md`、`docs/{configuration.md,development-log.md,debug-log.md}`）均按双方保留解决：保留 Chrome 155 默认指纹及默认/显式 `chrome` 线缆校验，同时完整保留主线 VLESS 后量子加密、REALITY 回落、原地升级连接次数断言与 XUDP 复用模式。详见[集成日志](../.agent/logs/20261216-devin-130b2239-chrome-integration.md)。

## 2026-12-16 · VLESS REALITY 多域名 server-names、ML-DSA-65 与客户端版本限制

- `crates/dirtls` 入站新增 `server-names`（非空数组，与单值 `server-name` 互斥，规范化小写并去除末尾根点）：`Identity::with_covers` 与 `Identity::matches_sni` 通过 RFC 6066 `ServerNameList` 解析对齐入站 `Identity::open` 与回落 `Server::reality` 两条路径；回落证书伪装使用首项规范化域名。
- `crates/reality` 复用现有 `aws-lc-rs` 稳定 PQDSA 接口实现 ML-DSA-65：服务端配置 `mldsa65_seed`（32 字节 FIPS 204 种子）时对 `HMAC-SHA512(auth_key, ed25519_public_key || ClientHello || ServerHello)` 签名并写入叶证书 `Extensions[0]`（OID `0.0`，省略 SAN 以确保扩展顺序与 `xtls/reality`、`Xray-core` 一致）；客户端配置 `mldsa65_verify`（1952 字节公钥）时校验证书 HMAC 后验签扩展，未配置客户端仍兼容；ECH 原地升级（`in_place`）沿用 `ech_in_place_tls13.go` 语义不启用 ML-DSA-65。
- `crates/dirtls` 暴露入站 `mldsa65-seed`、出站 `mldsa65-verify`（均采用无填充 Base64URL 编码，前者拒绝与 `private-key` 相同，加载期即校验密钥）以及入站 `min-client-ver` / `max-client-ver`（1–3 段 `0–255` 十进制版本并校验下限不大于上限），并同步更新文档与示例。

## 2026-12-16 · REALITY 多域名、ML-DSA-65 与版本限制候选集成

- 在独立分支 `fix/reality-mldsa-integration` 上，以 `fix/chrome-integration`（`80a727a`）为基线合并 `origin/feat/reality-server-names-mldsa65`（`a951acc`，合并提交 `3c9dc87`），保留双方提交历史与原日志，未重复合并父分支 `572c885`。
- 多域名匹配统一为一套实现：主线 REALITY 回落引入的 `Server.server_names` 与 `Identity::open_with_covers` 逐字节比对被移除，ECH 拼接、原地升级和普通 REALITY 握手都走 `Identity::with_covers` 的规范化集合（小写、去末尾根点、RFC 6066 列表校验）。新增 `Identity::matched_cover` 返回实际命中的域名，`Server::validate_reality` 继续把它写入证书 `dest` 并交给回落分流，非首个域名同样适用。
- `Server::new` 按主线结构并入 `mldsa65-seed`、`min-client-ver`、`max-client-ver`，域名校验改用分支的逐项校验（拒绝 IP 与非法主机名）；`RealityServerConfig` 在身份建立后构造，默认 `dest` 为首项规范化域名。
- 适用路径：ML-DSA-65 签名/校验与版本上下限只作用于普通 REALITY 握手（含升级失败后的重拨，以及启用 VLESS 加密时的全部连接）；ECH 拼接与原地升级由 `splice-secret` 认证，不受约束。版本不符的连接进入主线的透明回落。出站固定上报 `1.8.0`。
- 测试夹具：`sample_with_fallback` 与新的 `sample_with(SampleOptions)` 共用 `sample_full`，加密与 XUDP 夹具补齐新字段。详见[集成日志](../.agent/logs/20261216-devin-78d6f63d-reality-mldsa-integration.md)。

## 2026-12-16 · HY2 Fullcone、端口轮换、文件/WS 伪装与内置 DNS 候选集成

- 在独立分支 `fix/hy2-integration` 上将 `feat/hy2-fullcone-hop-masq`（`d42f21e`，分叉点 `80a727a`）合并到主线 `9bac650`（合并提交 `663c066`），无冲突，保留双方提交历史与原日志。
- 分支内容：HY2 入站按 `(连接, session)` 调用 `Handler::udp_endpoint`，出站经 `Datagram::reply_peer()` 回传真实来源；`ports` 跳跃时轮换本地 UDP 套接字，旧套接字保留 `min(hop-interval, 5s)`，最多两个；`masquerade.type: file`、反代 HTTP/1.1 连接池与 WebSocket 升级；`dns.proxy-server-nameserver` 与进程级 `calibox_transport::net::resolve_host`，由 `Services::publish` 在每次发布（含回滚）时换成当前代的解析器。
- 集成修复：出站原先每个 `associate` 分配一个新的 HY2 `session`，而入站按 `session` 建端点，同一本地端点发往两个目标会得到两个外部端口，Fullcone 只对单目标成立。现在 `crates/hy2/src/udp.rs` 让 `(inbound, user, source)` 相同的数字 IP 目标共用会话，回包按来源地址分发，未知来源交给同地址族的最小目标（与 `src/fullcone.rs` 的选择一致）；域名目标与同目标重复流仍用独立会话，会话在最后一个流释放后回收。详见[集成日志](../.agent/logs/20261216-devin-c3c44bab-hy2-integration.md)。

## 2026-12-16 · 客户端 TCP splice 候选集成

- `fix/splice-integration` 基于 `9bac650` 以 `--no-ff` 合并 `feat/client-tcp-splice`（`78b254d`）。`crates/dirtls/src/upgrade_tests.rs` 与 `docs/configuration.md` 同位置新增冲突，保留双方。
- 入口接线：`Engine::build` 给每个自定义节点登记的是 `Dialers::handler` 返回的包装，原分支的包装只转发 `connect` 与 `associate`，`relay_direct_tcp` 落入 trait 默认实现并原样交还套接字，`dirtls` 客户端直通在真实入口从未生效。`src/dialer.rs` 的包装现在转发 `relay_direct_tcp`：进入时取一次图条目并持有到转发结束，切换拨号代理只影响之后的连接。带 `dialer-proxy` 的节点不做任何读写就交还套接字，引擎随后按当时的图走普通 `connect`。
- 建连时限：`dirtls` 直通路径的首次拨号加 15 秒上限，与引擎普通路径一致。引擎无法在外层限时，否则会连同整个转发一起截断。
- 调试输出：`relay_direct_tcp` 接管套接字时输出 `dirtls client raw TCP relay`，用于确认真实入口走到直通路径。详见[集成日志](../.agent/logs/20261216-devin-af3a83f9-splice-integration.md)。

## 2026-12-16 · HY2 与客户端 TCP splice 联合集成

- `ca37525` 将 HY2 直拨域名的解析器从发布时设置的进程全局变量移到每个引擎的 `Dialers`。重建拨号图时复用所属引擎的解析器，回滚时恢复原图，停止后由最后一个持有者释放。`GET /configs` 的 `dns.proxy-server-nameserver` 与其他上游共用脱敏逻辑。
- `cb5c77d` 让同一个 HY2 UDP 会话内的不同目标共用分片序号计数器。服务端已有连接级计数器。`fd05c33` 合并这两项修复。
- `a9070e6` 合入 `4dddae2`，保留拨号包装的 TCP 直通与 HY2 域名解析。新增的包装测试显式使用系统解析器。

## 2026-12-16 · REALITY 客户端补发 TLS 1.3 ChangeCipherSpec

- 在 `crates/reality/src/reality_client_connection.rs` 中发送加密 `Client Finished` 之前先写入 6 字节 RFC 8446 Middlebox Compatibility Mode `ChangeCipherSpec` 记录（`14 03 03 00 01 01`），同时覆盖标准 REALITY 握手与 DirTLS `in_place` 原地升级路径；`hybrid_tests` 与 `in_place_tests` 验证线缆前置字节及分片 `CCS + Finished` 处理。

## 2026-12-16 · REALITY 服务端目标模板缓存与 HRR 容错

- 在 `crates/reality` 提供干净纯 X25519 的 `probe_client_hello`，并在 `crates/dirtls` 为 `Server` 增加按命中 SNI 惰性并发去重的 `TargetTemplateCache`（成功缓存 300s、失败负缓存 30s、最多 64 项）。`probe_target_template` 支持读取 `target` 返回的最多 4 条独立 `0x17` 握手记录（单条合包 `>512` 字节时提前结束），遇到 `target` 返回 HRR 或不可达时回退默认 `vec![]` 响应构建，不再让已认证 REALITY 握手失败。

## 2026-12-16 · DirTLS 服务端支持分片 ClientHello 重组

- 在 `crates/dirtls/src/lib.rs` 中将 `read_initial` 拆为 `InitialRead { raw, client_hello }`，在单次 `HANDSHAKE` 共享截止时间内连续读取同一 ClientHello 的多条 TLS 握手记录并重组成标准单记录（16384 字节上限），同时原封不动保留 `raw` 供未授权/畸形握手的透明回落使用。

## 2026-12-16 · DirTLS 客户端切片 ClientHello 与预读尾字节透传

- 在 `crates/dirtls/src/lib.rs` 增加 `split_client_hello`，对嗅探等预读缓冲中超过单条 TLS 记录长度（`5 + n`）的首包按 `ClientHello` 与尾字节拆分，避免 `identity.mask` 失败退回 REALITY；`spliced`、`spliced_tcp` 与原地升级 `vless::upgraded` 均先喂入 `guard::Tracker` 并透传预读尾字节，同时保证上传流量计量不重复累计。

## 2026-12-16 · DirTLS 直拨使用引擎 DNS

- `calibox_outbound::build_with_resolver` 把引擎的 `HostResolver` 传给 VLESS 出站。普通 TCP、Linux 原始 TCP、XUDP 建隧道和重拨共用 `dial_tcp`。`resolve_host` 返回的地址切片按原顺序传给 `connect_with_tfo`，沿用传输层的逐地址连接、路由标记和 TFO 设置。
- `dialer-proxy` 接收原始节点域名和端口。IP 字面量跳过 DNS。独立创建的 `Outbound` 默认通过系统解析，可用 `with_resolver` 注入自定义实现。
