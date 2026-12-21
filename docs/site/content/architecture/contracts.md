---
title: "模块契约 v2"
sidebar_position: 1
---

# calibox-core 模块契约 v2

共享 ABI 以 `crates/core/src/lib.rs` 中的 `Flow`、`Stream`、`Handler` 为准。根应用负责把配置、平台适配器、DNS、路由和组装配到同一个运行时。协议实现通过 core 交换业务流。接口变更须先更新 core、本文和集成用例，再同步所有调用方。

| 边界 | 输入与输出 | 约束 |
|---|---|---|
| 配置 → 适配器 | YAML → Serde 数据模型 → 类型化选项 | kebab-case；根层取走 name、listen、type、interface-name、bind-address（出站单栈或双栈单播 IP），HTTP(S)/SOCKS5 共享适配器保留 type。server 为主机字符串，port 为 u16 |
| 入站 → Handler | open_tcp(Flow) → (Stream, CancellationToken)，associate(Flow) → Option<Association> | source 是客户端套接字地址；inbound 是逻辑入站名；host 是域名或去掉方括号的 IP；port 非零。返回 Some 时持续发包和收包，None 时调用 exchange 处理单次请求 |
| TUN / 系统代理 | inbound 显式引用已声明入站 | `smoltcp`、`system`、`mixed` 均交付原始客户端和目标的 IP、端口及逻辑入站名。内核中继地址只在 TUN 内部使用。系统代理指向入站的监听地址。Windows Wintun 与 macOS utun 使用 smoltcp |
| 入站 → DNS | 统一由根 Handler 判断 TCP/UDP 目标端口 | `dns.dns-hijack` 开启时，53 端口在选路前进入 Resolver。TUN 和普通代理入站遵循相同规则。`dns.enable` 开启时共用监听服务的 Fake-IP 池，关闭时按 `dns.nameserver` 解析，省略时使用系统解析器。UDP 入口使用 `Resolver::exchange_udp` 按请求限制应答长度，TCP 和面板使用 `Resolver::exchange` 获取完整结果 |
| 平台 → DNS | `Platform::system_hosts` → 系统 hosts 文本 | 内置 DNS、hosts 和系统来源同时开启时读取一次。配置按域名覆盖系统条目。DNS 和 DIRECT 共用 Resolver |
| DNS → 路由 | 启用 Fake-IP 时池内 IP → 原始域名，池外地址原样保留 | 未分配、过期、淘汰和清除的池内地址均拒绝。hosts 返回真实地址，跳过分配。同一域名的两种地址族按需分配，共享过期时间。`dns.fake-ip.mode` 只决定新地址的选择。DNS 不存节点选择 |
| 嗅探 → 路由 | 首包（TLS SNI / HTTP Host / QUIC Initial SNI）→ 嗅探域名 | `sniffer.enable` 开启且命中端口与过滤条件时，在 Fake-IP 还原之后、选路与拨号之前缓冲 TCP 首包（超时回退）或检查 UDP 首包。命中时按嗅探域名选路，`override-destination` 控制是否同时覆盖出站目标；未命中或超时回退原目标。未触发嗅探的流走原直通路径（保留 Linux `splice`） |
| 路由 → 引擎 | `Router::owner_lookup()` → `OwnerLookup` | 解析逻辑条件及本地规则集时汇总需求。`None` 跳过查询，`Uid` 只读套接字表，`Process` 再按 inode 查进程 |
| 平台 → 路由 | `Platform::owner(source, original_target, network, inspect_process)` → `Option<SocketOwner>` | 阻塞工作线程查找。`uid` 为内核套接字 UID，`path` 和 `name` 分别可缺失。引擎把路径写入 `Context.process`，显式传名称和 UID 给 `Router::matched`。TUN 传入 Fake-IP 还原前的目标地址，域名目标无原始 IP 时传 None |
| 路由 → 组 | Context → 目标名称 | 规则按序首个命中。还原域名时 ip=None，禁止提前解析。无命中拒绝 |
| 组 → 出站 | 递归 select → 单节点 | 引用和环在启动时检查，选择只作用于新连接。DIRECT 通过 `Resolver::direct_addresses` 本地解析域名，遵循 `dns.ipv6` 和 `dns.prefer`。直接传入 IP 时跳过解析 |
| 控制面 | Control → 组快照、选择、缓存清除、流量 | 共享同一状态；响应与日志排除密钥和认证配置 |

错误由调用链返回，不允许代理失败时自动改走 DIRECT。通过 `cargo test --workspace` 验证共享接口，运行回环测试核对域名、端口、入站名、组切换与清缓存后的拒绝行为。

## 认证、关闭与配置切换

- 配置层按认证顺序构造入站账号映射。协议层认证通过后写入 `Flow.user` 索引。内联用户在映射中保留空位。引擎校验索引，在出站流外包裹共享计量器。协议层只传索引，控制器只接收公开快照。
- TCP 中继持有 `open_tcp` 返回的令牌，在取消和双向复制之间等待。单向 EOF 继续读取另一方向。UDP 的 send 与 recv 均监听取消。会话销毁时一次性合并统计，取消请求本身不重复计费。
- `Router::matched` 同时返回实际目标和规则元数据。`Groups::chains` 在一次读锁下解析完整链。连接存储建连时的选择。组写入与运行实例替换串行，先同步临时文件再原子替换并发布内存选择。
- 控制器由当前运行实例提供。新实例准备和绑定完成后再取消旧实例的转发任务。重载失败时恢复旧服务。普通 DNS 清理同时使 DIRECT 和上游引导缓存失效，Fake-IP 租约单独清理。

## 脚本选路和统计

`Router::new` 按 `data-dir` 解析脚本，在首次遇到 `LUA` 时创建一个 LuaJIT VM，按规范路径复用闭包。静态条件与脚本按配置顺序执行。脚本返回 `true` 命中声明目标，返回非空字符串由引擎解析实际目标，`nil` 和 `false` 继续匹配。`try_select` 将脚本异常和非法结果作为错误返回。仅返回 `Option` 的 `select` 和 `select_with_owner` 将这些错误映射为 `REJECT`。元数据见[配置说明](../getting-started/configuration.md#luajit-选路)。

引擎在解析策略组后为每条出站 TCP 连接或 UDP 会话创建一个 `Meter`。成功写出和读回的应用负载分别计入上传和下载。`Meter` 释放时将明细转入按入站、实际出站聚合的历史累计值。内置 DNS 劫持在创建计量器前处理。

## HY2、VLESS、SS 和 SS2022 协议后端

节点经 `Node::decode` 交给 `calibox-hy2`、`calibox-dirtls` 或 `calibox-ss` 的类型化配置。入站校验和出站构造都在本进程执行。`--check` 不绑定协议监听端口。认证数据只交给对应适配器，错误和控制器响应排除参数原文。

HY2 入站将 QUIC 对端、VLESS 入站将 TCP 对端写入 `Flow.source`。各出站独立持有连接或重试状态。dirtls 负责 ClientHello 解析和回落决策，`calibox-reality` 负责记录层和握手，Tokio 适配器负责套接字读写。回落继续使用原节点，路由不自动降级到 DIRECT。

## 出站拨号链

`src/dialer.rs` 给节点表提供稳定的 `Handler`。每次调用 `connect` 或 `associate` 时读取一次当前节点，后续的握手、重拨和协议复用都持有固定的上游。适配器通过 `calibox_transport::Dialer` 调用上游的 `Handler`，目标是本级服务器或中继地址。每个内部拨号使用独立的逻辑入口名，来源为占位端点，避免复用同一个 XUDP 来源。内部拨号跳过业务选路与计量。

选择操作与运行实例替换共用写入互斥。先校验并构造完整链路，可见组成功持久化后再发布拨号快照。只有上游路径完全相同的节点保留旧实例。上游改变时同步重建依赖它的节点，隔离 HY2 连接和 VLESS XUDP 池。转发过程中不跨异步等待持有图锁。

## UDP 会话与资源生命周期

`udp::Datagram` 持有一个固定目标的双向通道。`send` 与 `recv` 分离，`recv` 必须允许取消。新建会话时还原域名、选路和选组。组切换和 DNS 清缓存影响新会话。DNS 拦截和只实现 `exchange` 的处理器继续逐次应答。

`Datagram::reply_peer()` 可返回最近一次接收的真实来源。计量包装要透传它。`Sessions::set_reply_peer` 只改回包键，不能改会话索引。XUDP 对每个目标独立调用 `Handler::associate`。认证成功后可通过 `Handler::udp_endpoint` 申请按入站、用户序号、GlobalID 和地址族隔离的 DIRECT 映射。同一出站节点仅为入站名、用户序号和客户端端点相同的 IP 目标复用隧道。

Linux 的 `Handler::direct_tcp` 默认拒绝内核复制。引擎仅在统计包装内为裸 DIRECT TCP 时提供借用的 socket 和 Meter，带账号或协议包装的流继续走 `AsyncRead` / `AsyncWrite`。每批 splice 写入完成时计量，整个任务仍受 `open_tcp` 的取消令牌控制。

SS 和 SS2022 由 `calibox-ss` 按客户端地址、可选会话 ID 和目标地址维护 UDP 会话，复用 `Handler::associate`。SS2022 另对数据包序号维护重放窗口。

TUN、SOCKS5 和 HY2 入口使用 `udp::Sessions`。TUN 以端点对为键，SOCKS5 以控制连接内的客户端地址和目标头为键，HY2 以 QUIC 连接内的会话 ID 和目标为键。HY2 出站把同一 `Flow` 的 `inbound`、`user`、`source` 下发往数字 IP 目标的关联并入一个会话 ID，入站再按该 ID 调用 `Handler::udp_endpoint`。每个会话排队 32 个数据报，表内共享 256 个回包槽。满载时丢弃超额输入。建连和发送限制 15 秒，默认空闲 60 秒释放，HY2 入站可覆盖。入口结束会取消其全部中继任务。每个 SOCKS5 控制连接最多 64 个会话，每个 HY2 入站连接和每张 TUN 会话表最多 256 个。

## Linux 自动路由

根程序在构建节点前配置进程级 `routing-mark`。出站通过 `calibox_transport::net::connect` 或在连接前调用 `mark`。Linux TUN 管理策略的生命周期，在释放设备前逆序删除本实例添加的规则和路由。路由策略仅对启用 `auto-route` 的地址族生效。系统解析器的例外见[配置](../getting-started/configuration.md#平台接入)。


## UDP 缓冲与 Unix 资源压力

`udp::recv_packet` 先等可读，在同步 `try_recv` 内借用每线程 65535 字节暂存区。遇到 `WouldBlock` 回到可读等待。离开借用后仅持有实际报文长度的 `Vec`。SOCKS5 保留控制连接检测和非法帧过滤，在自有报文中去掉首部。`Datagram`、`Association` 与会话队列接口保持原有所有权模型。

数据面 TCP 入口使用 `net::accept` 与 `net::listen_tcp_with_interface`，出站 TCP 走 `net::connect_with_tfo_and_bind` / `net::connect_addresses_with_bind`，出站 UDP 走 `net::udp_socket_with_bind`，SOCKS5 入站关联与 UDP 监听走 `net::bind_udp_with_interface` / `net::std_udp_listener_with_interface`。`net::BindOptions` 统一封装 `interface-name`（Linux/Android `SO_BINDTODEVICE`、macOS `IP_BOUND_IF`/`IPV6_BOUND_IF`、Windows `IP_UNICAST_IF`/`IPV6_UNICAST_IF`）与单/双栈 `bind-address`（Linux/Android 出站绑定源 IP 的 TCP 套接字启用 `IP_BIND_ADDRESS_NO_PORT`）；单栈 `bind-address` 严格过滤远端候选地址族，无同族地址时返回 `AddrNotAvailable` 而不跨族回退；`enable-endpoint-independent-nat` 以 `(客户端源, 地址族, BindOptions)` 隔离共享 DIRECT UDP 映射。Unix 运行中遇到 EMFILE、ENFILE、ENOBUFS、ENOMEM 时共享 250 ms 截止时间。accept 在截止前等待，新的出站创建返回 `WouldBlock`。首次失败的创建操作返回原始错误，已建立的流继续服务。中断、连接中止重试，其他 accept 错误向调用者传递。启动时的监听绑定错误仍按启动失败处理。控制器由 axum 接受连接。

## VpnService ABI v1

`calibox_run_v1` 入口和回调布局以 C 头文件 为准。ABI 表按值复制，宿主保证上下文可并发访问，停止后最后一个引用释放时调用 `release`。注册保护回调的守卫覆盖整个 Tokio 运行时，重复启动返回冲突。回调在持锁区外执行。TCP 在 connect 前、UDP 在首次发送前调用 protect。宿主只借用 fd，拒绝时本次拨号失败。UID 由原始四元组与协议号定位，只有进程规则需要包名。DNS 截获先于进程规则。接口使用说明见 [Android](../getting-started/configuration.md#vpnservice-宿主)。

## HY2 拥塞协商

Quinn 工厂按连接创建发送控制器。认证前使用标准 BBR，成功后用 `Hysteria-CC-RX` 协商。`clone_box` 只在同一连接的快照间共享原子速率，ACK、丢包、RTT 和 MTU 记录由活动控制器更新。pacing 输入为 B/s，metrics 输出为 bit/s。窗口取两倍带宽时延积、4 ms 发包量和四个 MTU 的最大值，突发预算交给锁定的 Quinn pacer。详见[速率配置](../getting-started/configuration.md#hy2-brutal)。

## TUN UDP 回包来源

`Datagram::reply_peer()` 对应最近一次成功的 `recv`，默认 `None` 保留原目标。`Sessions::set_reply_peer` 只更新返回队列中该包的地址副本，查表键保持原始四元组。TUN 通过 `Handler::associate` 先完成选路，只有无账号的 DIRECT 数字地址参与共享。TUN 和 XUDP 中，已知来源按原目标计量。第三方回包在共享端点内选择同族活跃目标中 `SocketAddr` 最小的一条计量，应用仍收到实际来源。`same_reply_family` 区分 IPv4、IPv4 映射的 IPv6 地址和原生 IPv6，缺少对应目标时丢弃该回包。多个数字目标共享 XUDP 隧道时，未带来源地址的报文无法确定归属，直接丢弃。
