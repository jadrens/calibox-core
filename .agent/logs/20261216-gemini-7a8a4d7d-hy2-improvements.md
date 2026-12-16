# gemini / 7a8a4d7d / HY2 Fullcone, Port Hopping, Masquerade & Built-in DNS Resolution
状态：待集成
分支：feat/hy2-fullcone-hop-masq
基线：main (80a727a)
依赖：无（未触碰 feat/client-tcp-splice 正在修改的 `crates/core/src/{lib.rs,splice.rs}`、`crates/dirtls/src/lib.rs`、`crates/inbound/src/tproxy.rs`、`crates/tun/src/{stack.rs,redirect.rs}`、`src/{engine.rs,sniff.rs,stats.rs}`）
范围：crates/core/src/net.rs、crates/dns/src/{lib.rs,server.rs}、src/lib.rs、crates/hy2/src/{auth.rs,client.rs,hop.rs,masquerade.rs,options.rs,server.rs,udp.rs}、crates/hy2/tests/protocol.rs、crates/hy2/README.md、docs/configuration.md

## 2026-12-16T18:45+08:00

- 目标与分工：
  1. HY2 UDP Fullcone（客户端保留 `packet.address` 并通过 `Datagram::reply_peer()` 返回；服务端按 HY2 `session` 复用共享 Fullcone UDP socket，支持第三方回包）。
  2. HY2 Port Hopping 本地 UDP socket 轮换（每次 hop 分配新的本地 UDP socket / 临时端口，遵循 `calibox_transport::net` 的 fwmark / Android protect，并平滑交接）。
  3. HY2 Masquerade & 0-RTT 改进（新增 `masquerade.type: file` 静态文件服务；升级 `masquerade.type: proxy` 支持上游连接复用与 WebSocket 升级；核查并优化 0-RTT ticket 持久化与 Chrome Parrot `max-idle-timeout` 处理，同步文档）。
  4. 服务端域名解析接入内置 DNS（在 `calibox_transport::net` 提供共享 resolver hook，支持 `dns.proxy-server-nameserver`，并在 `crates/hy2/src/client.rs` 与 `src/lib.rs` 接入，避免直接 `tokio::net::lookup_host` 导致 TUN DNS 回环，同时避免与 `feat/client-tcp-splice` 冲突）。
- 改动及原因：
  - `crates/hy2/src/udp.rs`、`crates/hy2/src/server.rs`：客户端 `Association` 保留每帧真实 `packet.address`，按地址族过滤并通过 `Datagram::reply_peer()` 返回（域名目标保持返回 `None` 以兼容 Fake-IP）；服务端将 UDP 会话改为按 HY2 `session` 复用 `handler.udp_endpoint(...)`，通过 `Sessions::set_reply_peer` 回写实际回包源地址，实现 Fullcone 第三方回包。
  - `crates/hy2/src/hop.rs`、`crates/hy2/src/client.rs`：`hop::Client` 接入 `SocketFactory`（经 `calibox_transport::net::udp_socket` 绑定，自动继承 Linux fwmark / Android protect），每次 hop 分配新本地 UDP socket 并保留旧 socket 短暂排空（5s 宽限、最多 2 个），同时唤醒 `recv_waker` 并在 `ClientPoller` 切换代际时重建 `UdpPoller`，确保活跃 QUIC 连接不中断。
  - `crates/hy2/src/options.rs`、`crates/hy2/src/auth.rs`、`crates/hy2/src/masquerade.rs`：新增 `masquerade.type: file` 静态目录服务（支持 GET/HEAD、`index.html`、常见 MIME `Content-Type`、64 KiB 流式发送，阻止 `..`/反斜杠/NUL/符号链接越界）；升级 `masquerade.type: proxy` 增加 HTTP/1.1 上游连接池（最多 16 条空闲连接、30s TTL、无请求体 stale 连接自动重试一次）及 `Upgrade: websocket` 双向升级转发；核查 0-RTT rustls 进程内会话票据复用机制与 Chrome Parrot 30s `max-idle-timeout` 行为，并在 `keep-alive-period >= 30s` 时发出配置告警。
  - `crates/core/src/net.rs`、`crates/dns/src/{lib.rs,server.rs}`、`src/lib.rs`、`crates/hy2/src/client.rs`：在 `calibox_transport::net` 新增全局 `HostResolver` hook（`set_resolver` / `resolve_host`，IP 字面量直通，未配置时回退系统 DNS）；在 `calibox-dns` 新增 `proxy-server-nameserver` 与 `Resolver::proxy_server_addresses`（过滤 Fake-IP 池），于 `Services::publish()` 注册并在 `crates/hy2/src/client.rs` 替换直接 `tokio::net::lookup_host` 调用。
  - `crates/hy2/tests/protocol.rs`、`crates/hy2/src/hop.rs`、`crates/core/src/net.rs`：补充单元测试与环回集成测试，覆盖 Fullcone 第三方回包、hop 本地 UDP 端口轮换与旧 socket 排空、`masquerade.type: file`、proxy 连接复用与 WebSocket 升级、以及自定义 resolver hook 解析。
  - `crates/hy2/README.md`、`docs/configuration.md`：更新上述能力说明，并明确标注尚未实现范围（跨进程 0-RTT 持久化、ECH、mTLS、自定义 ALPN、finalmask）。
- 验证命令与结果（于 `aric` 在 `systemd-run --user` + `CPUQuota=800%` / `MemoryHigh=8G` / `MemoryMax=10G` 约束下执行）：
  - `cargo fmt --all --check`：通过
  - `cargo clippy -p calibox-hy2 -p calibox-transport -p calibox-dns -p calibox-core --all-targets --offline -j 6 -- -D warnings`：通过（0 warnings）
  - `cargo test -p calibox-transport -p calibox-hy2 -p calibox-dns --offline -j 6`：全部通过（共 102 passed, 0 failed：`calibox-transport` 3，`calibox-hy2` unit 35 + loopback 8 + protocol 17，`calibox-dns` unit 30 + transports 9）
- 待办与交接：
  - 待主线集成；`dirtls` 等其他出站后续可直接复用 `calibox_transport::net::resolve_host`（本次为避免与 `feat/client-tcp-splice` 冲突未修改 `crates/dirtls/src/lib.rs`）。
