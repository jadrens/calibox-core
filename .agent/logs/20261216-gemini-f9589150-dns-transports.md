# Gemini / f9589150 / DNS 上游传输协议支持（UDP/TCP/DoT/DoH/DoQ）
状态：待集成
分支：feat/dns-transports
基线：main (db35933)
依赖：无
范围：crates/dns/（Cargo.toml、README.md、src/、tests/transports.rs）、crates/config/src/lib.rs、src/engine.rs、docs/configuration.md、Cargo.lock

## 2026-12-16T11:51+08:00

- 目标与分工：为 `calibox-dns` 增加完整的上游 DNS 传输协议支持，覆盖 `udp://`（及裸 IP / `ip:port`，含 `TC=1` 自动回退 TCP）、`tcp://`（DNS-over-TCP，2 字节长度前缀）、`tls://`（DoT，RFC 7858，ALPN `dot`）、`https://` / `http://`（DoH，RFC 8484，`POST application/dns-message`）、`quic://`（DoQ，RFC 9250，ALPN `doq`）及 `system` 系统解析器；支持 `dns.nameserver` 与 `dns.default-nameserver`（bootstrap，仅允许 IP 或 `system` 避免解析环路），接入 `Resolver::exchange`（过滤域名、禁用 Fake-IP 时的劫持查询及非 A/AAAA 记录转发）与 `Resolver::direct_addresses`（DIRECT 域名解析）。在独立 worktree `../calibox-dns-transports` 的 `feat/dns-transports` 分支开发。
- 改动及原因：开工前已核对 `git status --short --branch`、`git branch --list`、`git worktree list` 与 `.agent/logs`，确认 `main`（`db35933`）干净且无并行 DNS 改动；已按新规范创建独立分支与工作树并登记本日志。
- 验证命令与结果：待实现后通过 `systemd-run --user --scope` 限额执行格式、Clippy 与回环测试。
- 待办与交接：实现 `crates/dns/src/upstream.rs` 与集成测试，并同步更新配置与文档。

## 2026-12-16T12:08+08:00

- 目标与分工：完成全部上游 DNS 传输协议编码、配置集成、回环测试与文档更新，准备在 `feat/dns-transports` 分支提交交付。
- 改动及原因：
  - `crates/dns/Cargo.toml`：引入工作区 `Cargo.lock` 已有锁定依赖（`bytes`、`http`、`http-body-util`、`hyper`（`client`/`http1`）、`hyper-util`、`quinn`（`runtime-tokio`/`rustls-aws-lc-rs`）、`rustls`、`rustls-pki-types`、`tokio-rustls`、`url`、`webpki-roots` 及 dev 依赖 `rcgen`、`hyper` `server`）。
  - `crates/dns/src/upstream.rs`：实现 `UpstreamPool` 及 6 种传输：
    - `udp://`（含裸 IP / `IP:port`、`calibox_core::net::mark` 与 `TC=1` 自动回退 TCP）；
    - `tcp://`（RFC 1035 两字节长度前缀、`calibox_core::net::connect`）；
    - `tls://`（DoT，RFC 7858，ALPN `dot`，支持 `sni`/`ca`/`skip-cert-verify`）；
    - `https://` / `http://`（DoH，RFC 8484，`POST application/dns-message`，默认路径 `/dns-query`，请求 ID 置 0 并还原）；
    - `quic://`（DoQ，RFC 9250，ALPN `doq`，`calibox_core::net::mark`，两字节长度前缀，请求 ID 置 0 并还原）；
    - `system`（显式回落本机解析器）。
    - 支持 `default-nameserver`（仅允许 IP 或 `system`）引导解析域名型 `nameserver`（300s 内存缓存，`flush_dns` 一并清空），以及多上游并发查询与非 `SERVFAIL` 优先故障转移。
  - `crates/dns/src/lib.rs` & `crates/dns/src/server.rs`：`Config` 新增向后兼容的可选字段 `nameserver`、`default-nameserver` 与 `Config::resolve_paths`；`Resolver::new` 启动时即校验全部上游 URL 与 CA 文件；`Resolver::direct_addresses` 与 `Resolver::exchange` 接入异步上游查询，并对返回结果做 Fake-IP 网段泄露过滤与 `ipv6: false` 裁剪。
  - `crates/config/src/lib.rs` & `src/engine.rs`：YAML 加载时调用 `cfg.dns.resolve_paths(base)` 解析相对 `ca=` 路径；`GET /configs` 快照补充 `dns.nameserver` 与 `dns.default-nameserver`。
  - `crates/dns/tests/transports.rs`：新增 7 项回环集成测试，覆盖配置校验、UDP + `TC=1` TCP 回退、TCP、DoT（自定义 CA / `skip-cert-verify` / 拒绝非法自签）、DoH（HTTPS 与 HTTP）、DoQ、`default-nameserver` 引导、并发故障转移、TXT 记录转发与 Fake-IP 泄露过滤。
  - `crates/dns/README.md` & `docs/configuration.md`：同步更新参数表、协议说明、示例与验证说明。
- 过程中的问题与修复：
  - `upstream.rs` 初版 `exchange_group` 与 `resolve_target` 相互递归触发 `E0391`；拆分为非递归的 `exchange_bootstrap_group` + `exchange_with_addrs` 后静态 `Send` 且消除递归。
  - `url::Url::parse` 对非特殊 scheme（`udp://`/`tcp://`/`tls://`/`quic://`）会将 IPv4 解析为 `Host::Domain`，在 `parse_upstream` 中补充 `domain.parse::<IpAddr>()` 识别后修复。
  - 修正 `clippy::type_complexity`（引入 `BootstrapCache` 类型别名）。
- 验证命令与结果（均通过 `systemd-run --user --scope -p CPUQuota=1120% -p MemoryHigh=8G -p MemoryMax=10G` 限额执行）：
  - `cargo fmt -p calibox-dns -p calibox-config -p calibox --check`：通过。
  - `cargo clippy -p calibox-dns --all-targets --offline -j 10 -- -D warnings`：通过（0 warnings）。
  - `cargo clippy -p calibox-config --all-targets -j 10 -- -D warnings`：通过（0 warnings）。
  - `cargo test -p calibox-dns --offline -j 10`：全部通过（单元测试 30/30，耗时 0.14s；传输集成测试 7/7，耗时 0.05s）。
- 待办与交接：
  - 本分支 `feat/dns-transports` 位于独立 worktree `../calibox-dns-transports`，已具备合入 `main` 条件。
  - 未测项：未在本分支运行完整 `cargo test -p calibox --test contract`（依赖根 crate 全量编译，合并到 `main` 时可由集成者统一跑全量契约与回归测试）。
  - DoH 当前使用 HTTP/1.1 over TLS（工作区 `Cargo.lock` 未锁定 `h2`）；若后续需要 HTTP/2 DoH，引入 `hyper` `http2` feature 即可平滑扩展。
