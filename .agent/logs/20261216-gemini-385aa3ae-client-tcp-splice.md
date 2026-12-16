# gemini / 385aa3ae / client-tcp-splice
状态：待集成
分支：feat/client-tcp-splice
基线：main (9b80a0c)
依赖：无
范围：crates/core/src/{lib.rs,splice.rs}、crates/dirtls/src/{lib.rs,upgrade_tests.rs}、crates/dirtls/README.md、crates/inbound/src/tproxy.rs、crates/tun/src/{stack.rs,redirect.rs}、crates/proxy/src/{lib.rs,socks.rs}、src/{engine.rs,sniff.rs,stats.rs}、docs/configuration.md

## 2026-12-16T18:38+08:00

- 目标与分工：
  打通 Linux 客户端侧 TCP `splice(2)` 零拷贝通路，同时完整保留 `dirtls` `guard::Tracker` 熔断观察、嗅探（sniffer）、连接统计（`Stats`）与取消令牌（`CancellationToken`）。
- 改动及原因：
  1. `crates/core/src/splice.rs`、`crates/core/src/lib.rs`：新增 `splice::shutdown_write`、`TcpReply<'a> { ok, err }`、`Handler::relay_tcp` 与 Linux 专用 `Handler::relay_direct_tcp`，让拥有真实内核 `TcpStream` 的客户端入站能够把原始 socket 直接交给出站零拷贝接管，同时完整保留 SOCKS5 成功/失败应答语义。
  2. `crates/dirtls/src/lib.rs`：将 `prefix()` 泛化到任意 `AsyncRead + Unpin` 并支持预读嗅探前缀字节；新增 Linux 直通路径 `Outbound::dial_tcp` / `Outbound::spliced_tcp` / `Outbound::relay_tcp_direct`，移除直通时的中间 `tokio::io::duplex` 内存管道。下行在写完 `ServerHello` 后立即进入内核 `splice(2)`；上行两阶段切换（阶段 1 用户态喂给 `guard::Tracker`，一旦判定 `Verdict::Healthy` 立即切入内核 `splice(2)` 零拷贝），并在每次搬运时原子累加到 `Meter`。
  3. `src/stats.rs`、`src/sniff.rs`、`src/engine.rs`：新增 `stats::wrap_with_meter`、`sniff::sniff_tcp_prefix` 与 Linux `Engine::relay_tcp`，在真实入站 `TcpStream` 上直接完成可选嗅探、规则路由、连接登记与取消令牌监控；命中 `dirtls`（无 `dialer-proxy` 与账号限额）或 `DIRECT` 时直接走内核 `splice(2)` 零拷贝，其余出站、DNS 拦截或带限额账号无缝回退到 `copy_bidirectional`。
  4. `crates/inbound/src/tproxy.rs`、`crates/tun/src/{stack.rs,redirect.rs}`、`crates/proxy/src/{lib.rs,socks.rs}`：将 TPROXY、TUN `auto-redirect` 与 SOCKS5/Mixed 的 SOCKS5 CONNECT 接入 `relay_tcp`，SOCKS5 携带 RFC 1928 成功/失败 `TcpReply`。
  5. `crates/dirtls/src/upgrade_tests.rs`：新增 3 项 Linux 回环测试（`client_splice_tests`），覆盖 128 KiB 双向大流量两阶段 `splice(2)` 与 `Meter` 精确计数、预嗅探 `prefix` + SOCKS5 `TcpReply` 写入、以及 `guard::Tracker` 遇到 `bad_record_mac` 时的熔断器触发。
  6. `crates/dirtls/README.md`、`docs/configuration.md`：更新客户端 Linux `splice(2)` 架构说明与适用入站说明。
- 验证命令与结果：
  在 `aric` 上经 `systemd-run --user`（`CPUQuota=800%`、`MemoryHigh=8G`、`MemoryMax=10G`）依次执行：
  - `cargo fmt --all --check`：通过
  - `cargo clippy --workspace --all-targets --offline -j 6 -- -D warnings`：通过（0 警告）
  - `cargo test --offline -j 6 -p calibox-dirtls -p calibox-transport -p calibox-proxy -p calibox-inbound -p calibox-tun`：全部通过（`calibox-dirtls` 47 passed 含 3 项新增 `client_splice_tests`、`calibox-inbound` 2 passed / 1 ignored、`calibox-proxy` 9 passed、`calibox-transport` 2 passed、`calibox-tun` 17 passed / 1 ignored）
  - `cargo test --offline -j 6 --test contract --test sniffer`：全部通过（`contract` 3 passed、`sniffer` 1 passed）
- 待办与交接：分支 `feat/client-tcp-splice` 已通过全量检查并完成提交，可随时并入 `main`。
