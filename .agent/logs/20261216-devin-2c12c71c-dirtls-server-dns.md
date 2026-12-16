# Devin / 2c12c71c / DirTLS 代理服务器域名解析
状态：已完成
分支：fix/dirtls-server-dns
基线：main 8d40a38
依赖：[HY2 原交接](20261216-gemini-7a8a4d7d-hy2-improvements.md) 与 [HY2、客户端 TCP splice 集成](20261216-devin-2c12c71c-hy2-splice-integration.md)，均已进入 main。
范围：crates/dirtls、crates/outbound、crates/dns/README.md、tests/splice.rs、模块文档、配置说明及开发与调试日志。

## 2026-12-16T21:26+08:00

- 两处直拨仍将代理服务器域名交给系统解析。计划将普通和原始 TCP 连接统一到 dial_tcp，从引擎按出站注入 HostResolver。上游拨号器接收原域名。
- 本机 main 干净，较远端 e96e3fc 多四项已合并修复及各自的合并提交。工作树独立，保留这些历史。

## 2026-12-16T21:30+08:00

- 基线 CLI 加入 `edge.invalid` 后等待 DNS 查询超时。修改 `crates/outbound/src/lib.rs` 和 `crates/dirtls/src/{config,lib}.rs`，用每个引擎持有的解析器统一普通及 Linux 原始 TCP 直拨。Tokio 接受地址切片，复用 `connect_with_tfo`。核对 XUDP 两条路径均经 `node.dial()`。
- `tests/splice.rs` 重跑通过。`upgrade_tests.rs` 增加直连重拨、IP 绕过及上游原域名断言，按连接数核对解析次数。模块和配置文档、开发与调试日志同步。
- Linux `cargo test --offline --locked -j 6 -p calibox-core -p calibox-dirtls -p calibox-transport -p calibox-reality --lib --test splice --test dialer --quiet` 通过 189 项，`cargo fmt --all -- --check`、`git diff --check` 通过。未跑全工作区、跨平台或外部互通，CLI 回环覆盖至原始 TCP 建连和控制器断开。
- 从 `8d40a38` 合入主线，推送并验证远端包含修复后清理已合入分支，保留独立工作树。
