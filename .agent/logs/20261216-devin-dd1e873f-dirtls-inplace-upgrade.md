# Devin / dd1e873f / DirTLS 原地升级连接复用核对
状态：待集成
分支：fix/dirtls-inplace-upgrade
基线：main 0823735
依赖：无
范围：crates/dirtls/src/upgrade_tests.rs、crates/dirtls/README.md、docs/development-log.md、docs/debug-log.md。不改公共配置、VLESS encryption 和 XUDP。

## 2026-12-16T18:20+08:00

- 目标与分工：核对 TLS 1.2/HRR 源站的原地升级是否复用客户端到代理和代理到源站两条 TCP。Go fork 对照由主会话负责。
- 现状：原地升级已由 a4572732 第二阶段实现（crates/reality/src/in_place.rs、crates/dirtls/src/lib.rs 出站 `relay` 与入站 `accept`、vless.rs `upgraded`），未重复实现。

## 2026-12-16T18:40+08:00

- 核对结论：客户端到代理只拨一次（失败时才重拨 REALITY），服务端复用 `open_tcp` 的源站连接，源站只收到一次原始 ClientHello，已读响应经 Vision 无损送达，TLS 1.3 仍裸拼接。未发现复用缺陷，协议实现未改。
- 改动及原因：upgrade_tests.rs 的 `flow` 拆出 `flows(.., count)`，`Outcome` 增加 `origin`（源站收到的连接和 ClientHello 数）、`target`（REALITY 目标接受数）；四个已有用例补断言；新增 `repeated_flows_keep_upgrading_in_place`。同步 crates/dirtls/README.md、docs/development-log.md、docs/debug-log.md。接口和配置无变化。
- 验证命令与结果：`cargo test -p calibox-dirtls --locked upgrade_tests` → 7 passed；`cargo fmt -p calibox-dirtls -- --check` 无输出；`git diff --check` 通过。
- 未测项：全量测试、clippy、tests/interop/native.py、Go fork 对端（主会话负责）。源站首包分段到达未单独覆盖。
- 待办与交接：未推送。交付相对 0823735 的 bundle，由集成者合入。
