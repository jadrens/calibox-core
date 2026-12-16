# XUDP Reuse Modes (`source` & `multi-session`)

- **Agent**: gemini-385aa3ae
- **Branch**: `feat/xudp-reuse-mode`
- **Worktree**: `../calibox-xudp-reuse`
- **Base Commit**: `0823735`
- **Status**: 待集成
- **Created**: 2026-12-16

## 目标与范围
在 `calibox-dirtls` 中为出站新增 `xudp-reuse-mode`（`source` / `multi-session`）及 `xudp-max-sessions` 配置，并同步增强服务端 `vless::Xudp::serve` 对多 `SessionID` XUDP/Mux 帧（`New`/`Keep`/`End`/`KeepAlive`）的支持：
- `source`（默认）：对齐 Xray 的按本地源地址复用语义，同一 `(inbound, user, source)` 的 IP 目标与首个域名目标共享隧道并携带 `GlobalID`（FullCone）；仅在同源端口并发出现多个不同域名时才为额外域名拆独立隧道以避免回包串线。
- `multi-session`：在单条 VLESS/REALITY Mux 隧道上为每个 UDP 关联分配独立 `SessionID`（`0..=65535`），按 `SessionID` 精确分发回包（支持 Fake-IP 多域名与多源端口共享连接），会话关闭时发送 `End` 帧释放槽位；支持通过 `xudp-max-sessions`（默认 16，范围 `1..=65535`）设置单条底层隧道承载的固定最大 session 数，满额后自动扩展新隧道。
- 服务端 `vless::Xudp::serve` 支持同一条 VLESS Mux 连接上的多 `SessionID` 并发与按 `End` 帧独立关闭会话，同时完全向后兼容单 `SessionID` XUDP 客户端。

## 实际修改文件
- `crates/dirtls/src/config.rs`
- `crates/dirtls/src/vless.rs`
- `crates/dirtls/src/xudp.rs`
- `crates/dirtls/README.md`
- `docs/configuration.md`
- `.agent/logs/20261216-gemini-385aa3ae-xudp-reuse-mode.md`

## 变更日志
- 2026-12-16: 创建 `feat/xudp-reuse-mode` 分支与 worktree，登记协作日志，开始实现。
- 2026-12-16: 完成 `xudp-reuse-mode`（`source` / `multi-session`）、`xudp-max-sessions` 配置校验、多 `SessionID` 服务端/客户端复用与回环测试，更新文档；`cargo fmt --all --check`、`cargo clippy -p calibox-dirtls -p calibox-reality -p calibox-inbound --all-targets --offline -j 6 -- -D warnings`、`cargo test -p calibox-dirtls -p calibox-reality --offline -j 6`（31 + 73 = 104 tests）全部通过，状态更新为 `待集成`。
