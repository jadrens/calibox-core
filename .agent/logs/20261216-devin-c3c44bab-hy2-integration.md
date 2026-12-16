# devin / c3c44bab / HY2 Fullcone、端口轮换、伪装与内置 DNS 集成
状态：待集成
分支：fix/hy2-integration
基线：main (9bac650)
依赖：feat/hy2-fullcone-hop-masq (d42f21e，分叉点 80a727a)，交付见 [gemini 7a8a4d7d](20261216-gemini-7a8a4d7d-hy2-improvements.md)。先合并该分支，再在本分支修复
范围：crates/hy2/src/{udp.rs,client.rs,server.rs,masquerade.rs}、crates/hy2/tests/protocol.rs、crates/hy2/README.md、src/{lib.rs,engine.rs}、docs/{configuration.md,contracts.md,development-log.md,debug-log.md}

## 2026-12-16T19:20+08:00

- 目标与分工：受 2c12c71c 委托独立审核并合并 feat/hy2-fullcone-hop-masq。核对正常入口、UDP Fullcone 与会话归属、端口轮换旧 socket 生命周期、文件/WS 伪装、内置 DNS 与 reload 生命周期、文档支持范围。只修确定的功能问题。不推送、不开 PR。
- 改动及原因：从 9bac650 建 fix/hy2-integration，`git merge --no-ff feat/hy2-fullcone-hop-masq`，仅 docs/configuration.md 自动合并，无冲突，双方历史保留。
- 验证命令与结果：合并后 `cargo test -p calibox-hy2 -p calibox-transport -p calibox-dns`，dns 30+9、hy2 35+8+17、transport 3，全部通过。

## 2026-12-16T20:10+08:00

- 审核结论：正常入口与认证、端口轮换旧套接字保留与回收、文件/WS 伪装、`proxy-server-nameserver` 回退与 reload 发布（含回滚重新发布）按代码与现有测试核对，未发现确定缺陷。
- 改动及原因：HY2 出站每个关联用一个新 `session`，入站按 `session` 建 Fullcone 端点，同一本地端点的第二个目标得到另一个外部端口。`crates/hy2/src/udp.rs` 改为 `(inbound, user, source)` 相同的数字 IP 目标共用会话，回包按来源分发，未知来源交给同族最小目标；域名目标和同目标重复流保持独立会话。`crates/hy2/src/client.rs` 传入来源键。同步 `crates/hy2/README.md`、`docs/{configuration.md,contracts.md,development-log.md,debug-log.md}`。
- 验证命令与结果：扩展后的 `udp_fullcone_shares_endpoint_and_preserves_third_party_reply_peer` 在修复前失败（第二目标外部端口不同），修复后通过。`cargo test -p calibox-hy2 -p calibox-transport -p calibox-dns` 通过（dns 30+9，hy2 35+8+17，transport 3）；`cargo fmt --all -- --check`、`git diff --check` 通过；`cargo clippy -p calibox-hy2 --all-targets` 0 警告，根程序 `cargo check` 通过。
- 局限：未跑全工作区测试；未与官方 Hysteria 2 对端互通；`GET /configs` 的 `dns` 未列出 `proxy-server-nameserver`，未改；进程级解析器在进程退出前不清除。
- 交接：`/home/ubuntu/calibox-hy2-integrated.bundle`（`fix/hy2-integration ^9bac650 ^d42f21e`）交 2c12c71c 做最终整合、推送与分支清理。未推送，未开 PR。

## 2026-12-16T20:40+08:00

- 目标与分工：2c12c71c 复核 `223918a` 指出共享会话后各关联的 `packet_id` 各自从 0 起，对端按 `(session, packet_id)` 重组分片，两个目标的大包会互相冲突。本轮只改 `crates/hy2/src/udp.rs` 与本日志；主线开发/调试日志和 DNS 修复由 2c12c71c 负责。
- 改动及原因：出站 `Route::Shared` 持有该会话的 `Arc<AtomicU16>`，并入会话的关联共用它取号（跳过 0）；独立会话各有自己的计数器。会话归属逻辑移入 `Table::attach` 以便单测，行为不变。入站 `crates/hy2/src/server.rs` 未改：回包已由每连接一个 `packet_id` 在同一 select 分支内串行发送，跨会话也不重复。
- 验证命令与结果：新增 `udp::tests::flows_sharing_a_session_share_packet_ids`（同会话交替取号为 1、2、3，独立会话从 1 起，回绕跳过 0）。`cargo test -p calibox-hy2` 通过（单元 36，loopback 8，protocol 17）；`cargo fmt --all -- --check`、`git diff --check`、`cargo clippy -p calibox-hy2 --all-targets` 0 警告。
- 局限：冲突需要分片交错或丢失才出现，未做端到端复现，只有取号单测和既有 Fullcone 回环测试。
- 交接：`/home/ubuntu/calibox-hy2-fragments.bundle`（`fix/hy2-integration ^223918a`）。未推送，未开 PR。
