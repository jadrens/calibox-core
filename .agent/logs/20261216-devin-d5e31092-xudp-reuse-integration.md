# Devin / d5e31092 / XUDP 复用模式审核与集成
状态：待集成
分支：fix/xudp-reuse-integration
基线：main 71b66e7
依赖：feat/xudp-reuse-mode (9f8f009，父基线 0823735)
范围：crates/dirtls/**、docs/configuration.md、docs/development-log.md、docs/debug-log.md、.agent/logs/20261216-devin-d5e31092-xudp-reuse-integration.md

## 2026-12-16T18:24+08:00

- 目标与分工：在独立克隆中从 `main`（`71b66e7`，已含 VLESS 加密）创建 `fix/xudp-reuse-integration`，以非快进方式合并附件 bundle 的 `feat/xudp-reuse-mode`（`9f8f009`），保留双方历史。独立审核回包归属、跨源与账号隔离、会话上限/清理/并发、与 VLESS 加密组合，只做最小修复。不推送、不开 PR、不分派；主线同步与分支清理由主会话负责。
- 冲突处理：`crates/dirtls/src/config.rs` 同时保留 `sample_with_encryption` 与 `sample_with_xudp`，后者新增 `sample_with_xudp_encryption` 供加密组合回归使用；`docs/configuration.md` 同一段保留 VLESS 加密与 `xudp-reuse-mode`/`xudp-max-sessions` 两处说明。
- 审核发现与修复：
  1. 取消泄漏（实际问题）。`associate_source`/`associate_multi` 在等待隧道握手前已登记回包队列、会话槽位和 `active_globals`，只有握手返回错误才手动回收。`src/engine.rs::establish_udp` 的 15 秒 `timeout` 丢弃 future 时登记残留：source 的目的地永久占位（域名位被占后后续域名被迫另开隧道），multi-session 的槽位和 Global ID 泄漏。改为在 `await` 前构造 `Session`/`MultiSession`，由 `Drop` 统一回收。
  2. New 帧发出后被取消（实际问题）。`MultiSession` 原以 `started` 判断是否补发 End，而 `started` 在发送确认后才置位；取消发生在两者之间时服务端会话残留到隧道关闭。新增 `opened`，在等待确认前置位。
  3. source 回包归属（实际问题）。原 `reply_queue` 对未登记的来源一律回落到域名队列（`None` 键）。Fullcone 第三方 IP 回包带真实来源地址，域名与 IP 目的地并存时会被域名会话抢走。现顺序为：精确 IP 命中；否则同地址族 IP 目的地中的稳定最小者（与 `src/fullcone.rs` 一致）；仅当来源端口等于域名会话的目的端口时归域名；没有同族 IP 目的地时才回落域名。IPv4 映射 IPv6 与原生 IPv6 不互通。
  4. 服务端队头阻塞（实际问题）。`Xudp::serve` 向每会话队列 `send().await`，一个会话积压会停住同隧道其他 SessionID。改为 `try_send`，满则丢包，关闭则移除会话，与 `calibox_transport::udp::Sessions::send` 的丢包策略一致。
- 审核未发现问题的部分：隧道键含入站、认证用户、源地址，Global ID 由密钥对同一三元组派生，跨源与跨账号不共享隧道；multi-session 回包按 16 位 SessionID 精确分发，上限 `1..=65535`，End 后槽位可复用；XUDP 走 `VlessStream`，明文与加密两种传输共用同一帧路径。
- 取舍：
  - XUDP Keep 回包帧只带来源地址，不带域名，域名会话的回包无法与第三方 IP 精确区分。按端口归属是启发式：域名解析后的回包若来自不同端口且同族存在 IP 目的地，会归到 IP 目的地；域名与 IP 目的地同端口时，第三方同端口回包会归域名。两种情况都只在 source 模式下域名与同族 IP 并存时出现，需要严格区分时用 `multi-session`。
  - `try_send` 丢包对 UDP 语义可接受，未引入每会话背压。
- 回归：`shared_domain_takes_its_own_port_and_leaves_third_party_replies_to_ip_targets`、`replies_prefer_exact_targets_and_keep_families_separate`、`source_mode_cancelled_associate_releases_its_destination`、`multi_session_cancelled_associate_releases_slot_and_global_id`、`server_keeps_serving_other_sessions_when_one_floods_replies`、`both_modes_carry_udp_over_vless_encryption`。
- 回归有效性：临时让两个 `Drop` 失效后，两个取消用例与 source 复用用例失败；临时把服务端改回 `send().await` 后，洪泛用例 3 次均在 20 秒超时失败，恢复后 3 次通过（约 1.2–1.5 秒）。
- 验证命令与结果见 [调试日志](../../docs/debug-log.md)。
- 待办与交接：交付 `/home/ubuntu/calibox-xudp-integrated.bundle`（`fix/xudp-reuse-integration ^71b66e7 ^9f8f009`）。未跑全工作区测试、clippy、Xray-core/mihomo 跨实现联调，也未经真实进程验证 `establish_udp` 超时路径和 Fullcone 入站组合。
