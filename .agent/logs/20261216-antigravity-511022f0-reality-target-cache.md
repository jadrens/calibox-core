# Antigravity / 511022f0 / REALITY 服务端目标模板缓存、HRR 容错与多记录采集

状态：已完成
分支：fix/reality-target-cache
基线：main (f6337b7)
依赖：无
范围：crates/reality/src/{lib.rs,reality_tls13_messages.rs}、crates/dirtls/src/{lib.rs,config.rs,fallback_tests.rs}、crates/dirtls/README.md、docs/development-log.md

## 2026-12-16T19:40+08:00

- 目标与分工：修复 `Server::finish_reality` 对每条已认证 REALITY 连接同步重拨 `target`、遇到 HRR 直接握手失败、以及遇到首条 `0x17` 记录即提前结束导致多记录拆分长度模板截断的问题。
- 改动及原因：
  - [reality_tls13_messages.rs](../../crates/reality/src/reality_tls13_messages.rs) 与 [lib.rs](../../crates/reality/src/lib.rs)：公开 `probe_client_hello(server_name)` 构造干净纯 X25519 的 TLS 1.3 ClientHello 记录，用于借用 `target` 帧长模板，不泄露客户端认证数据也不触发 ML-KEM HRR。
  - [lib.rs](../../crates/dirtls/src/lib.rs) 与 [config.rs](../../crates/dirtls/src/config.rs)：在 `Server` 增加 `TargetTemplateCache`（成功缓存 300s、失败负缓存 30s、最多 64 项、异步刷新互斥去重），`probe_target_template` 支持读取最多 4 条独立 `0x17` 握手记录（单条合包 `>512` 字节时提前退出），遇到 HRR 或目标不可达时回退默认 `vec![]` 模板。
  - [fallback_tests.rs](../../crates/dirtls/src/fallback_tests.rs)：新增目标模板缓存命中、HRR 与不可达容错、多条 `0x17` 分片模板采集三项测试。
  - 更新 [README.md](../../crates/dirtls/README.md) 与 [development-log.md](../../docs/development-log.md)。
- 验证命令与结果：
  - `systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% cargo test -p calibox-reality -p calibox-dirtls --locked -j 12`：通过（`calibox-dirtls` 57 项、`calibox-reality` 76 项全部 ok，零警告）。
- 待办与交接：合并入本地 `main`。
