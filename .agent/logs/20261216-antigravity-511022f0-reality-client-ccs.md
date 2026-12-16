# Antigravity / 511022f0 / REALITY 客户端发送 TLS 1.3 ChangeCipherSpec

状态：已完成
分支：fix/reality-client-ccs
基线：main (e96e3fc)
依赖：无
范围：crates/reality/src/{reality_client_connection.rs,in_place_tests.rs,hybrid_tests.rs}、crates/reality/README.md、docs/development-log.md

## 2026-12-16T19:30+08:00

- 目标与分工：修复 REALITY 客户端（含标准 REALITY 与 DirTLS 原地升级）在发送加密 `Client Finished` 之前未发送 RFC 8446 Middlebox Compatibility Mode 6 字节 `ChangeCipherSpec`（`14 03 03 00 01 01`）的指纹差异。
- 改动及原因：
  - [reality_client_connection.rs](../../crates/reality/src/reality_client_connection.rs)：在 `process_encrypted_handshake_messages` 加密并写入 `client_finished` 前向 `ciphertext_write_buf` 写入 `[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]`。
  - [in_place_tests.rs](../../crates/reality/src/in_place_tests.rs)：在 `finish()` 校验客户端第二跳以 `[20, 3, 3, 0, 1, 1]` 开头后紧跟 `0x17`，并新增分片读取 `CCS + Finished`（按 3 字节、6 字节边界切分）的握手测试。
  - [hybrid_tests.rs](../../crates/reality/src/hybrid_tests.rs)：在标准 REALITY 握手中校验客户端第二跳以 `[20, 3, 3, 0, 1, 1]` 开头后紧跟 `0x17`。
  - 更新 [README.md](../../crates/reality/README.md) 与 [development-log.md](../../docs/development-log.md)。
- 验证命令与结果：
  - `systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% cargo test -p calibox-reality -p calibox-dirtls --locked -j 12`：通过（`calibox-reality` 76 项、`calibox-dirtls` 54 项全部 ok）。
- 待办与交接：合并入本地 `main`。
