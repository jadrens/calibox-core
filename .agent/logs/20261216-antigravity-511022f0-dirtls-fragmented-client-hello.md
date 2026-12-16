# Antigravity / 511022f0 / DirTLS 服务端支持分片 ClientHello 重组

状态：已完成
分支：fix/dirtls-fragmented-client-hello
基线：main (6907384)
依赖：无
范围：crates/dirtls/src/{lib.rs,fallback_tests.rs}、crates/dirtls/README.md、docs/development-log.md

## 2026-12-16T19:50+08:00

- 目标与分工：修复服务端 `read_initial` 只读单条 TLS 记录、遇到跨多条 TLS 记录分片的 `ClientHello`（如大 ML-KEM-768 + ECH 或分片发包）时认证失败或遗漏 SNI 的边界问题，同时完整保留未修改的原始线缆字节用于透明回落。
- 改动及原因：
  - [lib.rs](../../crates/dirtls/src/lib.rs)：新增 `InitialRead { raw, client_hello }` 与 `read_initial_from`，采用共享 `HANDSHAKE` 截止时间将多条 TLS 握手记录拼装为完整 ClientHello 单记录（含 handshake 4 字节头本身跨记录分片、总量限制 16384 字节），`Server::accept` 对 `identity.open`、`RealityServerConnection::in_place`、`validate_reality` 与 `extract_sni` 使用重组结果，透明回落保留 `raw` 原样发送；补充 `read_initial_reassembles_fragmented_client_hello` 与 `read_initial_preserves_raw_on_truncated_or_plaintext`。
  - [fallback_tests.rs](../../crates/dirtls/src/fallback_tests.rs)：新增 `fragmented_reality_client_hello_authenticates` 与 `fragmented_unauthorized_client_hello_preserves_raw_and_matches_sni_fallback`。
  - 更新 [README.md](../../crates/dirtls/README.md) 与 [development-log.md](../../docs/development-log.md)。
- 验证命令与结果：
  - `systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% cargo test -p calibox-dirtls --locked -j 12`：61 项全部通过。
- 待办与交接：合并入本地 `main`。
