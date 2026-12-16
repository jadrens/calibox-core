# Antigravity / 511022f0 / DirTLS 切片 ClientHello 与预读尾字节透传

状态：已完成
分支：fix/dirtls-trailing-bytes
基线：main (462e8b8)
依赖：无
范围：crates/dirtls/src/{lib.rs,upgrade_tests.rs}、crates/dirtls/README.md、docs/development-log.md

## 2026-12-16T20:00+08:00

- 目标与分工：修复 Sniffer 等入口预读的首包 `initial` 在完整 `ClientHello`（`5 + n` 字节）之后紧跟尾字节时，`self.identity.mask(&original, ...)` 因超出单条记录长度失败而白白退回 REALITY 的粘包退化；并在直通与原地升级路径透传尾字节且避免上传字节重复计量。
- 改动及原因：
  - [lib.rs](../../crates/dirtls/src/lib.rs)：新增 `split_client_hello` 与共享的 `observe_splice_verdict`，仅将首条完整 TLS 记录传入 `identity.mask`，并在 `spliced`、`spliced_tcp`（写入并先让 `guard::Tracker` 观察，避免再加 `hello_part.len()` 之外的重复上传计数）及原地升级 `vless::upgraded` 中转发 `trailing`；新增 `split_client_hello_slices_leading_record_and_trailing_bytes`。
  - [upgrade_tests.rs](../../crates/dirtls/src/upgrade_tests.rs)：新增 `direct_tcp_splice_handles_prefetched_trailing_bytes` 与 `direct_tcp_in_place_upgrade_forwards_prefetched_trailing_bytes`，覆盖尾字节完整送达、零 REALITY 回落、零重复计量。
  - 更新 [README.md](../../crates/dirtls/README.md) 与 [development-log.md](../../docs/development-log.md)。
- 验证命令与结果：
  - `systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% cargo test -p calibox-dirtls --locked -j 12`：64 项全部通过。
- 待办与交接：合并入本地 `main` 后执行全工作区 fmt/clippy/test 验收。
