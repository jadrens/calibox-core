# Devin / 2c12c71c / REALITY 两条云端分支集成
状态：已完成
分支：main
基线：main 9b80a0c
依赖：fix/chrome-client-fingerprint 572c885 → feat/reality-server-names-mldsa65 a951acc
范围：crates/reality、crates/dirtls、examples、配置文档及开发和调试日志

## 2026-12-16T18:34+08:00

- 已核对 `git ls-remote --heads origin` 和 `git log`。第二条分支以第一条为直接父提交，均没有关联的开放 PR。两段 `git diff --check` 通过。
- Normal 130b2239 从主线合并第一条分支，Ultra 78d6f63d 并行审核第二条分支，基于第一条交付再合并。集成者负责核对两次历史、保留已合入功能、推送与清理。

## 2026-12-16T18:45+08:00

- [Normal 交付](20261216-devin-130b2239-chrome-integration.md) 合并提交 d145e09，主线快进至 80a727a 后推送。REALITY 72 项和 DirTLS 44 项通过。默认使用 Chrome 155，指纹配置只接受 `chrome`。
- [Ultra 交付](20261216-devin-78d6f63d-reality-mldsa-integration.md) 合并提交 3c9dc87，主线快进至 5f0e82c 后推送。返还实际命中域名供证书和回落使用。入站会校验每个域名，ML-DSA-65 与版本限制适用于普通 REALITY 握手。REALITY 76 项和 DirTLS 51 项通过，示例和配置正反例通过。
- 两份 bundle 和合并历史已核对，`git diff --check 9b80a0c 5f0e82c` 通过。Rust 1.100 的 DirTLS 严格 Clippy 因 `hello.rs` 既有 `chunks_exact` 提示失败，确认两条分支均未改动该文件。本机 Rust 1.96 执行 `cargo clippy --offline --locked --no-deps -p calibox-reality -p calibox-dirtls --all-targets -j 6 -- -D warnings` 通过。未跑全工作区、外部 Go 对端或签名性能测试。
- `git merge-base --is-ancestor` 核对两条分支均已进入远端主线，按原提交校验后原子删除两条云端分支，`git ls-remote --heads origin` 确认仅剩 main。
