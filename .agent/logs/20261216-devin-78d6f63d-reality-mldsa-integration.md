# Devin / 78d6f63d / reality-mldsa-integration
状态：待集成
分支：fix/reality-mldsa-integration
基线：fix/chrome-integration (80a727a，Normal 交付，已含 main 9b80a0c 与 572c885)
依赖：fix/chrome-integration (80a727a) 先行；本分支只合并其子提交 a951acc（feat/reality-server-names-mldsa65），不重复合并父分支
范围：crates/dirtls/src/{config.rs,lib.rs,splice.rs,upgrade_tests.rs,fallback_tests.rs,direct_tests.rs}、crates/reality/src/*、crates/{dirtls,reality}/README.md、docs/{configuration.md,development-log.md,debug-log.md}、examples/*.yaml；接口 `Identity::with_covers` / `matched_cover`、`RealityServerConfig.mldsa65_seed`、`RealityClientConfig.mldsa65_verify`
原始记录：[antigravity 85b09502](20261216-antigravity-85b09502-reality-server-names-mldsa65.md)

## 2026-12-16T18:40+08:00

- 目标与分工：Ultra 子任务。第一阶段独立审核 `572c885..a951acc`，第二阶段在 Normal 基线 `80a727a` 上合并 `a951acc`，由父会话 2c12c71c 做最终同步与分支清理。不推送、不开 PR。
- 审核结论：ML-DSA-65 签名输入、空上下文、`Extensions[0]`/OID `0.0` 与版本三字节字典序比较均对照 XTLS/REALITY 与 jadrens/Xray-core 源码一致。主线 REALITY 回落已有另一套多域名实现（`Server.server_names`、`open_with_covers`、`validate_reality` 返回命中 SNI），与分支的 `Identity::with_covers`/`matches_sni` 重复，需整合为一套并保留命中域名。

## 2026-12-16T19:05+08:00

- 改动及原因：
  - 从 `80a727a` 创建 `fix/reality-mldsa-integration`，`git merge --no-ff a951acc`，合并提交 `3c9dc87`（父 `80a727a`、`a951acc`）。
  - `crates/dirtls/src/splice.rs`：采用分支的 `Identity::with_covers`，新增 `matched_cover`（返回命中的规范化域名），`matches_sni` 改为调用它；删除主线的 `open_with_covers`，`open` 恢复为唯一入口。
  - `crates/dirtls/src/lib.rs`：删除 `Server.server_names`；`validate_reality` 用 `identity.matched_cover` 取命中域名，仍写入 `config.dest` 并返回给回落分流。
  - `crates/dirtls/src/config.rs`：以主线版本为底，并入 `client_version`、`mldsa65_verify`、`mldsa65_seed` 解析与三个入站字段、一个出站字段；`sample_with_fallback` 与 `sample_with` 共用 `sample_full`；分支的配置单测补齐主线新增字段。
  - `crates/dirtls/src/upgrade_tests.rs`：主线 `flows` 与分支 `flow_with` 合并为 `flows_with`；新增 `plain_reality_reports_the_matched_server_name` 覆盖首个、非首个、大小写变体和未列出域名。`crates/dirtls/src/fallback_tests.rs` 补 `mldsa65_verify: None`。
  - 文档：`crates/dirtls/README.md`、`docs/configuration.md`、`examples/linux.yaml` 写明命中域名用于证书与回落，以及 ML-DSA-65 与版本限制只作用于普通 REALITY 握手。`docs/{development-log.md,debug-log.md}` 保留双方原条目并追加本次集成记录。
- 接口影响：`Identity::open_with_covers` 与 `Server.server_names` 移除（仅 crate 内部使用）；新增 `Identity::matched_cover(&self, ext: &[u8]) -> Option<&str>`。YAML 接口与 `a951acc` 一致。入站域名现在逐项校验，IP 或非法主机名在加载期报错（主线此前只拒绝空串）。
- 验证命令与结果：
  - `git diff --check`、`cargo fmt --all -- --check` → 通过。
  - `cargo test -p calibox-reality -p calibox-dirtls --locked` → 76/76、51/51 通过。
  - `cargo clippy -p calibox-reality --all-targets --locked -- -D warnings` → 0 警告；`cargo clippy -p calibox-dirtls --all-targets --locked` → 仅 `hello.rs:148` 既有提示（`-D warnings` 下会失败，非本次引入）。
  - `cargo run --locked -- -c <配置> --check` → 两个示例和含新选项的临时配置有效，四类非法配置被拒绝。
- 待办与交接：未跑全工作区测试，未与 Go 对端在线互通，未测 ML-DSA-65 每握手派生密钥的开销。交付增量 bundle `calibox-reality-integrated.bundle`（`fix/reality-mldsa-integration ^80a727a ^a951acc`），由父会话 2c12c71c 同步到主工作区并清理分支。未推送、未开 PR。
