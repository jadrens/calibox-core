# Antigravity / 85b09502 / reality-server-names-mldsa65
状态：待集成
分支：feat/reality-server-names-mldsa65
基线：fix/chrome-client-fingerprint (572c885)
依赖：fix/chrome-client-fingerprint (572c885)；合并顺序：先 fix/chrome-client-fingerprint，再 feat/reality-server-names-mldsa65
范围：crates/reality/src/{lib.rs,reality_certificate.rs,reality_client_verify.rs,reality_server_connection.rs,reality_client_connection.rs,hybrid_tests.rs,mldsa65_tests.rs}、crates/reality/README.md、crates/dirtls/src/{splice.rs,lib.rs,config.rs,direct_tests.rs,upgrade_tests.rs}、crates/dirtls/README.md、docs/{configuration.md,development-log.md,debug-log.md}、examples/{linux.yaml,android.yaml}

## 2026-12-16T18:18+08:00

- 目标与分工：为 VLESS / REALITY 入站与出站补齐多域名 `server-names` 匹配（兼容 `server-name` 互斥校验，覆盖 ECH 拼接、原地升级与 REALITY 回落）、`mldsa65-seed` / `mldsa65-verify` 证书扩展签名与校验，以及入站 `min-client-ver` / `max-client-ver` 配置暴露与校验，对齐 `jadrens/Xray-core` 与 `xtls/reality` 协议语义且不引入新依赖。
- 改动及原因：已在 `fix/chrome-client-fingerprint` (`572c885`) 上创建独立分支 `feat/reality-server-names-mldsa65` 并登记任务范围，准备开始实现 `crates/reality` 与 `crates/dirtls` 改动。
- 验证命令与结果：待实现完成后统一执行 `fmt`、`test`、`clippy` 与示例 `--check`。
- 待办与交接：按计划推进 `crates/reality` ML-DSA-65 与版本测试、`crates/dirtls` 多域名与配置暴露、文档示例同步与全量回归。

## 2026-12-16T18:27+08:00

- 改动及原因：
  - `crates/reality/src/{lib.rs,reality_certificate.rs,reality_client_verify.rs,reality_server_connection.rs,reality_client_connection.rs}`：使用 `aws-lc-rs 1.20.0` 稳定 PQDSA 接口增加 `MLDSA65_SEED_LEN`（32）、`MLDSA65_PUBLIC_KEY_LEN`（1952）、`MLDSA65_SIGNATURE_LEN`（3309）、`mldsa65_public_key` 与 `validate_mldsa65_verify`；为 `RealityServerConfig` 增加 `mldsa65_seed`，签名 `HMAC-SHA512(auth_key, ed25519_public_key || ClientHello || ServerHello)` 并写入证书 `Extensions[0]`（OID `0.0`，置空 SAN 以确保扩展位于索引 0）；为 `RealityClientConfig` 增加 `mldsa65_verify` 校验 `Extensions[0]` 签名；`in_place` 原地升级两端均显式保持 `None`（对齐 `ech_in_place_tls13.go`）。
  - `crates/reality/src/{hybrid_tests.rs,mldsa65_tests.rs}`：新增 `mldsa65_tests` 4 项单测，覆盖 Go 1.27 `crypto/mldsa` FIPS 204 公钥向量、`Extensions[0]` OID `0.0` 编码（原始 DER 字节 `&[0]`）与篡改拒绝、ML-DSA-65 混合/非混合握手及兼容性矩阵、`min_client_version`/`max_client_version` 上下界验证。
  - `crates/dirtls/src/splice.rs`、`crates/dirtls/src/lib.rs`：新增 `Identity::with_covers`、`sni_host`（RFC 6066 `ServerNameList` 校验，拒绝空列表与重复 `host_name`）与 `Identity::matches_sni`（忽略大小写与末尾根点），同时接入 `Identity::open`（ECH 拼接与原地升级）和 `Server::reality`（REALITY 回落）。
  - `crates/dirtls/src/{config.rs,direct_tests.rs,upgrade_tests.rs}`：`Inbound` 支持互斥的 `server-name` / 非空 `server-names`，并暴露 `mldsa65-seed`（无填充 Base64URL 32 字节，不得等于 `private-key`）、`min-client-ver` / `max-client-ver`（1–3 段十进制 `0–255`，校验 `min <= max`）；`Proxy` 暴露 `mldsa65-verify`（无填充 Base64URL 1952 字节，加载期校验公钥）。新增 6 项单测与回环测试覆盖配置校验、多域名拼接/升级/回落、ML-DSA-65 全场景与客户端版本限制。
  - 文档与示例：`crates/reality/README.md`、`crates/dirtls/README.md`、`docs/configuration.md`、`examples/linux.yaml`、`examples/android.yaml`、`docs/development-log.md`、`docs/debug-log.md`。
- 接口影响：`RealityServerConfig` 新增公开字段 `mldsa65_seed: Option<[u8; 32]>`，`RealityClientConfig` 新增公开字段 `mldsa65_verify: Option<Arc<[u8; 1952]>>`；`crates/reality` 导出 `MLDSA65_{SEED,PUBLIC_KEY,SIGNATURE}_LEN`、`mldsa65_public_key`、`validate_mldsa65_verify`；YAML 入站允许 `server-names`（与 `server-name` 互斥）、`mldsa65-seed`、`min-client-ver`、`max-client-ver`，YAML 出站允许 `mldsa65-verify`。
- 验证命令与结果：
  - `cargo fmt --all -- --check` → 通过。
  - `cargo clippy -p calibox-reality --all-targets --locked -- -D warnings` → 通过（0 警告）。
  - `cargo clippy -p calibox-dirtls --all-targets --locked` → 改动文件 0 警告（仅余未改动 `crates/dirtls/src/hello.rs:109` 既有 `chunks_exact_to_as_chunks` 提示）。
  - `cargo test --workspace --locked` → 通过（347 passed，0 failed，2 ignored：需隔离 netns 与 `CAP_NET_ADMIN` 的 TPROXY/TUN 用例；其中 `calibox-reality` 76 项、`calibox-dirtls` 28 项）。
  - `cargo run --locked -- --check` 对 `examples/linux.yaml`、`examples/android.yaml` 及含 `server-names`/`mldsa65-seed`/`mldsa65-verify`/`min-client-ver`/`max-client-ver` 的临时配置 → 均输出 `configuration valid`。
- 待办与交接：分支 `feat/reality-server-names-mldsa65`（基于 `fix/chrome-client-fingerprint` `572c885`）就绪，未实测 Go `xtls/reality` 在线对端连接；请集成者按先 `fix/chrome-client-fingerprint` 后 `feat/reality-server-names-mldsa65` 顺序审阅合入 `main`。
