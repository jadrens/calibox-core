# VLESS PQ Encryption (mlkem768x25519plus)

- **Agent**: gemini-385aa3ae
- **Branch**: `feat/vless-encryption`
- **Worktree**: `../calibox-vless-encryption`
- **Base Commit**: `0823735`
- **Status**: 待集成
- **Created**: 2026-12-16

## 目标与范围
在 `calibox-dirtls` 中实现 Xray v26 的 VLESS 后量子加密（`mlkem768x25519plus`）客户端 `encryption` 与服务端 `decryption` 支持，与 `xray-core/proxy/vless/encryption` 保持线协议兼容。

## 修改文件
- `Cargo.lock`（仅同步 workspace 内部依赖边，零新增外部 crate）
- `crates/dirtls/Cargo.toml`：引入 workspace 既有依赖 `aws-lc-rs`、`aes-gcm`、`chacha20poly1305`、`blake3`
- `crates/dirtls/src/mlkem_seed.rs`（新增）：纯 Rust `#![forbid(unsafe_code)]` FIPS 203 `ML-KEM-768` 64 字节 seed 展开为 `(dk: 2400B, ek: 1184B)`，与 Go `crypto/mlkem.NewDecapsulationKey768` 及 `aws-lc-rs` 交叉验证一致
- `crates/dirtls/src/encryption.rs`（新增）：完整实现 `mlkem768x25519plus` 配置解析、支持任意二进制上下文的纯 Rust BLAKE3 `derive_key`、AES-256-GCM / ChaCha20-Poly1305 AEAD 与 `MaxNonce` 自动轮换、`native`/`xorpub`/`random`（`XorConn` 头部混淆）、`1rtt`/`0rtt` 票据缓存与防重放、自定义 padding 调度、X25519/ML-KEM-768 密钥链及 `EncryptedStream<S>`
- `crates/dirtls/src/config.rs`：接入 `ClientInstance::parse` / `ServerInstance::parse`
- `crates/dirtls/src/vless.rs`：引入 `VlessStream::{Plain, Encrypted}`，透明支持 TCP 与 XUDP
- `crates/dirtls/src/lib.rs`：在 REALITY 传输层之上、VLESS 请求之前执行加密握手；启用加密时自动跳过 dirtls 原始拼接与 Linux 内核直通 `splice(2)`
- `crates/dirtls/src/direct_tests.rs`：适配 `VlessStream::plain`
- `crates/dirtls/src/encryption_tests.rs`（新增）：覆盖 BLAKE3 跨 chunk 派生、配置校验、`native`/`xorpub`/`random`、单/多密钥链、ChaCha20-Poly1305 自动识别、0-RTT 票据复用与过期回落、REALITY+VLESS+Vision 端到端回环测试
- `crates/dirtls/README.md`、`docs/configuration.md`：更新 `encryption` / `decryption` 配置文档

## 验证结果
- `cargo fmt --all --check`：通过
- `cargo clippy -p calibox-dirtls -p calibox-reality -p calibox-inbound --all-targets --offline -j 6 -- -D warnings`：通过（0 warnings）
- `cargo test -p calibox-dirtls -p calibox-reality --offline -j 6`：107 passed (34 + 73), 0 failed
- FIPS 203 ML-KEM-768 seed 展开输出 `ek` SHA-256 与 Go `crypto/mlkem.NewDecapsulationKey768` 逐字节一致

## 变更日志
- 2026-12-16: 创建 `feat/vless-encryption` 分支与 worktree，登记协作日志，完成实现、测试、文档与校验，标记为 `待集成`。
