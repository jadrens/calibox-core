# Antigravity / 85b09502 / chrome-client-fingerprint
状态：待集成
分支：fix/chrome-client-fingerprint
基线：main (cfe28f3)
依赖：无
范围：crates/reality/src/{fingerprint.rs,fingerprint_tests.rs,reality_client_connection.rs,reality_tls13_messages.rs,hybrid_tests.rs,in_place_tests.rs}、crates/reality/README.md、crates/dirtls/src/{config.rs,lib.rs,upgrade_tests.rs}、crates/dirtls/README.md、docs/{configuration.md,development-log.md,debug-log.md}、examples/linux.yaml

## 2026-12-16T17:51+08:00

- 目标与分工：将 REALITY 客户端指纹升级为 uTLS `HelloChrome_155`（`HelloChrome_Auto`，Chrome 155.0.8059.40 macOS）并设为唯一默认指纹；移除 `firefox` 预设及极简非浏览器默认 ClientHello；`client-fingerprint` 配置项保持可选，默认 `chrome`，仅接受 `"chrome"` 并拒绝其他值。
- 改动及原因：已在 `main` (`cfe28f3`) 创建独立分支 `fix/chrome-client-fingerprint` 并登记任务范围，准备开始修改 `crates/reality`、`crates/dirtls` 及文档示例。
- 验证命令与结果：待修改完成后统一执行 `fmt`、`test`、`clippy` 与示例 `--check`。
- 待办与交接：按计划推进 `crates/reality`、`crates/dirtls`、文档更新与全量验证。

## 2026-12-16T18:02+08:00

- 改动及原因：
  - `crates/reality/src/fingerprint.rs`：对齐 Xray-core 所用 uTLS `HelloChrome_155`（`HelloChrome_Auto`），移除 `Fingerprint::Firefox` 并为 `Fingerprint` 派生 `Default`（`Chrome`）；`Fingerprint::parse` 仅接受 `"chrome"`。新增 Chrome 155 独立 `signature_algorithms` GREASE 与 ML-DSA（`0x0904`–`0x0906`）、28 项 Chrome Root Store `trust_anchors`（`0xca34`）、新版 ALPS（`0x44cd`）及带新 X25519 密钥的 GREASE ECH（`0xfe0d`），保留中间 17 个扩展洗牌与 `0x0301` 记录头。
  - `crates/reality/src/reality_client_connection.rs`、`reality_tls13_messages.rs`：新增私有 `empty` 构造供 `in_place` 使用；`with_hybrid` 默认传入 `Fingerprint::default()`；`with_fingerprint` 改为接收 `Fingerprint` 并移除生产路径中的极简 ClientHello 构造；`construct_client_hello` 与 `DEFAULT_ALPN_PROTOCOLS` 改为 `#[cfg(test)]` 供 `in_place_tests` 构造单套件样本。
  - `crates/reality/src/{fingerprint_tests.rs,hybrid_tests.rs,in_place_tests.rs}`：移除 `firefox_layout`，更新 `chrome_layout` 逐字段与 Chrome 155.0.8059.40 抓包长度（`www.example.com` 为 `1955 - 176 + ech_payload`）及默认构造检查，`only_implemented_names_are_accepted` 拒绝 `firefox` 等其他名称；同步调整 `hybrid_tests` 与 `in_place_tests`。
  - `crates/dirtls/src/{lib.rs,config.rs,upgrade_tests.rs}`：`Outbound.fingerprint` 改为非空 `Fingerprint`，`client-fingerprint` 省略时默认 `Fingerprint::default()`（`chrome`），非 `chrome` 值在配置加载阶段拒绝；`upgrade_tests` 增加 `client_wire` 抓取，验证省略 `client-fingerprint` 与显式 `"chrome"` 时重拨均发送 Chrome 155 ClientHello。
  - 文档与示例：`crates/reality/README.md`、`crates/dirtls/README.md`、`docs/configuration.md`、`examples/linux.yaml`、`docs/development-log.md`、`docs/debug-log.md`。
- 接口影响：`RealityClientConnection::with_fingerprint` 的第三个参数由 `Option<Fingerprint>` 改为 `Fingerprint`；`Fingerprint::Firefox` 移除；YAML `client-fingerprint` 保持可选，省略默认 `chrome`，仅接受 `"chrome"`。
- 验证命令与结果：
  - `cargo test -p calibox-reality -p calibox-dirtls --locked` → 通过（`calibox-reality` 72 passed，0 failed；`calibox-dirtls` 22 passed，0 failed）。
  - `cargo clippy -p calibox-reality --all-targets --locked -- -D warnings` → 通过（0 warnings）。
  - `cargo clippy -p calibox-dirtls --all-targets --locked` → 退出码 0，改动文件 0 警告（仅余未改动 `crates/dirtls/src/hello.rs:109` 在 Rust 1.100 下的既有 `chunks_exact_to_as_chunks` 提示）。
  - `cargo fmt --all -- --check` → 通过。
  - `cargo test --workspace --locked` → 337 passed，0 failed，2 ignored（需隔离 netns 与 `CAP_NET_ADMIN` 的 TPROXY/TUN 用例）。
  - `cargo run --locked -- --check -c examples/linux.yaml` & `examples/android.yaml` → 均输出 `configuration valid`。
- 待办与交接：分支 `fix/chrome-client-fingerprint`（基于 `main` `cfe28f3`）就绪，未在本地实测 Go `xtls/reality` 在线对端互通；待集成者审阅合入 `main`。
