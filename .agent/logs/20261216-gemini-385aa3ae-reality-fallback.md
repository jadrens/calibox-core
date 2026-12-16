# Gemini / 385aa3ae / VLESS REALITY 服务端透明回落与 PROXY Protocol
状态：待集成
分支：feat/reality-fallback
基线：main (cfe28f3)
依赖：无
范围：crates/dirtls/（src/config.rs、src/lib.rs、src/hello.rs、src/splice.rs、src/vless.rs、src/fallback.rs、src/fallback_tests.rs、src/proxy_protocol.rs、README.md）、docs/configuration.md

## 2026-12-16T13:10+08:00

- 目标与分工：在独立工作树 `../calibox-reality-fallback` 的 `feat/reality-fallback` 分支修复 `calibox-dirtls` 服务端致命缺口：未授权流量透明回落到 `target`、支持 `xver`（PROXY protocol v1/v2）、多伪装域名 `server-names`、`fallbacks` 路由与 `limit-fallback-upload`/`limit-fallback-download` 限速。
- 并行范围核对：`main`（`cfe28f3`）已集成 `feat/dialer-proxy`、`feat/sniffer` 与 `chore/rename-calibox-core`，当前无其他活跃分支修改 `crates/dirtls` 服务端逻辑。
- 改动及原因：已从 `main`（`cfe28f3`）创建独立工作树与分支 `feat/reality-fallback`，并登记本日志。

## 2026-12-16T13:20+08:00

- 目标与分工：完成全部代码实现、单元测试、端到端回环测试与文档更新，状态转为 `待集成`。
- 改动及原因（零新增外部 crate，未修改 `Cargo.toml` / `Cargo.lock`）：
  - 新增 `crates/dirtls/src/proxy_protocol.rs`：实现 HAProxy PROXY protocol v1（`TCP4`/`TCP6`）与 v2 二进制头编码，自动规范化 IPv4-mapped IPv6 地址族并附单元测试。
  - 新增 `crates/dirtls/src/fallback.rs`：实现 `TargetAddr`（支持 `host:port`、本地端口和 Unix 套接字）、`connect_target`（拨号后按 `xver` 发送 PROXY protocol 头）、`select_tls_target`（TLS 层按 SNI 精确覆盖或默认回落到 `target`）、`select_vless_fallback`（VLESS 层按 `name` > `alpn` > `path` 最长前缀匹配）、`copy_limited`（支持 `after-bytes`、`bytes-per-sec`、`burst-bytes-per-sec` 令牌桶限速，保留用户显式设置的突发上限）和双向半关闭透明中继 `relay`。
  - 修改 `crates/dirtls/src/config.rs`、`crates/dirtls/src/hello.rs`、`crates/dirtls/src/splice.rs`、`crates/dirtls/src/vless.rs`、`crates/dirtls/src/lib.rs`：
    - 入站配置新增可选 `server-names`（兼容单值 `server-name`）、`xver`（`0`/`1`/`2`）、`fallbacks`（`name`/`alpn`/`path`/`dest`/`xver`）、`limit-fallback-upload` 与 `limit-fallback-download` 并严格校验。
    - `Server::accept` 改为 `read_initial` 增量读取并保留全部已读字节（非 TLS 明文首包立即停止等待），未通过 dirtls 拼接或 REALITY 校验（含 SNI 不匹配、shortId/auth 失败、重放、非 TLS 探测等）时全部原样透明回落到目标后端。
    - `Server::finish_reality` 在 REALITY 认证通过后向 `target` 借证书模板时同样按 `xver` 发送 PROXY protocol 头，并按命中的 SNI 生成证书，确保后端开启 `proxy_protocol`（如 nginx `127.0.0.1:8443 ssl proxy_protocol`）时正常握手。
    - `vless::accept` 在配置了 `fallbacks` 且 VLESS 首包不合法时保留已读字节并进入 VLESS 层回落；将 `AcceptOutcome::Vless` 的 `Seed` 装箱消除 `clippy::large_enum_variant`。
  - 新增 `crates/dirtls/src/fallback_tests.rs`：端到端覆盖未授权 SNI TLS 与明文 HTTP 探测经 `xver: 1` 回落、错误 `shortId` 经 `xver: 2` 回落与按 SNI 覆盖 `fallbacks`、开启 `xver: 1` 后合法 REALITY 连接正常借证书转发、以及下载限速 `after-bytes` + `bytes-per-sec` 生效。
  - 同步更新 `crates/dirtls/README.md` 与 `docs/configuration.md`。
- 验证命令与结果（在 `systemd-run --user` 资源限额 `CPUQuota=800%`、`MemoryHigh=8G`、`MemoryMax=10G` 下执行）：
  - `cargo fmt --all --check`：通过（0 diff）。
  - `cargo clippy -p calibox-dirtls -p calibox-reality -p calibox-inbound --all-targets --offline -j 6 -- -D warnings`：通过（0 warning）。
  - `cargo test -p calibox-dirtls -p calibox-reality --offline -j 6`：全部通过——`calibox-dirtls` 27/27、`calibox-reality` 73/73。
  - 过程记录：初版 `RateLimit::effective` 将小于 `bytes_per_sec` 的 `burst_bytes_per_sec` 上钳至 `bytes_per_sec` 导致下载限速测试未触发节流；已修复为仅在 `burst_bytes_per_sec == 0` 时默认等于 `bytes_per_sec`，复测 27/27 全绿。
- 待办与交接：
  - 本分支已完成实现、测试与文档同步，等待集成者合入 `main`。
