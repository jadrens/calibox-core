# Devin / 2c12c71c / DNS 验收修复
状态：已完成（复验通过，按用户授权快进集成）
分支：fix/dns-acceptance
基线：feat/dns-transports 7846659，父提交 main db35933
依赖：包含 DNS 交付，复验后沿同一提交链合入 main。
范围：crates/dns、src/engine.rs、crates/webapi、测试、DNS 文档和日志。使用独立工作树，不修改交付分支实现。

## 2026-12-16T12:15+08:00

- 依据首轮验收记录修复混合上游、UDP 容量、附加区、TTL、引导缓存与面板快照。合并前重跑真实入口与工作区回归。

## 2026-12-16T12:20+08:00

- 收录[初验记录](20261216-devin-2c12c71c-dns-acceptance.md)。`crates/dns` 过滤混合上游能力、按客户端 EDNS 截断 UDP、过滤全部记录区地址、传递 DIRECT TTL、复用带代次的缓存。`src/engine.rs` 两条 UDP 接管路径调用 `exchange_udp`。`crates/webapi` 输出脱敏的上游地址，`tests/contract.rs` 精确断言默认数组。配置、契约、模块说明与开发调试日志已同步。
- 预编译时缓存接口未同步触发 E0271，统一后 `cargo build --bin calibox --locked --offline -j 8` 通过。原进程脚本连续三轮各 22/22，两组上游的相对及缺失 CA 共 12 项与实际 HTTP 快照脱敏通过。
- `cargo test -p calibox-dns` 首轮 TCP 同号端口占用。修复测试预留方式后 39 项通过，传输测试二进制以 9 个测试线程连续 50 轮通过。`cargo test -p calibox-webapi --test controller` 9 项通过。`cargo test -p calibox --test contract` 首轮旧快照缺少新增字段，更新断言后 3 项通过。Cargo 使用 `--locked --offline -j 8`。`cargo fmt --all -- --check` 通过。

## 2026-12-16T12:22+08:00

- `cargo test --workspace --locked --offline -j 8` 328 通过、0 失败、2 忽略（TUN 与 TPROXY 的隔离网络特权测试本轮未跑）。`cargo clippy --workspace --all-targets --locked --offline -j 8 -- -D warnings` 通过。范围为 Linux 本机回环与测试上游，DoH 使用 HTTP/1.1，未测公网和其他平台。
- 六项初验问题已关闭。集成顺序为 `db35933` → `7846659` → 本修复提交，使用 `git merge --ff-only fix/dns-acceptance`。并行嗅探分支单独验收。
