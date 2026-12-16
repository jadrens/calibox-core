# Devin / 17da3343 / 嗅探合并验收
状态：待集成
分支：fix/sniffer-acceptance
基线：main 89c3856
依赖：在 DNS 验收通过的基线上合并 feat/sniffer d8c8704，交由主会话先行集成。
范围：合并核对 src/engine.rs、src/stats.rs 及 DNS 接口，验收修复 crates/sniffer、src/sniff.rs、tests/sniffer.rs、crates/webapi/README.md、docs/configuration.md、开发和调试日志。

## 2026-12-16T12:27+08:00

- 独立副本已检查分支、工作树、[DNS 修复](20261216-devin-2c12c71c-dns-fixes.md)和[嗅探交付](20261216-gemini-385aa3ae-sniffer.md)。主会话协调并行任务，保留 DNS 接口及出站 Handler 契约。仅用合成回环流量验收，交付增量 bundle。
- `git merge --no-ff --no-commit origin/feat/sniffer` 自动合并，暂存差异检查通过，提交 860fa15 双亲为 89c3856、d8c8704。对照两个父提交确认 DNS 路径解析、上游快照及两处 exchange_udp、出站 connect / associate 契约保留。启动 `cargo test --workspace --locked --no-run -j 6`。

## 2026-12-16T12:29+08:00

- 预编译通过。为 src/sniff.rs 与 crates/sniffer/src/lib.rs 加入回归断言。仅写端推进时逾期补全 Host 仍命中拒绝规则，非 HTTP 版本行仍被匹配。两项定向回归均按预期失败。
- 原 tests/sniffer.rs 首次 20 秒超时，调试复跑通过。增加 2 秒外层限时的 15 轮复跑中 2 轮在 UDP 会话结束处超时，已回收超时遗留进程。模拟端发送后立即关闭控制连接，代理可先收到 EOF。将保留连接至客户端收妥，增加连续包和快照验收。

## 2026-12-16T12:31+08:00

- src/sniff.rs 在写入和 flush 时检查同一截止时间。crates/sniffer/src/http.rs 要求完整 HTTP/1.x 请求行。两项回归转绿。tests/sniffer.rs 保持 UDP 控制连接、断言连续包与 /connections 快照。首次循环第 19 轮从模拟上游读取数据后立即查计量得到 0，改为客户端收到回包后查询，确保写操作已返回，单测二进制连续 50 轮通过。
- 工作区首轮 334 通过、2 项特权测试忽略。额外临时 CLI 回环探针覆盖 DNS 劫持与嗅探同端口、Fake-IP 还原与清除、64 KiB 原文和计量、开关、取消、拒绝非法组合 PATCH、TCP 超时半关闭与非 QUIC 连续包，均通过。
- Rust 1.100 工作区严格 Clippy 仅在基线 crates/dirtls/src/hello.rs:109 遇到 chunks_exact_to_as_chunks。对 calibox、calibox-sniffer、calibox-config 使用 --no-deps 严格检查通过，全工作区仅在命令行允许该条 lint 后通过。保留基线后端代码。

## 2026-12-16T12:32+08:00

- 同步配置、控制器接口、开发与调试日志。最终 `cargo test --workspace --locked --offline -j 6 --no-fail-fast` 334 项通过、0 失败，忽略 Linux TUN 和 TPROXY 两项特权测试。格式、两个示例 --check、相对 main 的差异空白检查通过。
- 测试机 Python 3.10 的 int.to_bytes 和 int.from_bytes 需要显式字节序，原 tests/interop/controller.py 首次在端口编码处中断，临时副本为三处补全 Python 3.11 默认大端参数，7 组控制器回环均通过。
- 交接主会话从 89c3856 集成 fix/sniffer-acceptance，保留 860fa15 双亲及其后的验收修复提交。验证范围为 Linux 合成回环，QUIC 仅重组首个 Initial 包内部的 CRYPTO 帧。其他平台和特权场景留待实机复核。
