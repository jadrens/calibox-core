# Devin / 2c12c71c / HY2 与客户端 TCP splice 联合集成
状态：已完成
分支：fix/hy2-splice-integration
基线：main 9bac650
依赖：feat/hy2-fullcone-hop-masq d42f21e 与 feat/client-tcp-splice 78b254d，独立审核后集成
范围：两份合并结果及交接记录，重点核对主引擎、出站切换、计量与回收、配置文档

## 2026-12-16T19:09+08:00

- 两条分支各由一名 Ultra 审核、按需修复并合并至同一基线，主会话负责核对和最终推送。af3a83f9 负责客户端 TCP splice，c3c44bab 负责 HY2。
- 主线及两个功能工作树干净。两段差异检查通过，HY2 预检可自动合并，splice 的升级测试与配置文档需整合主线改动。

## 2026-12-16T19:20+08:00

- HY2 交付 `663c066` 的父提交为 `9bac650` 和 `d42f21e`，`223918a` 修正同源多目标外部端口变化。已核验 bundle、祖先和差异。复核发现共享会话的分片编号仍按关联分配，已请原审核者在同一分支补修。
- `Services::publish` 写全局 DNS 闭包会让并行引擎互相覆盖，退出后也保留解析器。将解析函数按引擎传给 Dialers 和各 HY2 出站，普通构造仍可使用系统 DNS。面板复用 URL 脱敏白名单展示代理 DNS。
- 本机 Linux 在 `223918a` 加上述修改后，`resolve_host_uses_outbound_resolver_and_falls_back`、`client_resolves_server_domain_via_transport_resolver` 和 `dns_switches_without_tun` 全部通过。后者检查四种 DNS 开关组合的配置快照及 DoH 路径脱敏。

## 2026-12-16T19:23+08:00

- 已集成 [HY2 审核](20261216-devin-c3c44bab-hy2-integration.md) 的 `663c066`、`223918a`、`cb5c77d` 和 [TCP splice 审核](20261216-devin-af3a83f9-splice-integration.md) 的 `600fa01`、`4dddae2`。原始提交 `d42f21e` 与 `78b254d` 均是 `a9070e6` 的祖先。子代理在独立副本完成审核和交付，由本记录接续两份待集成日志。
- 主会话修正解析器生命周期和面板脱敏，合并共享会话分片取号，保留两份日志的追加内容，更新 `Dialers::new` 测试参数。TCP 出站首次直拨沿用普通路径的 15 秒超时。
- 联合提交 `a9070e6` 组合版 166 项专项测试通过（根包 42+6，DirTLS 54，HY2 36+8+17，传输层 3）。真实 CLI mixed / SOCKS5 / DIRECT 验证内核 splice、计量、嗅探、半关闭和按 ID 取消。详情见[调试日志](../../docs/debug-log.md)。
- 交接到 main，核对远端提交后清理已合入分支并保留工作树。未跑全工作区、外部对端、TPROXY/TUN 特权回归或经 CLI 的完整 DirTLS TLS 1.3 数据拼接。Windows 交叉检查仅覆盖 TCP 子代理交付版本。Rust 1.100 下该子代理报告 `hello.rs:148` 既有 Clippy 提示。
