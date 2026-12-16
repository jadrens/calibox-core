# Devin / 2c12c71c / XUDP 复用模式集成
状态：已完成
分支：main
基线：main 71b66e7
依赖：feat/xudp-reuse-mode 9f8f009，基于 0823735
范围：crates/dirtls、docs/configuration.md 和主线集成交接

## 2026-12-16T18:24+08:00

- Ultra 子代理 d5e31092 负责审核和合并，主会话负责核对主线接入、回收交付和同步。原始交付见[功能日志](20261216-gemini-385aa3ae-xudp-reuse-mode.md)。
- `git diff --check main...feat/xudp-reuse-mode` 通过。`git merge-tree` 显示测试配置构造函数及配置说明重叠，合并时需保留 VLESS 加密和 XUDP 复用两组参数。

## 2026-12-16T18:33+08:00

- 主线引擎对 UDP 建连有 15 秒超时。已将取消清理和 Fullcone 回包归属交给 [Ultra 审核](20261216-devin-d5e31092-xudp-reuse-integration.md)。修复取消登记残留、首帧取消后会话未关闭、同族第三方回包分配及队列阻塞。域名与 IP 共享时仍有来源端口相同的歧义。
- 子代理报告 XUDP 12 项与加密 6 项通过，包含两种模式经加密传输的回环。未跑全工作区、Clippy 和外部互通。
- 主工作区确认父提交 71b66e7 与 9f8f009、差异检查及 bundle 验证通过，快进并推送 edde7c7。远端 main 已核对，已合入的本地分支删除，工作树分离保留在 9f8f009。
