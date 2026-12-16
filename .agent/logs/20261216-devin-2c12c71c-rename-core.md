# calibox-core 项目命名与 GitHub 集成
状态：已完成
分支：chore/rename-calibox-core
基线：main 4a931a1
范围：仓库、根包与 CLI、内部传输库、版本输出、文档和测试入口。宿主 ABI 仍使用 libcalibox.so 与 calibox_run_v1。拨号功能单独在 feat/dialer-proxy 上跟进同一命名。

## 2026-12-16 · 集成验证

- 主工作树改名并修复关联工作树。新建 GitHub 仓库 `jadrens/calibox-core`，按用户要求设为公开。Rust 1.96 全工作区 334 项通过、2 项特权测试忽略。格式与严格 Clippy 通过。Linux 与 Android 示例通过配置校验，CLI 及控制器均报告 `calibox-core 0.1.0`。
