# Devin / 2c12c71c / DirTLS 原地升级核对

状态：已完成
分支：fix/dirtls-inplace-upgrade
基线：main 0823735
依赖：Ultra dd1e873f 的同基线独立交付
范围：crates/dirtls 的 TLS 1.2 与 HRR 连接复用及回归检查。并行的 feat/vless-encryption、feat/xudp-reuse-mode 分别负责 VLESS 加密和 XUDP，此处沿用原接口。

## 2026-12-16 · 路径核对

- Xray 6b40aadc 服务端对 HRR 与非 TLS 1.3 ServerHello 选择原地升级，Xray 与 mihomo c3748339 客户端命中升级标识后复用原 TCP。只做本机源码对照。
- 主线已有对应的客户端与服务端分支。复用 6938e2b 工作树测试二进制运行 `upgrade_tests::`，6 项通过，0.30 秒。与 0823735 仅有集成日志差异。TLS 1.2 和 HRR 都断言代理和源站各一次连接，TLS 1.3 正常直通，损坏的升级应答触发重拨。

## 2026-12-16 · 集成

- 复核 Ultra 交付 `4e02511`。成功升级时的源站 ClientHello 与代理连接数一致，额外 REALITY 目标连接为零。新增连续请求断言，验证同一出站重复连接同一目标的行为。子代理专项 7 项通过，合并前 `git diff --check` 通过。
- 本次变更限于回归测试和文档。沿用现有协议实现，未运行全量测试、跨实现复测或分段响应专项。并行分支独立交付。
