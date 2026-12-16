# Devin / 2c12c71c / HY2 与客户端 TCP splice 联合集成
状态：进行中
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
