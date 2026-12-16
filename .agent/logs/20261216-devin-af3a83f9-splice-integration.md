# devin / af3a83f9 / splice-integration
状态：待集成
分支：fix/splice-integration
基线：main (9bac650)
依赖：feat/client-tcp-splice (78b254d)
范围：合并冲突 crates/dirtls/src/upgrade_tests.rs、docs/configuration.md；修复 src/dialer.rs、crates/dirtls/src/lib.rs；新增 tests/splice.rs；文档 crates/dirtls/README.md、docs/{development-log.md,debug-log.md}

## 2026-12-16T19:20+08:00

- 目标：审核并合并 `feat/client-tcp-splice`，保留双方历史，只修确定的功能问题。不推送，不开 PR。
- 合并：`git merge --no-ff feat/client-tcp-splice`。两处同位置新增冲突保留双方：升级测试保留主线的升级计数与加密用例和分支的 `client_splice_tests`；配置说明保留主线的 Chrome 155、多域名、ML-DSA-65、版本限制，追加分支的客户端 splice 说明。
- 确定的问题与修复：
  1. `Engine::build` 登记的节点是 `Dialers::handler` 包装，包装未转发 `relay_direct_tcp`，真实入口始终落入 trait 默认实现，`dirtls` 客户端直通不生效。已在 `src/dialer.rs` 转发，进入时取一次图条目并持有到结束。
  2. 直通路径首次拨号没有时限，修复 1 生效后会比普通路径的 15 秒宽松得多。已在 `crates/dirtls/src/lib.rs` 加 15 秒上限。
- 审核结论（读代码）：
  - 入口：SOCKS5 CONNECT、TPROXY、TUN `auto-redirect` 都进入 `Engine::relay_tcp`，再调用节点的 `relay_direct_tcp`；`DIRECT` 在引擎内对两个内核套接字做双向 `splice(2)`。
  - 计量与限额：带账号的连接和 DNS 劫持端口回到 `open_tcp`，限额照旧生效。直通路径的首包、嗅探前缀和 ServerHello 各计一次，之后由 `splice` 回调和 `MeteredTcp` 按实际写出字节计数。
  - 关闭与半关闭：取消令牌包住整个直通转发，取消即丢弃两端套接字。一侧 EOF 时对另一侧 `shutdown(Write)`，另一方向继续。
  - 嗅探与应答顺序：需要嗅探时先发成功应答再读前缀，之后不再重复应答；不嗅探时拨通后才发成功应答，失败发失败应答。
  - `dialer-proxy`：出站自带拨号器时交还套接字，引擎走普通 `connect`。
  - 非 Linux：新接口都在 `cfg(target_os = "linux")` 后，Windows 目标检查通过。
- 验证：见[调试日志](../../docs/debug-log.md)“客户端 TCP splice 集成快检”。
- 局限：未跑全量测试；经引擎的拼接成功、计数和半关闭没有端到端用例；TPROXY 与 TUN 入口未实测。
- 交接：`/home/ubuntu/calibox-splice-integrated.bundle`（`fix/splice-integration ^9bac650 ^78b254d`）。分支日志 `20261216-gemini-385aa3ae-client-tcp-splice.md` 随合并带入，状态由集成者更新。
