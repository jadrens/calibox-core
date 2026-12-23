# Codex / rtt3 / 长 RTT
状态：待集成
分支：feat/adtp-long-rtt
基线：main 862d330
依赖：无
范围：crates/adtp/src/optimizer 长 RTT 拥塞控制与测试，docs/adtp_long_rtt.md
## 2026-12-23T15:40+08:00
- 评估无损长 RTT 窗口行为，独立于短流任务。
- ADTP_LAB_TRACE 初步看到 600 ms 链路 2.85 s 时已过早退出，速率 0.58 Mbps，且 150 ms 稳态阈值超过模拟排队上限。首轮改为最短一轮平台，限制排队门槛。
- 首轮 5 种子：600 ms 长流丢包 1901→0，吞吐 6.17→6.12，300 ms 长流下降。第二轮限定超出 3 个观测窗口，调整起速期限，避免初始 ACK 间距长期限制速率。
- 第二轮 adtp_lab --scenario rtt --seeds 5：600 ms 无损长流 6.174→7.184，队列丢包 1901→41；2% 丢包长流 6.092→6.871，队列丢包 191→4.6；300 ms 匹配场景无变化。提取 long_feedback_path 判定，补两项测试及文档。测试构建中对未使用的 ss 和 dirtls 开发依赖禁用优化。
- 2026-12-23T15:45+08:00 cargo test --release -p calibox-adtp --lib 140 passed；git diff --cached --check 通过。待主任务集成复测，未测公网和极高 RTT 公平性。
