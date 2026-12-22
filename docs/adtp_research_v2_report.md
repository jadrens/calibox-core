# ADTP 自适应恢复研究报告 v2（`feat/adtp-recovery-v2`）

状态：**已完成全部 3 个里程碑（v2 评测台 + 精确马尔可夫 DP + 核心恢复与拥塞修复 + 30 种子 × 108 情景全量验证），状态为“待集成”，建议按评审意见逐项验收后合入 `main`。**

## 1. 结论摘要

本轮基于 `origin/feat/adtp-adaptive-recovery`（`f53f19c`）在独立分支 `feat/adtp-recovery-v2` 上完成了评审 A / 评审 B 指出的核心阻断项与评测缺口，并通过 **108 情景 × 30 种子（4 变体共 12,960 次真实协议栈虚拟时钟仿真）+ 77 单测 + 18 E2E + 真实回环 UDP `adtp_bench`** 完成验证：

1. **【已解决】外生时延滤波共享瓶颈灾难**：增加 4%/RTT 衰减、`0.75 * jitter_spread` 封顶及 `jitter_spread > 8 ms` 排空测试门槛。6 个共享瓶颈情景（30 种子）均值：
   - 队列均值 `q_mean`：`58.5 ms (f53)` → **`32.0 ms (v2 default)`**（−45%）
   - 队列丢包 `qdrop`：`1,970 (f53)` → **`314 (v2 default)`**（**−84%**）
   - Jain 公平指数：`0.949 (legacy) / 0.964 (f53)` → **`0.969 (v2 default)`**
   - 同时保留抖动链路恢复：`x-jitter30-long` 从 `legacy` 1.63 Mbps（仅 2/30 完成）提升至 **`15.89 Mbps`（30/30 完成）**，且队列丢包较 `f53` 减少 62%（2476 → 944）。
2. **【已解决】`block_fail_prob` 突发丢包低估与性能**：替换为精确两状态 Gilbert-Elliott 马尔可夫链前向 DP（支持 `n ≤ 36, r ≤ 8`，零堆分配），并通过 7×6×8 全网格蒙特卡洛（每点 20–60 万块）标准误校验；随后优化为单次前向 DP 表，`delay-model plan` 耗时从 `11,055 ns` 压至 **`1,096 ns`（10.1× 提速，13.2 ns/包）**。
3. **【已解决】评测台与统计口径**：升级 `adtp_lab.rs`（108 情景：原 46 + 47 `x-` + 6 `v2-shared` + 9 `v2-link`）与 `compare.py`（逐种子配对 95% CI、`stall`/`qdrop`/`qmean`/`jain`/`complete`、不再双计大流时长 p99）。修复 `fluid_bound` 逐种子时间窗后，30 种子 × 102 个单连接情景 **0 次超过 100.5%**。
4. **【已解决】混合流（P2）与短流（P3）**：新增 `FecEncoder::emit_single_packet_repair`（`window_len = 1` 不扰动活动窗），大流走 ARQ-only，短/交互包在 3% 预算内独立单包保护；修复 `on_traffic_sample` 源包真实计数（不计重传）与空闲窗口重置；为 `headroom` 接入有限容量约束。
5. **【已解决】安全高丢包补偿（P1）与快速带宽下降跟踪（P5）**：先验证了直接放开 `losscomp_max=0.6` 会在无随机丢包/浅队列产生正反馈爆炸（如 `x-rtt600-clean-long` qdrop 1863→5615，`x-bw-osc` 9472→34876），随后改用**原始未滤波排队时延 < 4 ms、非高抖动、无 policer 历史且基线丢包 ≥ 4%** 的安全门控：`rand30-bulk` **`6.68 (leg) / 7.38 (f53) → 8.94 Mbps`**（0 qdrop），`x-rand30-long` **`5.78 / 6.45 → 10.11 Mbps`**（+74.9% vs legacy，0 qdrop），同时 `x-shallowq-rand2-long` qdrop **`2781 / 1423 → 517`**。
6. **【已解决】握手丢包竞态**：新情景 `v2-handshake-loss15-short` 暴露并修复了 lab 服务端单次 `accept()` 竞态，`default_30` 全量 **3,240 / 3,240（100.0%）完成**。
7. **【诚实未解决项】**：`delay-model` 虽已从 44 个重大退化降至 15 个，但仍以 +0.088 开销换取 −7.7 ms 非批量 p99，**未设为默认**；`rtt300-clean-bulk` 因 `cs_rtt_cap` 出现轻微队列丢包权衡；真实内核 `tc netem` 交叉校验尚未执行（无 root 权限）；`adtp_bench` 显示 `fec(dial=0)` 在 1–16 MiB 短中突发起速仍落后 `retx(bbr3)`。

## 2. 总体对比（108 情景，30 种子）

| 指标 | `legacy` (30s) | `f53_default` (10s ref) | `v2 analytic-noexo` (30s) | **`v2 default` (30s)** | `v2 delay-model` (30s) |
|---|---|---|---|---|---|
| 完成率（3,240 局） | 3185/3240* | 1079/1080† | 3185/3240* | **3240/3240** | **3240/3240** |
| 单连接大流均值 % of bound | 75.5% | 83.2% | 80.0% | **83.2%** | 82.8% |
| 非批量均值 p99 / 开销 | 676.7 ms / 1.313 | 510.9 ms / 1.294 | 521.3 ms / 1.311 | **520.2 ms / 1.312** | 512.5 ms / 1.400 |
| 共享瓶颈均值 `q_mean` | 25.9 ms | 58.5 ms | 29.2 ms | **32.0 ms** | 41.4 ms |
| 共享瓶颈均值 `qdrop` | 141 | 1970 | 280 | **314** | 1128 |
| 共享瓶颈均值 Jain | 0.949 | 0.964 | 0.972 | **0.969** | 0.969 |
| 相对 `legacy` 重大改善 / 退化 | - | 50 / 20 | 64 / 15 | **64 / 36‡** | - |
| 相对 `v2 default` 重大改善 / 退化 | - | - | - | - | 27 / 15 |

`*` `legacy` 与 `noexo` 在 `x-jitter30-long`、`x-jitter30-rand2-long` 上仅 2–3/30 完成。
`†` `f53_default` 在 `v2-handshake-loss15-short` 上 9/10 完成。
`‡` 完整逐项退化清单（含 95% CI）见 `docs/adtp_lab_results/v2/default_vs_legacy_30.md`，绝大部分为 `stall`/`qdrop`/`ov` 次级权衡（见第 5 节）。

## 3. 关键情景明细（`legacy`/`v2 default` 30 种子；`f53`/`oracle` 10 种子参照）

| 情景 | 吞吐 Mbps `leg / f53 / v2 / oARQ` | p99 ms `leg / f53 / v2 / oFEC30` | 开销 `leg / f53 / v2` | qdrop `leg / f53 / v2` | Jain `f53 / v2` |
|---|---|---|---|---|---|
| `clean-bulk` | 19.05 / 19.05 / 19.05 / 19.59 | 2468 / 2468 / 2468 / 3197 | 1.014 / 1.014 / 1.014 | 0 / 0 / 0 | - |
| `rand5-bulk` | 15.63 / 16.92 / 16.78 / 18.11 | 2978 / 2697 / 2694 / 3182 | 1.188 / 1.084 / 1.088 | 0 / 0 / 0 | - |
| `rand15-bulk` | 12.65 / 14.13 / **14.52** / 15.81 | 2560 / 2232 / 2210 / 2423 | 1.436 / 1.222 / 1.223 | 0 / 0 / 0 | - |
| `rand30-bulk` | 6.68 / 7.38 / **8.94** / 12.26 | 3872 / 3594 / **2473** / 2571 | 1.727 / 1.474 / 1.479 | 0 / 0 / 0 | - |
| `x-rand30-long` | 5.78 / 6.45 / **10.11** / 13.59 | 13708 / 13425 / **7312** / 6597 | 1.732 / 1.451 / 1.452 | 0 / 0 / 0 | - |
| `rtt300-clean-bulk` | 13.45 / 13.45 / 12.78 / 18.84 | 2317 / 2317 / 1951 / 3067 | 1.017 / 1.017 / 1.130 | 0 / 0 / 203 | - |
| `rtt600-rand2-bulk` | 3.85 / 3.93 / **4.06** / 6.89 | 4463 / 4303 / 4473 / 3055 | 1.106 / 1.105 / 1.123 | 0 / 0 / 0 | - |
| `x-rtt600-clean-long` | 8.04 / 8.46 / **8.99** / 9.61 | 8524 / 8392 / 10320 / 8476 | 1.157 / 1.086 / 1.133 | 2004 / 1863 / 3364 | - |
| `jitter30-bulk` | 4.68 / 14.66 / 10.45 / 19.44 | 49938 / 2694 / 5311 / 3172 | 1.015 / 1.018 / 1.015 | 0 / 5 / 2 | - |
| `x-jitter30-long` | 1.63 / 18.28 / **15.89** / 19.64 | 234680 / 4053 / 6442 / 4397 | 1.021 / 1.072 / **1.036** | 180 / 2476 / **944** | - |
| `x-jitter30-rand2-long` | 1.98 / 16.98 / **13.18** / 19.25 | 204403 / 4409 / 9498 / 4401 | 1.060 / 1.082 / **1.050** | 32 / 1875 / **591** | - |
| `x-shallowq-rand2-long` | 17.25 / 19.15 / **19.16** / 19.30 | 4024 / 3560 / **3550** / 4342 | 1.219 / 1.070 / **1.049** | 2781 / 1423 / **517** | - |
| `mix-interactive+bulk-rand3` | 16.21 / 16.18 / **16.96** / 18.79 | 105 / 108 / **105** / 96 | 1.144 / 1.143 / **1.081** | 0 / 0 / 0 | - |
| `mix-interactive+bulk-ge` | 14.91 / 15.16 / **17.04** / 18.83 | 150 / 147 / 157 / 146 | 1.235 / 1.226 / **1.087** | 0 / 0 / 28 | - |
| `x-mix-inter+bulk-rtt300-rand3` | 15.17 / 15.20 / **15.98** / 18.07 | 636 / 640 / 663 / 313 | 1.143 / 1.160 / **1.086** | 1 / 313 / **159** | - |
| `x-mix-inter+bulk-rand3-long` | 16.40 / 16.36 / **17.75** / 19.02 | 104 / 101 / **90** / 128 | 1.143 / 1.143 / **1.055** | 0 / 0 / 0 | - |
| `flows-20k-clean` | 1.59 / 1.59 / 1.59 / 1.59 | 89 / 104 / **48** / 42 | 1.015 / 1.015 / 1.015 | 0 / 0 / 0 | - |
| `x-flows-20k-rtt300-rand3` | 0.32 / 0.32 / 0.32 / 0.32 | 981 / 1043 / **877** / 163 | 1.152 / 1.144 / 1.201 | 0 / 0 / 0 | - |
| `x-rtt300-rand3-interactive` | 0.08 / 0.08 / 0.08 / 0.08 | 496 / 501 / **463** / 408 | 1.331 / 1.333 / 1.396 | 0 / 0 / 0 | - |
| `x-video1.8m-bw2-rand3` | 1.68 / 1.79 / 1.78 / 1.80 | 2222 / 379 / 425 / 6230 | 1.142 / 1.058 / **1.054** | 74 / 0 / 10 | - |
| `x-bw-drop-20-5-20-rand2-mix-long` | 13.20 / 13.06 / **14.06** / 14.76 | 465 / 551 / **370** / 139 | 1.157 / 1.216 / **1.071** | 1201 / 2562 / **1224** | - |
| `v2-bw-drop-20-2-20-rand2-mix-30m` | 11.49 / 11.77 / **12.32** / 13.36 | 1176 / 923 / 993 / 155 | 1.161 / 1.145 / **1.070** | 865 / 683 / **464** | - |
| `v2-shared2-bw2-bulk` | 2.06 / 2.06 / 2.03 / 2.52 | - | 1.030 / 1.462 / **1.031** | 113 / 3815 / **143** | 0.997 / 0.995 |
| `v2-shared4-bw5-bulk` | 6.12 / 5.87 / 5.52 / 5.36 | - | 1.031 / 1.312 / **1.037** | 143 / 5054 / **383** | 0.980 / **0.981** |
| `v2-shared2-rtt300-clean-bulk` | 17.20 / 17.01 / **18.44** / 22.70 | - | 1.078 / 1.155 / **1.113** | 489 / 1658 / **1074** | 0.850 / **0.879** |
| `v2-shared2-stagger-bw5-bulk` | 5.12 / 5.84 / 5.41 / 5.52 | - | 1.054 / 1.171 / **1.060** | 100 / 1290 / **273** | 1.000 / 0.997 |
| `v2-shared-cbr-bg-bw5-bulk` | 3.01 / 3.02 / 3.00 / 3.56 | - | 1.014 / 1.017 / 1.021 | 0 / 2 / 9 | - |
| `v2-policer-10m-32k-rand2-bulk` | 8.29 / 8.98 / 8.83 / 9.58 | 7671 / 7013 / 7178 / 8349 | 1.139 / 1.074 / **1.063** | 114 / 184 / **112** | - |
| `v2-handshake-loss15-short` | 6.41 / 5.58 / **6.44** / 7.41 | 257 / 263 / 258 / 199 | 1.394 / 1.416 / **1.392** | 0 / 0 / 0 | - |

## 4. 关键诊断与真实 UDP 交叉检查

### 4.1 诊断实验中排除的错误方向
- **直接放开 `losscomp_max = 0.6`（无原始队列门控）**：虽让 `x-rand30-long` 翻倍，但在零随机丢包/队列情景产生严重正反馈爆炸（`x-rtt600-clean-long` qdrop 1863→5615，`x-bw-osc-20-8-3s-long` 9472→34876，`x-rtt300-ge-long` 3963→20323）。
- **朴素 `hr_fec`（70% 余量）**：开销飙升（`flows-20k-rand5` 1.182→1.595）但 p99 仍远差于固定 30%（`x-flows-20k-rtt300-rand3` 855 ms vs oracle 163 ms）。
- **`max_rtt_period_us = 1s`**：导致 300/600 ms RTT 冷启动过冲（`rtt300-clean-bulk` qdrop 0→1026）。已回退为 120 ms，改用受限 `cs_rtt_cap`。

### 4.2 `recovery_bench`（决策耗时）
| 步骤 | 朴素 DP | **单次前向 DP（当前）** | 摊销每包 @ 20 Mbps / 40 ms |
|---|---|---|---|
| `delay-model plan` | 11,055 ns | **1,096 ns**（10.1× 提速） | 13.16 ns |
| `online: bandit + plan` | 11,063 ns | **1,104 ns** | 13.24 ns |
| `neural: MLP + plan` | 11,671 ns | **1,706 ns** | 20.47 ns |
| MLP 推理 alone | 616 ns | **609 ns** | 7.31 ns |

### 4.3 真实回环 UDP `adtp_bench`（exit 0，30s）
- GF(2⁸) SIMD 吞吐：**35,662.7 MB/s**（39.3 ns/包，相对标量 **14.05×**）。
- 代理回环（32 MiB，默认 FEC 模式）：`VLESS-over-ADTP` **258.95 Mbps**，`SS2022-over-ADTP` **307.37 Mbps**。
- Wi-Fi 高抖动（40 ms + 15–25 ms 抖动，0.5% 丢包）：`fec(dial=0)` **27.39 Mbps**（5 retx），优于 `retx(bbr3)` 25.36 Mbps（17 retx）。
- 动态链路恢复（0% → 8% GE → 0%）：7.0 RTT 拉升至 34.3%，恢复后 **27 ms 归零**。
- **诚实差距**：`fec(dial=0)` 在 Clean 16 MiB（199.05 vs 288.77 Mbps）、3% 丢包 2 MiB（12.78 vs 21.40 Mbps）、GE 8% 1 MiB（6.56 vs 9.78 Mbps）等短中突发起速上仍落后 `retx(bbr3)`。

## 5. 剩余问题与后续建议

1. **高 RTT 起速与队列丢包权衡**：`rtt300-clean-bulk`（qdrop 0→203，gp 13.45→12.78）与 `x-rtt600-clean-long`（qdrop 1863→3364，gp 8.04→8.99）可继续优化 `cs_rtt_cap` 或改为“连续 3 RTT 速率增长 < 25% 且无排队”退出条件。
2. **学习方法与 `delay-model`**：需先把 bandit 奖励改为接收端消息交付延迟分位数、动作改为直接选 `(s, r)`，并用 `adtp_lab` oracle 网格作为训练标签，再重评 `online`/`neural`。
3. **短流/交互流与 `oracle 30%` 差距**：`x-flows-20k-rtt300-rand3`（877 ms vs oracle 163 ms）主要源于跨短流 `p_eff` 衰减与冷起速波动；后续可考虑针对应用受限短流的最小保护下限与更平滑的 `y` 滞回。
4. **内核 `tc netem` 交叉验证**：本机已确认有 `tc utility, iproute2-7.3.0`，但本次未申请 sudo / `CAP_NET_ADMIN`；建议在具备权限的测试机上抽 6 个情景做真实 UDP `netem` 校验。

## 6. 复现命令

```sh
git checkout feat/adtp-recovery-v2
systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% \
  cargo test --release -p calibox-adtp -j 12
systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% \
  cargo build --release -p calibox-adtp --example adtp_lab --example recovery_bench --example adtp_bench -j 12

./target/release/examples/recovery_bench
./target/release/examples/adtp_bench
./target/release/examples/adtp_lab --seeds 30 --variant legacy --json legacy_30.json
./target/release/examples/adtp_lab --seeds 30 --variant default --json default_30.json
./target/release/examples/adtp_lab --seeds 30 --variant analytic-noexo --json analytic_noexo_30.json
./target/release/examples/adtp_lab --seeds 30 --variant delay-model --json delay_model_30.json
python3 docs/adtp_lab_results/compare.py legacy_30.json default_30.json
```

完整 30 种子对比明细见：
- `docs/adtp_lab_results/v2/default_vs_legacy_30.md`
- `docs/adtp_lab_results/v2/noexo_vs_legacy_30.md`
- `docs/adtp_lab_results/v2/delay_model_vs_default_30.md`
