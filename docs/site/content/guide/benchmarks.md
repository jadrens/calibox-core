---
title: 实测基准与评测口径
sidebar_position: 3
---

本页汇总 `calibox-core` 的 ADTP 传输层基准数据，严格区分以下三类测试口径与**两个分支来源**，禁止混用比较：

1. **真实回环 UDP（`adtp_bench`）**：完整协议栈走 `127.0.0.1` UDP 套接字（含模拟链路延时/丢包/抖动/突发与真实 `VLESS`/`SS2022` 代理回环）。
2. **CPU 微基准（`recovery_bench` 与 `adtp_bench` 内置 GF(2⁸) 段）**：单核纯计算延迟与吞吐。
3. **虚拟时钟仿真（`adtp_lab` 与 `adtp_sim`）**：真实协议栈运行在确定性虚拟时钟与排队模型上，用于大规模多随机种子（30 种子 × 108 情景）回归与公平性验证。

| 分支标识 | 说明 |
| :--- | :--- |
| **`main`** | 数据来自仓库 `docs/adtp.md` §8.3（已合入主干） |
| **`feat/adtp-recovery-v2`** | 数据来自研究分支 `docs/adtp_research_v2_report.md`（待集成至 `main`，含 `adtp_lab` v2、`recovery_bench` 与单次前向 DP） |

## 1. GF(2⁸) SIMD 微基准

测量热点算子 `mul_add_slice(dst, src, coeff)`（`perf.gf256-fec: simd` vs `scalar`）：

| 分支 | SIMD 吞吐 | 单包耗时 | 相对标量加速比 |
| :--- | :---: | :---: | :---: |
| `main` (`docs/adtp.md` §8.3) | `36.3 GB/s` | — | `14.51x` |
| `feat/adtp-recovery-v2` (`adtp_bench`) | `35,662.7 MB/s` | `39.3 ns` / 包 | `14.05x` |

## 2. 真实回环 UDP：`adtp_bench` 7 大场景

### 2.1 `main` 分支记录（`docs/adtp.md` §8.3）

命令：`cargo run --release -p calibox-adtp --example adtp_bench --offline`

| 场景 | 链路条件 | 模式 / 挡位 | 有效吞吐 | 耗时 | `D_avg` / `D_95` | 冗余 / FEC 恢复 / 重传 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **S1 干净专线 (4 MiB)** | 40 ms, 0% loss | `retx(bbr3)` vs `fec(-100/0/+100)` | `126.29` vs `127.59 / 129.88 / 127.74 Mbps` | `265.7` vs `258.4–263.0 ms` | `42.4–42.6` / `44.6–45.7 ms` | `0.0%` / `0` / `0` |
| **S1 干净专线 (16 MiB)** | 40 ms, 0% loss | `retx(bbr3)` vs `fec(-100/0/+100)` | `381.50` vs `318.92 / 323.53 / 321.07 Mbps` | `351.8` vs `414.9–420.8 ms` | `41.6–41.7` / `42.2–42.8 ms` | `0.0%` / `0` / `0` |
| **S2 随机丢包+乱序** | 80 ms, 3% loss, 5% reorder, 2 MiB | `retx(bbr3)` / `retx(copa)` vs `fec(0 / +100)` | `21.85 / 20.13` vs `22.61 / 24.54 Mbps` | `767.7 / 833.5` vs `741.9 / 683.5 ms` | `82.6–83.4` / `86.1–88.3 ms` | retx: `101/98` vs `15/25` (`fec_rec=83/54`) |
| **S3 晚高峰突发** | 100 ms, 8% GE burst, 4×256 KiB | `retx(bbr3)` vs `fec(0 / -100)` | `13.43` vs `18.81 / 22.44 Mbps` | `624.4` vs `446.0 / 373.9 ms` | `105.7` vs `104.2` / `116.4` vs `111.2–112.5 ms` | retx: `72` vs `45/32` (`fec_rec=27/50`) |
| **S4 代理回环 (32 MiB)** | `127.0.0.1` UDP, `fec(dial=0)` | `VLESS-over-ADTP` / `SS2022-over-ADTP` | `1417.35` / `1376.95 Mbps` | `189.4` / `194.9 ms` | — | `0.0%` 冗余，SIMD `36.3 GB/s` |
| **S5 严重弱网突发** | 120 ms, 15% GE burst, 1 MiB | `retx(bbr3)` vs `fec(0 / -100)` | `13.23` vs `12.79 / 12.74 Mbps` | `634.2` vs `656.1 / 658.3 ms` | `124.6` vs `123.8–125.1` / `134.4` vs `131.6 ms` | retx: `125` vs `64/72` (`fec_rec=52/42`) |
| **S6 Wi-Fi 高抖动低丢包** | 40 ms + 15–25 ms jitter, 0.5% loss, 2 MiB | `retx(bbr3)` vs `fec(0 / +100)` | `33.57` vs `51.42 / 54.35 Mbps` | `499.7` vs `326.3 / 308.7 ms` | `60.5` vs `59.6–60.0` / `66.5` vs `63.5–64.0 ms` | retx: `761` vs `107/23` (`fec_rec=473/279`) |
| **S7 动态突变链路** | 40 ms, 0% → 8% GE → 0% | `fec(dial=-100 / 0)` | P1 均 `0.00%` 冗余 | P2 `63–64 ms` (~1.6 RTT) 拉升至 ≥10% (峰 `60.0%`) | P3 `1043–1146 ms` 归零 | `final_red=0.00%` (`fec_rec=70/75`) |

### 2.2 `feat/adtp-recovery-v2` 分支交叉检查（30s 运行）

同一 `adtp_bench` 二进制在该研究分支测试批次中的实测摘要（绝对吞吐低于 `main` 记录批次，反映不同运行环境/调度压力及恢复逻辑变更）：

- **代理回环（32 MiB，默认 FEC）**：`VLESS-over-ADTP` **`258.95 Mbps`**，`SS2022-over-ADTP` **`307.37 Mbps`**。
- **Wi-Fi 高抖动（40 ms + 15–25 ms, 0.5% 丢包）**：`fec(dial=0)` **`27.39 Mbps`**（`5` retx），对比 `retx(bbr3)` `25.36 Mbps`（`17` retx）。
- **动态突变链路（0% → 8% GE → 0%）**：`7.0 RTT` 拉升至 `34.3%`，恢复后 **`27 ms` 归零**。
- **短/中突发起速差距（如实记录）**：`fec(dial=0)` 落后于 `retx(bbr3)`：
  - Clean 16 MiB：`199.05` vs `288.77 Mbps`
  - 3% 随机丢包 2 MiB：`12.78` vs `21.40 Mbps`
  - GE 8% 突发 1 MiB：`6.56` vs `9.78 Mbps`

## 3. CPU 决策耗时：`recovery_bench`（`feat/adtp-recovery-v2`）

将两状态 Gilbert-Elliott 马尔可夫链 `block_fail_prob` 改为零堆分配的单次前向 DP 表后的单次决策耗时：

| 步骤 | 朴素 DP | 单次前向 DP（当前） | 摊销每包 @ 20 Mbps / 40 ms |
| :--- | :---: | :---: | :---: |
| `delay-model plan` | `11,055 ns` | **`1,096 ns`**（`10.1x` 提速） | `13.16 ns` |
| `online: bandit + plan` | `11,063 ns` | **`1,104 ns`** | `13.24 ns` |
| `neural: MLP + plan` | `11,671 ns` | **`1,706 ns`** | `20.47 ns` |
| MLP 推理 alone | `616 ns` | **`609 ns`** | `7.31 ns` |

## 4. 虚拟时钟仿真：`adtp_lab` v2（108 情景 × 30 种子）

**分支来源**：`feat/adtp-recovery-v2`（4 变体共 12,960 次真实协议栈虚拟时钟仿真，108 情景 = 原 46 + 47 `x-` + 6 `v2-shared` + 9 `v2-link`）。修复 `fluid_bound` 逐种子时间窗后，30 种子 × 102 个单连接情景 0 次超过 100.5%。

### 4.1 总体汇总

| 指标 | `legacy` (30s) | `f53_default` (10s ref) | `v2 analytic-noexo` (30s) | `v2 default` (30s) | `v2 delay-model` (30s) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 完成率（3,240 局） | `3185/3240` * | `1079/1080` † | `3185/3240` * | **`3240/3240`** | **`3240/3240`** |
| 单连接大流均值 % of bound | `75.5%` | `83.2%` | `80.0%` | **`83.2%`** | `82.8%` |
| 非批量均值 p99 / 开销 | `676.7 ms / 1.313` | `510.9 ms / 1.294` | `521.3 ms / 1.311` | **`520.2 ms / 1.312`** | `512.5 ms / 1.400` |
| 共享瓶颈均值 `q_mean` | `25.9 ms` | `58.5 ms` | `29.2 ms` | **`32.0 ms`** | `41.4 ms` |
| 共享瓶颈均值 `qdrop` | `141` | `1970` | `280` | **`314`** | `1128` |
| 共享瓶颈均值 Jain | `0.949` | `0.964` | `0.972` | **`0.969`** | `0.969` |
| 相对 `legacy` 重大改善 / 退化 | — | `50 / 20` | `64 / 15` | `64 / 36` ‡ | — |
| 相对 `v2 default` 重大改善 / 退化 | — | — | — | — | `27 / 15` |

注：
- `*` `legacy` 与 `noexo` 在 `x-jitter30-long`、`x-jitter30-rand2-long` 上仅 `2–3/30` 完成。
- `†` `f53_default` 在 `v2-handshake-loss15-short` 上 `9/10` 完成。
- `‡` 36 项退化明细见该分支 `docs/adtp_lab_results/v2/default_vs_legacy_30.md`，多数为 `stall`/`qdrop`/`ov` 次级权衡。

### 4.2 代表性情景明细

（`legacy` / `v2 default` 为 30 种子；`f53` / `oracle` 为 10 种子参照；`oARQ` = Oracle ARQ 吞吐上界，`oFEC30` = 固定 30% FEC p99 参照）

| 情景 | 吞吐 Mbps `leg / f53 / v2 / oARQ` | p99 ms `leg / f53 / v2 / oFEC30` | 开销 `leg / f53 / v2` | `qdrop` `leg / f53 / v2` | Jain `f53 / v2` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `clean-bulk` | `19.05 / 19.05 / 19.05 / 19.59` | `2468 / 2468 / 2468 / 3197` | `1.014 / 1.014 / 1.014` | `0 / 0 / 0` | — |
| `rand5-bulk` | `15.63 / 16.92 / 16.78 / 18.11` | `2978 / 2697 / 2694 / 3182` | `1.188 / 1.084 / 1.088` | `0 / 0 / 0` | — |
| `rand15-bulk` | `12.65 / 14.13 / 14.52 / 15.81` | `2560 / 2232 / 2210 / 2423` | `1.436 / 1.222 / 1.223` | `0 / 0 / 0` | — |
| `rand30-bulk` | `6.68 / 7.38 / 8.94 / 12.26` | `3872 / 3594 / 2473 / 2571` | `1.727 / 1.474 / 1.479` | `0 / 0 / 0` | — |
| `x-rand30-long` | `5.78 / 6.45 / 10.11 / 13.59` | `13708 / 13425 / 7312 / 6597` | `1.732 / 1.451 / 1.452` | `0 / 0 / 0` | — |
| `rtt300-clean-bulk` | `13.45 / 13.45 / 12.78 / 18.84` | `2317 / 2317 / 1951 / 3067` | `1.017 / 1.017 / 1.130` | `0 / 0 / 203` | — |
| `x-rtt600-clean-long` | `8.04 / 8.46 / 8.99 / 9.61` | `8524 / 8392 / 10320 / 8476` | `1.157 / 1.086 / 1.133` | `2004 / 1863 / 3364` | — |
| `x-jitter30-long` | `1.63 / 18.28 / 15.89 / 19.64` | `234680 / 4053 / 6442 / 4397` | `1.021 / 1.072 / 1.036` | `180 / 2476 / 944` | — |
| `x-jitter30-rand2-long` | `1.98 / 16.98 / 13.18 / 19.25` | `204403 / 4409 / 9498 / 4401` | `1.060 / 1.082 / 1.050` | `32 / 1875 / 591` | — |
| `x-shallowq-rand2-long` | `17.25 / 19.15 / 19.16 / 19.30` | `4024 / 3560 / 3550 / 4342` | `1.219 / 1.070 / 1.049` | `2781 / 1423 / 517` | — |
| `mix-interactive+bulk-rand3` | `16.21 / 16.18 / 16.96 / 18.79` | `105 / 108 / 105 / 96` | `1.144 / 1.143 / 1.081` | `0 / 0 / 0` | — |
| `mix-interactive+bulk-ge` | `14.91 / 15.16 / 17.04 / 18.83` | `150 / 147 / 157 / 146` | `1.235 / 1.226 / 1.087` | `0 / 0 / 28` | — |
| `flows-20k-clean` | `1.59 / 1.59 / 1.59 / 1.59` | `89 / 104 / 48 / 42` | `1.015 / 1.015 / 1.015` | `0 / 0 / 0` | — |
| `x-flows-20k-rtt300-rand3` | `0.32 / 0.32 / 0.32 / 0.32` | `981 / 1043 / 877 / 163` | `1.152 / 1.144 / 1.201` | `0 / 0 / 0` | — |
| `v2-shared2-bw2-bulk` | `2.06 / 2.06 / 2.03 / 2.52` | — | `1.030 / 1.462 / 1.031` | `113 / 3815 / 143` | `0.997 / 0.995` |
| `v2-shared4-bw5-bulk` | `6.12 / 5.87 / 5.52 / 5.36` | — | `1.031 / 1.312 / 1.037` | `143 / 5054 / 383` | `0.980 / 0.981` |
| `v2-shared2-rtt300-clean-bulk` | `17.20 / 17.01 / 18.44 / 22.70` | — | `1.078 / 1.155 / 1.113` | `489 / 1658 / 1074` | `0.850 / 0.879` |
| `v2-shared2-stagger-bw5-bulk` | `5.12 / 5.84 / 5.41 / 5.52` | — | `1.054 / 1.171 / 1.060` | `100 / 1290 / 273` | `1.000 / 0.997` |
| `v2-policer-10m-32k-rand2-bulk` | `8.29 / 8.98 / 8.83 / 9.58` | `7671 / 7013 / 7178 / 8349` | `1.139 / 1.074 / 1.063` | `114 / 184 / 112` | — |
| `v2-handshake-loss15-short` | `6.41 / 5.58 / 6.44 / 7.41` | `257 / 263 / 258 / 199` | `1.394 / 1.416 / 1.392` | `0 / 0 / 0` | — |

### 4.3 `main` 分支 42 点离线网格（`adtp_sim`）

`docs/adtp.md` §8.3 中 `UtilityOptimizer`（`C = 50 Mbps, D_0 = 40 ms, K = 16`，穷举 `7×6 = 42` 组 `(x, y)`）结果：

- Mean Optimization Efficiency = **`94.85%`**，Min Efficiency = **`87.72%`**。
- 零丢包抑制（`dial = -100`）：Clean 40 RTT 阶段平均冗余 **`0.00%`**；8% GE 突发 **`1 RTT`** 内升至 ≥15%（峰 `60.0%`）；恢复 Clean 后归零 **`0.00%`**。

## 5. 短板、排除方案与未测项

1. **短/中突发起速落后 `retx(bbr3)`**：`feat/adtp-recovery-v2` 批次 `adtp_bench` 中，Clean 16 MiB（`199.05` vs `288.77 Mbps`）、3% 丢包 2 MiB（`12.78` vs `21.40 Mbps`）、GE 8% 1 MiB（`6.56` vs `9.78 Mbps`）。
2. **`delay-model` 未设为默认**：相对 `v2 default` 非批量 p99 降 `7.7 ms` 但开销增 `+0.088`，仍有 15 项重大退化（且 bandit 奖励尚未改为接收端交付延迟分位数）。
3. **高 RTT 起速与队列丢包权衡**：`rtt300-clean-bulk`（`qdrop 0→203`，吞吐 `13.45→12.78`）与 `x-rtt600-clean-long`（`qdrop 1863→3364`，吞吐 `8.04→8.99`）仍待改进退出判据。
4. **短流/交互流与 `oracle 30%` 差距**：`x-flows-20k-rtt300-rand3` p99 为 `877 ms`（对比 oracle `163 ms`），受跨短流 `p_eff` 衰减与冷起速波动影响。
5. **已实验并排除的错误方向**（`feat/adtp-recovery-v2`）：
   - 无原始排队门控直接放开 `losscomp_max = 0.6`：在无随机丢包/队列情景产生正反馈爆炸（`x-rtt600-clean-long` qdrop `1863→5615`，`x-bw-osc-20-8-3s-long` `9472→34876`）。
   - 朴素 `hr_fec`（70% 余量）：开销飙升（`flows-20k-rand5` `1.182→1.595`）而 p99 仍远差于固定 30%。
   - `max_rtt_period_us = 1s`：导致高 RTT 冷启动过冲（`rtt300-clean-bulk` qdrop `0→1026`），已回退为 `120 ms`。
6. **未执行内核 `tc netem` 交叉校验**：尚无具备 `CAP_NET_ADMIN` / `sudo` 权限的测试机对真实 UDP + `netem` 抽样校验。

## 6. 复现命令

### `main` 分支（`adtp_sim` / `adtp_bench`）

```sh
cargo run --release -p calibox-adtp --example adtp_sim --offline
cargo run --release -p calibox-adtp --example adtp_bench --offline
```

### `feat/adtp-recovery-v2` 分支（`recovery_bench` / `adtp_bench` / `adtp_lab`）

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

相关协议参考：[ADTP 协议与参数](/docs/protocols/adtp)、[总览与运行模型](/docs/guide/overview)。
