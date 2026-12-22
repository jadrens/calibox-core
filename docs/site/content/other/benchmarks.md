---
title: 性能基准
sidebar_position: 2
---

# 性能基准

以下数据来自两个分支，按测试方法分为 SIMD 微基准、真实回环、CPU 决策耗时和虚拟时钟仿真．不同来源、不同方法的结果不能直接比较．

- `main` 分支的数据来自仓库 `docs/adtp.md` §8.3．
- `feat/adtp-recovery-v2` 分支的数据来自研究报告 `docs/adtp_research_v2_report.md`，含 `adtp_lab` v2 与 `recovery_bench` 的结果．

## 1. GF(2⁸) SIMD（`mul_add_slice`）

| 分支 | SIMD 吞吐 | 单包耗时 | 相对标量加速 |
| --- | :---: | :---: | :---: |
| `main` | `36.3 GB/s` | — | `14.51x` |
| `feat/adtp-recovery-v2` | `35,662.7 MB/s` | `39.3 ns` | `14.05x` |

## 2. 真实回环 UDP（`adtp_bench`）

### 2.1 `main` 分支

| 场景 | 链路条件 | 模式 / 挡位 | 吞吐 | 耗时 | 备注 |
| --- | --- | --- | :---: | :---: | --- |
| S1 干净 (4 MiB) | 40 ms, 0% | `retx(bbr3)` vs `fec(-100/0/+100)` | `126.29` vs `127.59/129.88/127.74 Mbps` | `265.7` vs `258.4–263.0 ms` | 冗余 `0.0%` |
| S1 干净 (16 MiB) | 40 ms, 0% | `retx(bbr3)` vs `fec(-100/0/+100)` | `381.50` vs `318.92/323.53/321.07 Mbps` | `351.8` vs `414.9–420.8 ms` | 冗余 `0.0%` |
| S2 随机丢包+乱序 | 80 ms, 3% loss, 5% reorder, 2 MiB | `retx(bbr3)` vs `fec(0/+100)` | `21.85` vs `22.61/24.54 Mbps` | `767.7` vs `741.9/683.5 ms` | retx `101` vs `15/25` |
| S3 晚高峰突发 | 100 ms, 8% GE, 4×256 KiB | `retx(bbr3)` vs `fec(0/-100)` | `13.43` vs `18.81/22.44 Mbps` | `624.4` vs `446.0/373.9 ms` | retx `72` vs `45/32` |
| S4 代理回环 (32 MiB) | `127.0.0.1` UDP, `fec(0)` | `VLESS` / `SS2022` | `1417.35 / 1376.95 Mbps` | `189.4 / 194.9 ms` | 冗余 `0.0%` |
| S5 严重弱网 | 120 ms, 15% GE, 1 MiB | `retx(bbr3)` vs `fec(0/-100)` | `13.23` vs `12.79/12.74 Mbps` | `634.2` vs `656.1/658.3 ms` | retx `125` vs `64/72` |
| S6 Wi-Fi 高抖动 | 40 ms + 15–25 ms, 0.5%, 2 MiB | `retx(bbr3)` vs `fec(0/+100)` | `33.57` vs `51.42/54.35 Mbps` | `499.7` vs `326.3/308.7 ms` | retx `761` vs `107/23` |
| S7 动态突变 | 40 ms, 0%→8% GE→0% | `fec(-100/0)` | — | `63–64 ms` 内拉升冗余，约 `1s` 归零 | 最终 `0.00%` |

### 2.2 `feat/adtp-recovery-v2` 分支

- 代理回环（32 MiB，默认 FEC）：`VLESS-over-ADTP` 为 `258.95 Mbps`，`SS2022-over-ADTP` 为 `307.37 Mbps`．
- Wi-Fi 高抖动：`fec(dial=0)` 为 `27.39 Mbps`（`5` 次重传），`retx(bbr3)` 为 `25.36 Mbps`（`17` 次重传）．
- 动态突变：冗余在 `7.0 RTT` 内拉升至 `34.3%`，链路恢复后 `27 ms` 归零．
- 短流和中等长度的流落后于 `retx(bbr3)`．Clean 16 MiB 为 `199.05` 对 `288.77 Mbps`，3% 随机丢包 2 MiB 为 `12.78` 对 `21.40 Mbps`，GE 8% 1 MiB 为 `6.56` 对 `9.78 Mbps`．

## 3. CPU 决策耗时（`recovery_bench`，`feat/adtp-recovery-v2`）

| 步骤 | 朴素 DP | 单次前向 DP | 摊销每包 @ 20 Mbps / 40 ms |
| --- | :---: | :---: | :---: |
| `delay-model plan` | `11,055 ns` | **`1,096 ns`**（`10.1x`） | `13.16 ns` |
| `online: bandit + plan` | `11,063 ns` | **`1,104 ns`** | `13.24 ns` |
| `neural: MLP + plan` | `11,671 ns` | **`1,706 ns`** | `20.47 ns` |
| MLP 推理 | `616 ns` | **`609 ns`** | `7.31 ns` |

## 4. 虚拟时钟仿真（`adtp_lab` v2，108 情景 × 30 种子）

| 指标 | `legacy` (30s) | `f53_default` (10s ref) | `v2 analytic-noexo` (30s) | `v2 default` (30s) | `v2 delay-model` (30s) |
| --- | :---: | :---: | :---: | :---: | :---: |
| 完成率 | `3185/3240` | `1079/1080` | `3185/3240` | **`3240/3240`** | **`3240/3240`** |
| 大流均值 % of bound | `75.5%` | `83.2%` | `80.0%` | **`83.2%`** | `82.8%` |
| 非批量均值 p99 / 开销 | `676.7 ms / 1.313` | `510.9 ms / 1.294` | `521.3 ms / 1.311` | **`520.2 ms / 1.312`** | `512.5 ms / 1.400` |
| 共享瓶颈均值 `q_mean` | `25.9 ms` | `58.5 ms` | `29.2 ms` | **`32.0 ms`** | `41.4 ms` |
| 共享瓶颈均值 `qdrop` | `141` | `1970` | `280` | **`314`** | `1128` |
| 共享瓶颈均值 Jain | `0.949` | `0.964` | `0.972` | **`0.969`** | `0.969` |

`main` 分支的 `adtp_sim` 在 42 点网格（`C = 50 Mbps, D_0 = 40 ms, K = 16`）上的平均效率为 `94.85%`，最低为 `87.72%`．

## 5. 已知短板与未测项

- 在 `feat/adtp-recovery-v2` 分支上，`fec(dial=0)` 传输短、中突发数据时，起速仍慢于 `retx(bbr3)`．
- `delay-model` 的开销增加 `+0.088`，暂未设为默认．
- 高 RTT（300–600 ms）下 `qdrop` 的权衡仍待优化．短流 `x-flows-20k-rtt300-rand3` 的 p99 为 `877 ms`，oracle 为 `163 ms`．
- 尚未在真实内核的 `tc netem` 环境中交叉验证．

## 6. 复现命令

```sh
# main
cargo run --release -p calibox-adtp --example adtp_sim --offline
cargo run --release -p calibox-adtp --example adtp_bench --offline

# feat/adtp-recovery-v2
git checkout feat/adtp-recovery-v2
systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% \
  cargo build --release -p calibox-adtp --example adtp_lab --example recovery_bench --example adtp_bench -j 12
./target/release/examples/recovery_bench
./target/release/examples/adtp_bench
./target/release/examples/adtp_lab --seeds 30 --variant default --json default_30.json
```
