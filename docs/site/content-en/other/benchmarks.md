---
title: Benchmarks
sidebar_position: 2
---

# Benchmarks

Results are grouped by measurement method and by version. Recovery v2 is the FEC and retransmission logic added in commit `3ba8cdb`, now in `main`.

- **Before v2**: measured before that commit.
- **Recovery v2**: from `docs/adtp_research_v2_report.md` (`adtp_lab` v2 and `recovery_bench`).

## 1. GF(2⁸) SIMD (`mul_add_slice`)

| Version | SIMD Throughput | Per Packet | Speedup vs Scalar |
| --- | :---: | :---: | :---: |
| Before v2 | `36.3 GB/s` | — | `14.51x` |
| Recovery v2 | `35,662.7 MB/s` | `39.3 ns` | `14.05x` |

## 2. Loopback UDP (`adtp_bench`)

### Before v2

| Scenario | Link | Mode / Dial | Throughput | Duration | Notes |
| --- | --- | --- | :---: | :---: | --- |
| S1 Clean (4 MiB) | 40 ms, 0% | `retx(bbr3)` vs `fec(-100/0/+100)` | `126.29` vs `127.59/129.88/127.74 Mbps` | `265.7` vs `258.4–263.0 ms` | `0.0%` overhead |
| S1 Clean (16 MiB) | 40 ms, 0% | `retx(bbr3)` vs `fec(-100/0/+100)` | `381.50` vs `318.92/323.53/321.07 Mbps` | `351.8` vs `414.9–420.8 ms` | `0.0%` overhead |
| S2 Random Loss + Reorder | 80 ms, 3% loss, 5% reorder, 2 MiB | `retx(bbr3)` vs `fec(0/+100)` | `21.85` vs `22.61/24.54 Mbps` | `767.7` vs `741.9/683.5 ms` | retx `101` vs `15/25` |
| S3 Burst Loss | 100 ms, 8% GE, 4×256 KiB | `retx(bbr3)` vs `fec(0/-100)` | `13.43` vs `18.81/22.44 Mbps` | `624.4` vs `446.0/373.9 ms` | retx `72` vs `45/32` |
| S4 Proxy Loopback (32 MiB) | `127.0.0.1` UDP, `fec(0)` | `VLESS` / `SS2022` | `1417.35 / 1376.95 Mbps` | `189.4 / 194.9 ms` | `0.0%` overhead |
| S5 Severe Loss | 120 ms, 15% GE, 1 MiB | `retx(bbr3)` vs `fec(0/-100)` | `13.23` vs `12.79/12.74 Mbps` | `634.2` vs `656.1/658.3 ms` | retx `125` vs `64/72` |
| S6 Wi-Fi Jitter | 40 ms + 15–25 ms, 0.5%, 2 MiB | `retx(bbr3)` vs `fec(0/+100)` | `33.57` vs `51.42/54.35 Mbps` | `499.7` vs `326.3/308.7 ms` | retx `761` vs `107/23` |
| S7 Step Change | 40 ms, 0%→8% GE→0% | `fec(-100/0)` | — | `63–64 ms` ramp, ~`1s` decay | Final `0.00%` |

### Recovery v2

- Proxy loopback (32 MiB, default FEC): `VLESS-over-ADTP` reaches `258.95 Mbps` and `SS2022-over-ADTP` reaches `307.37 Mbps`.
- Wi-Fi jitter: `fec(dial=0)` reaches `27.39 Mbps` with `5` retx. `retx(bbr3)` reaches `25.36 Mbps` with `17` retx.
- Short and medium flows: `fec(dial=0)` is slower than `retx(bbr3)` in the three scenarios below.
  - Clean, 16 MiB: `199.05` vs `288.77 Mbps`.
  - 3% loss, 2 MiB: `12.78` vs `21.40 Mbps`.
  - 8% GE, 1 MiB: `6.56` vs `9.78 Mbps`.

## 3. CPU Decision Latency (`recovery_bench`)

| Step | Naive DP | Single-Pass Forward DP | Amortized / pkt @ 20 Mbps, 40 ms |
| --- | :---: | :---: | :---: |
| `delay-model plan` | `11,055 ns` | `1,096 ns` (`10.1x`) | `13.16 ns` |
| `online: bandit + plan` | `11,063 ns` | `1,104 ns` | `13.24 ns` |
| `neural: MLP + plan` | `11,671 ns` | `1,706 ns` | `20.47 ns` |
| MLP inference | `616 ns` | `609 ns` | `7.31 ns` |

## 4. Virtual-Clock Sim (`adtp_lab` v2, 108 scenarios × 30 seeds)

| Metric | `legacy` (30s) | `f53_default` (10s ref) | `v2 analytic-noexo` (30s) | `v2 default` (30s) | `v2 delay-model` (30s) |
| --- | :---: | :---: | :---: | :---: | :---: |
| Completion rate | `3185/3240` | `1079/1080` | `3185/3240` | `3240/3240` | `3240/3240` |
| Bulk mean % of bound | `75.5%` | `83.2%` | `80.0%` | `83.2%` | `82.8%` |
| Non-bulk mean p99 / overhead | `676.7 ms / 1.313` | `510.9 ms / 1.294` | `521.3 ms / 1.311` | `520.2 ms / 1.312` | `512.5 ms / 1.400` |
| Shared mean `q_mean` | `25.9 ms` | `58.5 ms` | `29.2 ms` | `32.0 ms` | `41.4 ms` |
| Shared mean `qdrop` | `141` | `1970` | `280` | `314` | `1128` |
| Shared mean Jain | `0.949` | `0.964` | `0.972` | `0.969` | `0.969` |

Before v2, the 42-point `adtp_sim` grid has a mean efficiency of `94.85%` and a minimum of `87.72%`.

## 5. Known Gaps

- `fec(dial=0)` is slower than `retx(bbr3)` on short and medium flows. These results predate commit `c8a8253`, which fixes a slow FEC start, and have not been measured again.
- `delay-model` adds `+0.088` overhead and is not the default.
- The `qdrop` trade-offs at high RTT (300–600 ms) are unresolved. Results have not been cross-checked against `tc netem` on a real kernel.

## 6. Reproducing

```sh
# Add `git checkout 3ba8cdb^` first to test the version before v2
cargo run --release -p calibox-adtp --example adtp_sim --offline
cargo run --release -p calibox-adtp --example adtp_bench --offline

# Recovery v2
systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% \
  cargo build --release -p calibox-adtp --example adtp_lab --example recovery_bench --example adtp_bench -j 12
./target/release/examples/recovery_bench
./target/release/examples/adtp_bench
./target/release/examples/adtp_lab --seeds 30 --variant default --json default_30.json
```
