---
title: Benchmarks
sidebar_position: 2
---

# Benchmarks

The results come from GitHub Actions and are medians of several rounds. CI uses shared virtual machines, so only compare values within one table. The ADTP results come from [a run on 2026-12-28](https://github.com/jadrens/calibox-core/actions/runs/52152219664), those of DirTLS from [a run on 2026-12-27](https://github.com/jadrens/calibox-core/actions/runs/52117089834). The other sections name their own.

## ADTP and tsubasa

[tsubasa](https://github.com/AFK-in-RL/tsubasa) is a similar tunnel for paths with loss. The test follows its method, with both on the same machine: a round trip of 120 ms and random loss in each direction, **with 100 Mbit/s left after the loss**. ADTP uses the `fec` mode and AES-128, tsubasa its stream mode. Each level is measured in 6 rounds.

Download speed of one connection (Mbit/s):

| Loss in each direction | ADTP UDP | tsubasa UDP | ADTP QUIC look | tsubasa QUIC look | ADTP Fake-TCP | tsubasa Fake-TCP |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | 92.3 | **92.6** | 92.2 | **92.5** | 91.6 | **92.0** |
| 1% | 90.8 | **91.3** | 90.7 | **91.4** | 90.1 | **90.9** |
| 5% | 88.7 | 88.7 | **89.2** | 88.7 | 88.9 | **90.3** |
| 10% | **88.1** | 85.8 | **88.6** | 85.7 | 85.7 | **89.5** |
| 20% | **85.5** | 82.0 | **87.4** | 80.7 | 81.8 | **88.5** |
| 30% | **78.7** | 74.7 | **80.4** | 75.8 | 83.1 | **85.1** |

- Up to 5% loss, both are about equal. With more loss, ADTP is faster over UDP and with the QUIC look, and tsubasa is faster over Fake-TCP.
- Over Fake-TCP, ADTP needs less than half the CPU time of tsubasa per GB.
- ADTP varies more with high loss: at 20% loss over Fake-TCP, its rounds range from 77.1 to 86.8 Mbit/s and those of tsubasa from 87.9 to 89.0. In each of two earlier tests, one round of ADTP was below 35. At 30% loss, a 64 KiB file takes 315–396 ms with ADTP and 167–177 ms with tsubasa.

Forwarded UDP data, 200 packets of 500 bytes per second, with tsubasa in its TUN mode:

| Loss in each direction | ADTP 99th percentile latency | tsubasa 99th percentile latency | ADTP Data sent | tsubasa Data sent |
| ---: | ---: | ---: | ---: | ---: |
| 0% | 61 ms | 61 ms | **1.21×** | 1.28× |
| 1% | 64 ms | **60 ms** | 1.97× | **1.87×** |
| 5% | 63 ms | 63 ms | 2.64× | **2.44×** |
| 10% | **64 ms** | 65 ms | **2.96×** | 2.98× |
| 20% | 69 ms | **65 ms** | 3.70× | **3.62×** |
| 30% | 93 ms | **65 ms** | **4.59×** | 4.80× |

Both restored every lost packet. The latency of the path itself is 60 ms. Up to 20% loss the latencies are similar, and at 30% tsubasa is lower. Both send about the same amount.

## Comparison with Concord

[Concord](https://github.com/concord-net/concord) is the Rust core of FlClash, here the official release `v0.1.1+3`. Both take turns on the same machine with 1 CPU for the core and 6 rounds per test. Direct and both SS ciphers were measured twice ([first](https://github.com/jadrens/calibox-core/actions/runs/52238444021), [second](https://github.com/jadrens/calibox-core/actions/runs/52244551954), 2026-12-28) on different machines. The table shows the change of calibox relative to Concord. Where the two runs differ, a slash separates them:

| | Direct | HTTP | SOCKS5 | HTTPS | SS AES-128 | SS2022 AES-128 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Download throughput, 1 connection | — | — | — | **+3%** | **+19%** / equal | — / −11% |
| Download CPU (per GB) | equal | equal | equal | equal | **−17%** / equal | +6% / +15% |
| Upload CPU (per GB) | equal | equal | equal | equal | **−29%** / equal | equal |
| New connections per second | **+16%** | **+9%** | **+7%** | **+29%** | equal | equal / **+9%** |
| CPU of new connections | equal / **−15%** | **−11%** | **−10%** | **−26%** | **−16%** / **−14%** | **−13%** / **−15%** |
| CPU of 64-byte requests | equal / +5% | equal | +4% | equal | **−9%** / **−4%** | **−1%** / equal |
| Peak memory while downloading | **−18%** | **−19%** | **−19%** | **−15%** | **−17%** / **−18%** | **−20%** |
| Memory with 1000 connections | **−4%** / **−3%** | **−3%** | **−3%** | +10% | **−8%** | **−11%** |

- "Equal" means that the 95% confidence interval of the difference contains 0.
- The throughput and transfer CPU of SS depend on the processor. On another machine, the other core may lead.
- "—" means that the test tool or the server was the limit, so the cores cannot be compared. This is the case for all upload throughput, which is not listed.

## Throughput and memory

Each core uses 1 CPU and connects as a client to the same sing-box server, with the median of 6 rounds. The protocols were measured on different machines ([one run](https://github.com/jadrens/calibox-core/actions/runs/52238444021), 2026-12-28), so only compare within a row:

| | calibox-core | Concord | mihomo | sing-box | Xray |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP download (Gbps)¹ | 24.4 | 24.6 | 24.3 | 26.9 | 14.1 |
| SOCKS5 download (Gbps)¹ | 36.5 | 36.9 | 36.3 | 37.5 | 15.8 |
| HTTPS download (Gbps) | **12.3** | 11.9 | 11.8 | 11.9 | 10.5 |
| SS AES-128 download (Gbps) | **7.4** | 6.2 | 3.0 | 3.3 | 6.6 |
| SS2022 AES-128 download (Gbps)² | 16.7 | 16.9 | 11.7 | 16.7 | 15.1 |
| HTTP new connections per second | **8,110** | 7,420 | 4,960 | 4,970 | 4,260 |
| SOCKS5 new connections per second | **7,340** | 6,870 | 5,160 | 5,370 | 5,640 |
| HTTPS new connections per second | **3,860** | 2,990 | 1,850 | 1,520 | 1,180 |
| SS AES-128 new connections per second | **4,140** | 3,730 | 3,030 | 3,220 | 2,720 |
| SS2022 AES-128 new connections per second | **8,260** | 7,640 | 6,180 | 6,610 | 3,950 |
| Idle memory (MiB) | **20–24** | 25–28 | 42–43 | 50–52 | 30–32 |
| Memory with 1000 connections (MiB) | 32–44 | 33–40 | 66–108 | 67–123 | 76–134 |

¹ Except with Xray, the test tool used up its CPU before the core did. The differences are within the margin of error and only show that the speeds are similar.

² The server limits this result of Concord. The differences between calibox-core, Concord and sing-box are within the margin of error.

## DirTLS

If the website uses TLS 1.3, DirTLS uses its TLS connection directly. A new connection saves one round trip, and data is not encrypted twice. CPU is the sum of client and server:

| | DirTLS | REALITY + Vision | Xray REALITY + Vision |
| --- | ---: | ---: | ---: |
| First byte on a new connection (50 ms RTT, 154 ms direct) | **157 ms** | 208 ms | 209 ms |
| Download throughput (4 connections) | 24.9 Gbps | 23.2 Gbps | 25.0 Gbps |
| Upload throughput (4 connections) | **25.2 Gbps** | 22.5 Gbps | 20.8 Gbps |
| Download CPU (per GiB) | 0.26 s | 0.50 s | **0.22 s** |
| Upload CPU (per GiB) | **0.28 s** | 0.50 s | 0.68 s |

DirTLS needs calibox-core on both ends. Use REALITY + Vision with Xray. See [below](#dirtls-on-a-local-machine) for an earlier test on a local machine.

## DirTLS on a local machine

Commit `d10e7b2` on `main`, 2026-12-22, `tests/interop/dirtls_bench.py`. The table shows the median of 5 rounds, with minimum–maximum in parentheses.

| Metric | Direct | DirTLS | REALITY + Vision | Xray REALITY + Vision |
| --- | :---: | :---: | :---: | :---: |
| First byte on a new connection, 50 ms RTT (ms) | 155.5 (153.9–158.5) | **159.5** (156.9–166.6) | 211.9 (209.6–215.9) | 214.0 (211.1–222.6) |
| Download, 1 connection (Gbps) | 10.4 (9.1–10.6) | 9.1 (8.3–9.3) | 10.1 (8.6–10.3) | 8.8 (7.8–9.4) |
| Download, 4 connections (Gbps) | 30.3 (28.3–32.3) | 22.7 (18.5–24.2) | 20.5 (13.9–22.1) | 23.4 (19.3–23.9) |
| Upload, 4 connections (Gbps) | 29.2 (26.5–32.7) | **23.9** (21.2–25.1) | 18.6 (13.0–22.8) | 9.8 (9.3–10.7) |
| Download CPU, 1 connection (s/GiB) | — | **0.68** (0.59–1.00) | 1.66 (1.63–1.84) | 0.92 (0.73–1.83) |
| Download CPU, 4 connections (s/GiB) | — | **0.85** (0.77–0.93) | 2.10 (1.86–2.95) | 0.95 (0.81–1.15) |
| Upload CPU, 4 connections (s/GiB) | — | **0.90** (0.82–0.93) | 2.22 (1.91–3.16) | 5.24 (5.13–6.44) |
| Peak RSS of one process (MiB) | — | 22.7 | 24.5 | 38.7 |

- **System**: AMD Ryzen 7 4800U, Linux 7.3.6, `performance` governor. A desktop with background load (load average about 4–6, 16 threads).
- **Compared with**: Xray 26.11.9, a local branch build (`6b40aad-dirty`) with ECH splicing off. All three use the system congestion control `bbr`, not the eBPF one.
- **Load**: SOCKS5 inbound, inner TLS 1.3, 1 GiB per test and round. Origin and load generator are separate processes. CPU is the sum of client and server process.
- **Path**: the debug log confirms that the DirTLS connections use TLS 1.3 splicing on the original connection, with `splice(2)` in both directions.
- **First byte**: from connecting to the local proxy to the first byte of application data, 10 times per round. A user-space relay simulates the delay, and the TCP handshake counts as one RTT. DirTLS and direct need 3 round trips, REALITY needs 4.
- **Limits**: loopback results say nothing about throughput on the internet. The differences in download throughput are as large as the variation between rounds, so they do not show which one is faster. The in-place upgrade with TLS 1.2, real network cards and lossy links were not tested.

```sh
cargo build --release --locked --bin calibox-core
python3 tests/interop/dirtls_bench.py --calibox target/release/calibox-core \
  --xray /path/to/xray --rounds 5 --mib 1024 --log-dir /tmp/dirtls-bench --out result.json
```

## Earlier versions of ADTP

The results in this section come from two earlier versions. Recovery v2 is the FEC and retransmission logic added in commit `eef5c1b`, now in `main`. The FEC results predate stripe coding and the new rate control and do not describe the current version. The methods are SIMD microbenchmarks and real loopback. Results from different sources or methods cannot be compared directly.

- **Before v2**: measured before that commit.
- **Recovery v2**: results of that commit.

### 1. GF(2⁸) SIMD (`mul_add_slice`)

| Version | SIMD Throughput | Per Packet | Speedup vs Scalar |
| --- | :---: | :---: | :---: |
| Before v2 | `36.3 GB/s` | — | `14.51x` |
| Recovery v2 | `35,662.7 MB/s` | `39.3 ns` | `14.05x` |

### 2. Loopback UDP (`adtp_bench`)

#### Before v2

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

#### Recovery v2

- Proxy loopback (32 MiB, default FEC): `VLESS-over-ADTP` reaches `258.95 Mbps` and `SS2022-over-ADTP` reaches `307.37 Mbps`.
- Wi-Fi jitter: `fec(dial=0)` reaches `27.39 Mbps` with `5` retx. `retx(bbr3)` reaches `25.36 Mbps` with `17` retx.
- Step change: redundancy rises to `34.3%` within `7.0 RTT` and returns to zero `27 ms` after the link recovers.
- Short and medium flows: `fec(dial=0)` is slower than `retx(bbr3)` in the three scenarios below.
  - Clean, 16 MiB: `199.05` vs `288.77 Mbps`.
  - 3% loss, 2 MiB: `12.78` vs `21.40 Mbps`.
  - 8% GE, 1 MiB: `6.56` vs `9.78 Mbps`.

## Reproducing

```sh
cargo run --release -p calibox-adtp --example adtp_bench
cargo run --release -p calibox-adtp --example adtp_lab -- --seeds 30 --variant default --json default_30.json
```
