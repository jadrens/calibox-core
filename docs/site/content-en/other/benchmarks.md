---
title: Benchmarks
sidebar_position: 2
---

# Benchmarks

The results come from GitHub Actions and are medians of several rounds. CI uses shared virtual machines, so only compare values within one table. Unless noted otherwise, they were measured with alpha-v0.1.1 in [one run](https://github.com/jadrens/calibox-core/actions/runs/52501775420) on 2026-12-29.

## ADTP and tsubasa

[tsubasa](https://github.com/AFK-in-RL/tsubasa) is a similar tunnel for paths with loss. The test follows its method, with both on the same machine: a round trip of 120 ms and random loss in each direction, **with 100 Mbit/s left after the loss**. ADTP uses the `fec` mode and AES-128, tsubasa its stream mode. Each level is measured in 6 rounds.

Download speed of one connection (Mbit/s):

| Loss in each direction | ADTP UDP | tsubasa UDP | ADTP QUIC look | tsubasa QUIC look | ADTP Fake-TCP | tsubasa Fake-TCP |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | 92.4 | **92.6** | 91.6 | **92.5** | 91.2 | **92.0** |
| 1% | 89.5 | **91.8** | 90.5 | **91.2** | 90.1 | **90.9** |
| 5% | 88.5 | **88.8** | **88.9** | 88.7 | 89.5 | **90.2** |
| 10% | **87.0** | 85.4 | **87.6** | 86.7 | 87.4 | **89.3** |
| 20% | **84.0** | 81.1 | **86.0** | 79.9 | 85.7 | **88.0** |
| 30% | **82.3** | 75.5 | **83.2** | 76.3 | 82.7 | **85.0** |

- Up to 5% loss, the two are within 3% of each other. With more loss, ADTP is faster over UDP and with the QUIC look, and tsubasa is faster over Fake-TCP.
- Over Fake-TCP, ADTP needs 40–50% of the CPU time of tsubasa per GB.
- At 30% loss, the speed of ADTP varies more: 74–83 Mbit/s over UDP, against 73–77 for tsubasa, and 74–86 over Fake-TCP, against 83–86.
- At 30% loss, the response time of a 64 KiB file varies less with ADTP: 143–156 ms over Fake-TCP, against 151–198 ms for tsubasa.

Known issue: with 300 Mbit/s available and 10% loss or more, ADTP in alpha-v0.1.1 gets much slower in some rounds, down to less than 20 Mbit/s. alpha-v0.1.2 fixes it ([test](https://github.com/jadrens/calibox-core/actions/runs/52503806478)).

Forwarded UDP data, 200 packets of 500 bytes per second, with tsubasa in its TUN mode:

| Loss in each direction | ADTP 99th percentile latency | tsubasa 99th percentile latency | ADTP Data sent | tsubasa Data sent |
| ---: | ---: | ---: | ---: | ---: |
| 0% | 60 ms | 60 ms | 1.42× | **1.28×** |
| 1% | **61 ms** | 65 ms | **1.56×** | 1.82× |
| 5% | **60 ms** | 65 ms | 2.43× | **2.42×** |
| 10% | 65 ms | 65 ms | **2.44×** | 2.99× |
| 20% | 65 ms | 65 ms | 3.65× | **3.64×** |
| 30% | 70 ms | **65 ms** | **3.68×** | 4.75× |

The latency of the path itself is 60 ms. Both restored practically every lost packet; only at 20% loss, ADTP missed 0.12% in one round. At 30% loss, tsubasa has the lower latency and ADTP sends less.

## Comparison with Concord

[Concord](https://github.com/concord-net/concord) is the Rust core of FlClash, here the official release `v0.1.1+3`. Both take turns on the same machine with 1 CPU for the core and 6 rounds per test. The table shows the change of calibox relative to Concord:

| | Direct | HTTP | SOCKS5 | HTTPS | SS AES-128 | SS2022 AES-128 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Download throughput, 1 connection | — | — | — | equal | **+17%** | **+4%** |
| Download CPU (per GB) | equal | equal | equal | +5% | **−16%** | **−4%** |
| Upload CPU (per GB) | equal | equal | equal | **−12%** | **−29%** | **−29%** |
| New connections per second | **+18%** | **+10%** | **+6%** | **+22%** | **+12%** | equal |
| CPU of new connections | **−18%** | **−10%** | **−8%** | **−23%** | **−17%** | **−15%** |
| CPU of 64-byte requests | equal | +5% | +4% | +1% | **−7%** | **−5%** |
| Peak memory while downloading | **−17%** | **−17%** | **−17%** | **−15%** | **−14%** | **−15%** |
| Memory with 1000 connections | **−3%** | equal | **−1%** | +10% | **−5%** | **−8%** |

- "Equal" means that the 95% confidence interval of the difference contains 0.
- The throughput and transfer CPU of SS depend on the processor. On another machine, the other core may lead.
- "—" means that the test tool or the server was the limit, so the cores cannot be compared. This is the case for all upload throughput, which is not listed.

## Throughput and memory

Each core uses 1 CPU and connects as a client to the same sing-box server, with the median of 6 rounds. The protocols were measured on different machines, so only compare within a row:

| | calibox-core | Concord | mihomo | sing-box | Xray |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP download (Gbps)¹ | 30.9 | 30.5 | 30.4 | 32.3 | 10.9 |
| SOCKS5 download (Gbps)¹ | 37.1 | 39.3 | 36.9 | 37.9 | 16.2 |
| HTTPS download (Gbps) | 8.9 | 8.8 | 6.1 | 6.1 | 4.8 |
| SS AES-128 download (Gbps) | **7.4** | 6.3 | 3.1 | 3.3 | 6.8 |
| SS2022 AES-128 download (Gbps) | **10.0** | 9.7 | 5.9 | 7.9 | 7.4 |
| HTTP new connections per second | **6,390** | 5,810 | 4,160 | 4,390 | 4,200 |
| SOCKS5 new connections per second | **7,660** | 7,210 | 5,380 | 5,570 | 5,920 |
| HTTPS new connections per second | **2,950** | 2,420 | 1,590 | 1,250 | 1,030 |
| SS AES-128 new connections per second | **4,330** | 3,860 | 3,140 | 3,360 | 2,810 |
| SS2022 AES-128 new connections per second² | 4,130 | 3,650 | 2,940 | 3,020 | 2,100 |
| Idle memory (MiB) | **20–24** | 24–28 | 41–44 | 51–52 | 30–32 |
| Memory with 1000 connections (MiB) | 32–44 | 33–40 | 63–108 | 67–122 | 72–130 |

¹ Except with Xray, the test tool used up its CPU before the core did. The differences are within the margin of error and only show that the speeds are similar.

² The server limited calibox-core in two rounds, and the difference to Concord is within the margin of error. The same margin applies to HTTPS downloads.

## DirTLS

If the website uses TLS 1.3, DirTLS uses its TLS connection directly. A new connection saves one round trip, and data is not encrypted twice. CPU is the sum of client and server:

| | DirTLS | REALITY + Vision | Xray REALITY + Vision |
| --- | ---: | ---: | ---: |
| First byte on a new connection (50 ms RTT, 154 ms direct) | **157 ms** | 208 ms | 209 ms |
| Download throughput (4 connections) | 16.8 Gbps | 15.5 Gbps | 16.6 Gbps |
| Upload throughput (4 connections) | **16.7 Gbps** | 16.0 Gbps | 14.5 Gbps |
| Download CPU (per GiB) | 0.48 s | 0.76 s | **0.39 s** |
| Upload CPU (per GiB) | **0.48 s** | 0.75 s | 0.91 s |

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
