---
title: Benchmarks
sidebar_position: 2
---

# Benchmarks

The results are medians of several rounds. Only compare values within one table. Unless noted otherwise, they were measured with alpha-v0.1.1 on shared virtual machines of GitHub Actions, in [one run](https://github.com/jadrens/calibox-core/actions/runs/52501775420) on 2026-12-29.

## ADTP and tsubasa

[tsubasa](https://github.com/AFK-in-RL/tsubasa) is a similar tunnel for paths with loss. The test follows its method, with both taking turns on the same machine: a round trip of 120 ms and random loss in each direction, **with 100 or 300 Mbit/s left after the loss**. ADTP uses the `fec` mode and AES-128, tsubasa its stream mode. Each level is measured in 6 rounds.

Measured with alpha-v0.1.2 on 2026-12-29 on a local computer: AMD Ryzen 7 4800U, Linux 7.3.6, a desktop with background load, three levels of loss at a time. A user-space program simulates the path between separate network namespaces.

Download speed of one connection (Mbit/s) with 100 Mbit/s available:

| Loss in each direction | ADTP UDP | tsubasa UDP | ADTP QUIC look | tsubasa QUIC look | ADTP Fake-TCP | tsubasa Fake-TCP |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | 92.1 | **92.8** | 91.4 | **92.7** | 91.3 | **92.0** |
| 1% | 90.7 | **91.8** | 90.6 | **91.8** | 90.6 | **91.2** |
| 5% | 90.4 | **91.1** | 89.9 | **91.0** | 89.3 | **90.2** |
| 10% | 88.6 | **90.2** | 89.1 | **90.1** | 88.5 | **89.7** |
| 20% | 88.0 | **88.3** | 88.2 | **88.8** | 86.6 | **87.9** |
| 30% | **85.3** | 84.8 | **86.4** | 86.0 | 84.2 | **85.4** |

With 300 Mbit/s available:

| Loss in each direction | ADTP UDP | tsubasa UDP | ADTP QUIC look | tsubasa QUIC look | ADTP Fake-TCP | tsubasa Fake-TCP |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | 271 | **275** | 267 | **275** | 266 | **273** |
| 1% | 264 | **272** | 269 | **272** | 266 | **269** |
| 5% | 260 | **268** | 265 | **269** | 261 | **267** |
| 10% | 260 | **268** | 262 | **266** | 257 | **265** |
| 20% | 254 | **259** | 253 | **265** | 254 | **262** |
| 30% | 249 | **252** | 242 | **255** | 248 | **252** |

- The two are close: within 2% at 100 Mbit/s, while tsubasa is 1–5% faster at 300 Mbit/s.
- ADTP needs less CPU time per GB: about a third to half less at 100 Mbit/s, and 5–32% less at 300 Mbit/s.
- At 300 Mbit/s, the speed of ADTP varies more between rounds, for example 231–251 Mbit/s over UDP at 30% loss, against 248–256 for tsubasa.
- Response time of a 64 KiB file: ADTP takes 10–15 ms longer at 5–10% loss, and 7–25 ms less at 30%.

At 300 Mbit/s and 10% loss or more, ADTP in alpha-v0.1.1 dropped to a few dozen or even a few Mbit/s in some rounds. alpha-v0.1.2 fixes this.

Forwarded UDP data, 200 packets of 500 bytes per second, with tsubasa in its TUN mode:

| Loss in each direction | ADTP 99th percentile latency | tsubasa 99th percentile latency | ADTP Data sent | tsubasa Data sent |
| ---: | ---: | ---: | ---: | ---: |
| 0% | 61 ms | 61 ms | 1.39× | **1.18×** |
| 1% | 61 ms | 61 ms | **1.48×** | 1.74× |
| 5% | **61 ms** | 63 ms | 2.37× | **2.27×** |
| 10% | **65 ms** | 68 ms | **2.39×** | 2.85× |
| 20% | **65 ms** | 71 ms | 3.58× | **3.46×** |
| 30% | **66 ms** | 68 ms | **3.59×** | 4.62× |

The latency of the path itself is 60 ms. Both restored practically every lost packet; ADTP missed 0.06% in two rounds at 30% loss. From 5% loss on, ADTP has slightly lower latency.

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
