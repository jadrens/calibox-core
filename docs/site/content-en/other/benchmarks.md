---
title: Benchmarks
sidebar_position: 2
---

# Benchmarks

Except for the DirTLS section, all results are for ADTP and come from two versions. Recovery v2 is the FEC and retransmission logic added in commit `eef5c1b`, now in `main`. The FEC results predate stripe coding and the new rate control and do not describe the current version. The methods are SIMD microbenchmarks and real loopback. Results from different sources or methods cannot be compared directly.

- **Before v2**: measured before that commit.
- **Recovery v2**: results of that commit.

## DirTLS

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
- Step change: redundancy rises to `34.3%` within `7.0 RTT` and returns to zero `27 ms` after the link recovers.
- Short and medium flows: `fec(dial=0)` is slower than `retx(bbr3)` in the three scenarios below.
  - Clean, 16 MiB: `199.05` vs `288.77 Mbps`.
  - 3% loss, 2 MiB: `12.78` vs `21.40 Mbps`.
  - 8% GE, 1 MiB: `6.56` vs `9.78 Mbps`.

## 3. Reproducing

```sh
cargo run --release -p calibox-adtp --example adtp_bench
cargo run --release -p calibox-adtp --example adtp_lab -- --seeds 30 --variant default --json default_30.json
```
