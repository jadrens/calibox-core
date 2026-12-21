---
title: ADTP
sidebar_position: 1
---

# ADTP

## Definition

ADTP (Adaptive Datagram Transport Protocol, `calibox-adtp`) is a low-latency multiplexed transport built for high packet loss, burst reordering, long fat networks (LFN), and UDP QoS shaping.

Core invariants:

- **Fixed 10B base header + on-demand TLV extension**: zero extension overhead on data packets; handshake, negotiation, and auth fields move to optional TLVs.
- **`cid & 1` dual-mode hard isolation**: the LSB of `conn_id` separates FEC mode (`mode: fec`) from pure retransmission mode (`mode: retransmit`) with no shared state.
- **Unencrypted data plane by default**: avoids double encryption and 16B tags under `ss2022` / `vless`; optional PSK adds a 16B BLAKE3 keyed MAC in handshake TLVs.
- **No head-of-line blocking**: outer Fake-TCP advances `seq`/`ack` only and never performs kernel stream reordering.

## Wire Format & Encapsulation

![ADTP v1 wire format and carriers](/diagrams/en/adtp-wire.svg)

| Field | Width | Description |
| --- | :---: | --- |
| `ver` | `4b` | Protocol version (`1`) |
| `pkt_type` | `3b` | Packet type |
| `ext` | `1b` | `1` appends `ext_len(2B)` + `[len(2B) \| type(2B) \| data]` TLVs; `0` on data path |
| `flags` | `6b` | Header flags |
| `chk2` | `2b` | 2-bit XOR-fold checksum over the first 14 bits (seed `0x01`); invalid packets dropped |
| `conn_id` | `32b` | Connection ID (`& 1 == 0` FEC, `& 1 == 1` retransmit) |
| `packet_number` | `32b` | Monotonic packet number |

Fake-TCP data packets lock `Data Offset = 5` (20B, **no TCP Timestamp**) and prepend `[u16 be_len]` to resist NAPI GRO coalescing.

| Carrier | Outer Proto | Overhead (v4 / v6) | Privileges & Platform | RST Prevention |
| --- | --- | :---: | --- | --- |
| `adtp-udp` | UDP (`17`) | `28B / 48B` | Unprivileged, cross-platform | No kernel TCP stack involved |
| `adtp-ftcp-mimic` | Fake-TCP (`6`) | `42B / 62B` | `CAP_BPF` + `CAP_NET_ADMIN`, Linux 5.10+ | `XDP`/`TCX` rewrites back to UDP pre-stack |
| `adtp-ftcp-tun` | Fake-TCP (`6`) | `42B` (IPv4) | `CAP_NET_ADMIN` + `/dev/net/tun`, Linux | Isolated `/30` + `nf_tables` NAT |

## Handshake & Lifecycle

![ADTP handshake and dual-mode isolation](/diagrams/en/adtp-lifecycle.svg)

1. **Fake-TCP 3-way handshake** (`adtp-ftcp-*`): `SYN` (32B, no TS) → `SYN+ACK` (32B, no TS) → `ACK|PSH` (20B piggybacking 0-RTT `CLIENT_HELLO`).
2. **0-RTT anti-replay**: verifies `|server_now_ms - client_ts_ms| <= replay-window-ms` (default `30000 ms`) and deduplicates `client_nonce`. Replays receive a stateless `RETRY` for 1-RTT completion.
3. **Keepalive & RST resilience**: `PING` frames advance `tcp.seq`/`ack` after `keepalive-interval-sec` (default `15s`). Out-of-window RSTs trigger `PATH_CHALLENGE` or outer 4-tuple rebuild preserving `conn_id`.
4. **Crash cleanup**: `adtp-ftcp-mimic` detaches via `BPF_LINK_CREATE` fd (Linux 6.6+); `adtp-ftcp-tun` drops its table via `NFT_TABLE_F_OWNER`.

## Core Mechanisms

- **FEC mode (`cid & 1 == 0`)**: driven by `UtilityOptimizer(x, y, dial)` with GF(2⁸) RLC/RS/XOR coding, `FEC_ACK` (separating physical vs FEC-recovered ranges), low-rate ARQ for streams, and no retransmission for `DATAGRAM`. Converges to `~0%` redundancy on sustained clean links even at `dial: -100`.
- **Retransmit mode (`cid & 1 == 1`)**: zero FEC allocation, `RETX_ACK` + RACK-TLP, with `bbr3`, `copa`, `brutal-guarded`, or `brutal`.
- **In-place eBPF rewrite (`adtp-ftcp-mimic`)**: `8B udphdr + 12B mimic_hdr == 20B tcphdr` avoids `bpf_skb_adjust_room`. Forces `SO_NO_CHECK` and `IP_PMTUDISC_PROBE` (`DF=1`).
- **Unprivileged fallback**: servers may set `transport.config.allow-udp-fallback: true` (default `false`) to also accept and reply to raw `adtp-udp` packets on the same port; unprivileged clients configure `error`, `fallback-udp`, `fallback-tcp`, or `disable` (with optional port formula) via [`config.on-unprivileged`](/docs/config/config/#onunprivilegedobject).
- **Isolated TUN NAT (`adtp-ftcp-tun`)**: creates `/30` TUN (`100.127.x.1/30`; `.1` kernel, `.2` userspace Fake-TCP) and applies Netlink `DNAT`/`MASQUERADE` with `nf_conntrack_tcp_be_liberal = 1`.

### Startup Presets, Warm Start & Per-Sender Overrides

Sender startup policy is strictly local with no wire negotiation (client controls upload, server controls download):

- **Four `startup` presets**: `conservative`, `normal` (default), `aggressive`, and `insane` control initial `cwnd`, initial `pacing`, ACK growth rate, and send warm-start cap.
- **Warm start & `ml-startup`**: local send-history warm start (`congestion.warm-start: true`) and reverse receive-history hint (`congestion.rx-warm-start: true`) are enabled by default; `congestion.ml-startup` defaults to `false` (`auto`/`bbr3` only).
- **Per-sender `startup-overrides` (22 keys)**: 5 common, 8 FEC-only, and 9 retransmit-only keys; omitted keys keep the selected `startup` preset (requires `auto`/`bbr3` and `ml-startup: false`).

See [inbounds / ADTP](/docs/config/inbounds/#adtp) for all keys and bounds.

> Tip: `fec.recovery`, `fec.overhead-price-milli`, and `fec.exogenous-delay-filter` exist only on branch `feat/adtp-recovery-v2` and are rejected by `main`.

See [Overview](/docs/config/overview/) for full YAML configuration.
