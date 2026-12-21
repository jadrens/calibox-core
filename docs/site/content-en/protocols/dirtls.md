---
title: VLESS / DirTLS
sidebar_position: 2
---

# VLESS / DirTLS

## Definition

VLESS is a stateless proxy framing protocol. DirTLS (`calibox-dirtls`, `calibox-reality`) unifies its transport/security modes under `transport.type`, preserving Xray-core interoperability (REALITY, Vision, XHTTP, PQ encryption, XUDP) while eliminating double TLS 1.3 encryption via direct splicing and Linux two-stage `splice(2)`.

## Wire Format & Encapsulation

![VLESS DirTLS layers and security boundaries](/diagrams/en/dirtls-layers.svg)

- **L5 Streams**: TCP streams or XUDP (`source` 8B `GlobalID` or `multi-session` 16-bit `SessionID`).
- **L4 VLESS v0**: 16B UUID + Protobuf `addons` (field 1 `Flow`, field 2 `Seed`) + target address/port.
- **L3 Optional PQ encryption**: `mlkem768x25519plus.<native|xorpub|random>` (X25519 / ML-KEM-768); bypasses DirTLS splicing and kernel `splice(2)` when enabled.
- **L2 Vision flow control**: commands `0` (padding), `1` (end), and `2` (`CommandPaddingDirect` for inner TLS 1.3 non-CCM_8 records on cipher boundaries).
- **L1 Transport (`transport.type`)**: `dirtls-reality-vision`, `reality-vision`, `tls`, `ws`, `wss`, `xhttp`, `adtp-*`, or `tcp`.

## Handshake & Lifecycle

![DirTLS REALITY UpgradeTag 3-path handshake](/diagrams/en/dirtls-handshake.svg)

Plaintext ports (21/22/23/25/80/110/143/587/3306/5432/6379/11211/27017) and known server-first targets go straight to REALITY/Vision. Other flows wait up to `350 ms` for the app `ClientHello`:

1. **Path A (TLS 1.3 direct splice)**: origin returns TLS 1.3 `ServerHello`; existing TCP connections splice directly without dialing the REALITY `target`.
2. **Path B (`UpgradeTag` in-place upgrade)**: origin returns TLS 1.2 `ServerHello` or `HelloRetryRequest`; server sends a synthetic tagged `ServerHello` and upgrades to REALITY TLS 1.3 in place. Falls back to redialing REALITY on failure.
3. **Path C (fallback & probing defense)**: valid clients open a Chrome 155 REALITY handshake; invalid probes replay raw initial fragments to `target` or matching `fallbacks` (optional PROXY protocol v1/v2 and `rxcap`/`txcap` rate caps).

## Core Mechanisms

- **Two-stage Linux `splice(2)`**: server splices bidirectionally on bare `DIRECT` TLS 1.3 and downstream on Vision; client splices downstream immediately and upstream once `guard::Tracker` marks the connection `Healthy`.
- **REALITY scope**: `mldsa65-*`, `ver-limit`, `client-ver` (default `26.3.27`), Chrome 155 fingerprint, and `X25519MLKEM768` (`0x11ec`) apply only to ordinary REALITY handshakes (Path C and PQ mode), not `splice-secret` splicing/upgrades.
- **Circuit breaker**: caches non-TLS-1.3 origins for 10 min, backs off unresponsive origins from `30s` to 10 min, and trips for `30s`–5 min after 2 failures within `30s` (cap `4096` entries per table).

### Per-Connection eBPF TCP Congestion Control

Both `dirtls-reality-vision` (omitted = `algorithm: bbr`) and `reality-vision` (omitted = OS default) support per-socket congestion control under `transport.config.tcp-congestion` without modifying global `sysctl`:

- **Four BBRv3 profiles (`cb_bbr*`)**: `conservative`, `standard`, `aggressive`, and `insane`, with per-path send/receive peak warm start keyed by `(scope, net_gen, peer IP)`; `prefer` toggles fallback order between `ebpf` and kernel `bbr`.
- **Fixed-rate Brutal (`cb_brutal`)**: loss-compensated pacing with mutual fallback to kernel `tcp-brutal`.
- **Socket-local `bbr-overrides`**: written via extended `CBCC_OPT` into `BPF_MAP_TYPE_SK_STORAGE` (`cbcc_tune`) and snapshotted at init, leaving shared profile tables untouched and unaffected by later `ctl.py set` calls.

See [TcpCongestionObject](/docs/config/inbounds/#tcpcongestionobject) and `tools/tcp-cc/README.md` for all fields and the 20 override keys.

See [Overview](/docs/config/overview/), [inbounds](/docs/config/inbounds/), and [outbounds](/docs/config/outbounds/) for YAML syntax.
