---
title: VLESS / DirTLS
sidebar_position: 2
---

# VLESS / DirTLS

## Definition

VLESS is a stateless proxy framing protocol. DirTLS (`calibox-dirtls`, `calibox-reality`) provides its transport and security modes, which are selected with `transport.type`.

DirTLS interoperates with Xray-core: REALITY, Vision, XHTTP, PQ encryption, and XUDP are supported. It avoids double TLS 1.3 encryption by splicing connections directly and by using a two-stage `splice(2)` on Linux.

## Wire Format & Encapsulation

![VLESS DirTLS layers and security boundaries](/diagrams/en/dirtls-layers.svg)

From the innermost layer outwards:

- **L5, streams**: TCP streams or XUDP. XUDP uses `source` (8B `GlobalID`) or `multi-session` (16-bit `SessionID`).
- **L4, VLESS v0**: a 16B UUID, Protobuf `addons` (field 1 `Flow`, field 2 `Seed`), and the target address and port.
- **L3, PQ encryption (optional)**: `mlkem768x25519plus.<native|xorpub|random>` with X25519 / ML-KEM-768. When enabled, DirTLS splicing and kernel `splice(2)` are not used.
- **L2, Vision flow control**: commands `0` (padding), `1` (end), and `2` (`CommandPaddingDirect`). Command `2` applies to inner TLS 1.3 non-CCM_8 records on cipher boundaries.
- **L1, transport (`transport.type`)**: `reality`, `tls`, `ws`, `wss`, `xhttp`, `adtp-*`, or `tcp`.

## Handshake & Lifecycle

![DirTLS REALITY UpgradeTag 3-path handshake](/diagrams/en/dirtls-handshake.svg)

Plaintext ports (21/22/23/25/80/110/143/587/3306/5432/6379/11211/27017) and known server-first targets go straight to REALITY/Vision. Other flows wait up to `350 ms` for the `ClientHello` of the application, then take one of three paths:

1. **Path A, direct splice.** The origin returns a TLS 1.3 `ServerHello`. The existing TCP connections are spliced directly, and the REALITY `target` is not dialed.
2. **Path B, `UpgradeTag` in-place upgrade.** The origin returns a TLS 1.2 `ServerHello` or a `HelloRetryRequest`. The server sends a synthetic tagged `ServerHello` and upgrades the connection to REALITY TLS 1.3 in place. If the upgrade fails, REALITY is redialed. The server also upgrades in place when the origin sends an alert, closes without an answer, cannot be reached, or has not answered after 7 seconds. The client then gets the origin's answer or the end of the stream on the same connection and does not redial. If the client closes the connection before that, the server stops dialing the origin and sends nothing.
3. **Path C, fallback and probing defense.** Valid clients open a Chrome 155 REALITY handshake. For invalid probes, the raw initial fragments are replayed to `target` or to a matching entry in `fallbacks`. PROXY protocol v1/v2 and `rxcap`/`txcap` rate caps are optional.

## Core Mechanisms

**Two-stage `splice(2)`** is available on Linux. The server splices both directions on bare `DIRECT` TLS 1.3, and only downstream on Vision. The client splices downstream immediately. It splices upstream once `guard::Tracker` marks the connection `Healthy`.

**The hidden block.** The client replaces the SNI with the cover name and puts an encrypted block of 32 bytes in front of the application's ECH payload. It holds the version and target type (1 byte), the user (2), a timestamp (4), the port if it is not `443` (2), the IP address (4 or 16), and the domain, compressed by character frequency and padded with zeros. Without the keys, it looks like the random data of GREASE ECH.

- Two layers encrypt it, each a four-round Feistel cipher with HMAC-SHA512. The outer key comes from `dirtls.secret`, the inner one from the user. A change of any bit of the ClientHello garbles the whole block, and the connection goes to `target`.
- The clocks may differ by `60` seconds. The server remembers used blocks and refuses replays.
- Chrome's ECH payload has `144`, `176`, `208` or `240` bytes, a quarter of the time each. With `32` more bytes, the first three become the last three. For `240`, the client uses REALITY with a payload of `144` bytes, so the distribution stays the same. If the application sends no ECH, one of the four sizes is picked at random. [`max-ech` and `ech-overflow`](/docs/config/outbounds/vless/#transport-config-ext) control this.
- If the application sends ECH, the block has no room for an ephemeral key, and its keys only depend on the secret and the user. Whoever gets hold of a client configuration can find out which domains earlier recorded traffic went to, but not the content that the origin's TLS protects.
- For an in-place upgrade, the client sends an X25519 key in its first application record. Both sides change their keys before any data.

**REALITY options** apply only to ordinary REALITY handshakes, that is, Path C and PQ mode. These are `mldsa65-*`, `ver-limit`, `client-ver` (default `26.3.27`), the Chrome 155 fingerprint, and `X25519MLKEM768` (`0x11ec`). They do not affect `dirtls.secret` splicing or upgrades.

**The circuit breaker** trips after 2 failures within `30s` and stays open for `30s`–5 min. Origins without TLS 1.3 are cached for 10 min. Unresponsive origins are backed off for `30s` to 10 min. Each table holds at most `4096` entries.

### Per-Connection eBPF TCP Congestion Control

`transport.config.tcp-congestion` sets congestion control per socket and does not modify the global `sysctl`. It is supported by `reality`. If omitted, DirTLS uses `algorithm: bbr` and the latter uses the OS default.

- `cb_bbr*` provides four BBRv3 profiles: `conservative`, `standard`, `aggressive`, and `insane`. Each path warm-starts from its send and receive peaks, kept for each node name, network and peer IP. `prefer` sets whether `ebpf` or the kernel `bbr` is tried first.
- `cb_brutal` is a fixed-rate Brutal with loss-compensated pacing. It and the kernel `tcp-brutal` fall back to each other.
- `bbr-overrides` applies to a single socket. The values are written to `BPF_MAP_TYPE_SK_STORAGE` (`cbcc_tune`) through the extended `CBCC_OPT` and snapshotted at init. Shared profile tables are not changed, and later `ctl.py set` calls have no effect on the socket.

See [`tcp-congestion`](/docs/config/inbounds/vless/#transport-config-tcp-congestion) and `tools/kernel/ebpf/tcp-cc/README.md` for all fields and the 23 override keys.

See [Overview](/docs/config/overview/), [inbounds](/docs/config/inbounds/), and [outbounds](/docs/config/outbounds/) for YAML syntax.
