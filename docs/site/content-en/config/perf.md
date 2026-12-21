---
title: perf
sidebar_position: 3
---

# perf

```yaml
perf:
  profile: balanced
  ip-matcher: auto
  domain-matcher: auto
  checksum: auto
  salamander-xor: auto
  gf256-fec: auto
  relay-buffer-kb: 64
  splice-pipe-kb: 64
  tun-tcp-buffer-kb: 64
```

Resolved once at startup via CPU feature detection (x86_64 AVX2/SSE2, aarch64 NEON) into function pointers with zero hot-path branches.

**`profile`**: `string`

Default `balanced`. Presets: `low-memory` | `balanced` | `max-throughput`.

**`ip-matcher`**: `string`

Default `auto`. CIDR matcher: `auto` | `binary-search` | `dir24-8` (2 MiB `/24` bitmap + overflow table).

**`domain-matcher`**: `string`

Default `auto`. Domain matcher: `auto` | `compact` | `fast` (Aho-Corasick + `RegexSet`).

**`checksum`**: `string`

Default `auto`. RFC 1071 checksum: `auto` | `scalar` | `simd`.

**`salamander-xor`**: `string`

Default `auto`. Hysteria 2 Salamander XOR: `auto` | `scalar` | `simd`.

**`gf256-fec`**: `string`

Default `auto`. ADTP GF(2⁸) FEC codec: `auto` | `scalar` | `simd`.

**`relay-buffer-kb`**: `usize`

Range `4..=1024` KiB. Relay copy buffer size.

**`splice-pipe-kb`**: `usize`

Range `16..=1024` KiB. Linux `splice(2)` pipe size.

**`tun-tcp-buffer-kb`**: `usize`

Range `8..=256` KiB. Per-buffer size for `smoltcp` TCP connections.

## Profiles

| Field | `low-memory` | `balanced` (default) | `max-throughput` |
| --- | :---: | :---: | :---: |
| `ip-matcher` (`auto`) | `binary-search` | `binary-search` | `dir24-8` |
| `domain-matcher` (`auto`) | `compact` | `fast` | `fast` |
| `checksum` / `salamander-xor` / `gf256-fec` (`auto`) | `simd` / `scalar` | `simd` / `scalar` | `simd` / `scalar` |
| `relay-buffer-kb` | `16` | `64` | `128` |
| `splice-pipe-kb` | `64` | `64` | `256` |
| `tun-tcp-buffer-kb` | `16` | `64` | `128` |
