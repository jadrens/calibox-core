---
title: perf
sidebar_position: 3
---

# perf

```yaml
perf:
  profile: client
  ip-matcher: auto
  domain-matcher: auto
  checksum: auto
  salamander-xor: auto
  gf256-fec: auto
  relay-buffer-kb: 64
  splice-pipe-kb: 256
  tun-tcp-buffer-kb: 64
  dir24-8-min-ranges: 64
  huge-pages: false
  route-cache-size: 512
  route-cache-ttl-secs: 300
  dns-answer-cache-size: 1024
  dns-message-cache-size: 2048
  stats-batch-kb: 64
  stats-batch-ops: 32
  stats-max-buckets: 1024
  allocator-arenas: 4
  allocator-trim: true
  sqlite-cache-kb: 256
  dynamic-scaling: false
  dynamic-shrink-idle-secs: 120
  dynamic-tick-secs: 30
```

Resolved once at startup via CPU feature detection (x86_64 AVX2/SSE2, aarch64 NEON) into function pointers with zero hot-path branches. All numeric and boolean overrides are optional and fall back to the selected `profile` defaults when omitted.

**`profile`**: `string`

Default `client` (compatibility alias `balanced`). 10 presets: `low-mem` (alias `low-memory`) | `low-compute` | `client-lite` | `client` (default) | `client-heavy` | `server-lite` | `server` | `server-heavy` | `max-throughput` (alias `max-throughout`) | `dynamic`.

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

Range `4..=1024` KiB. Relay copy buffer size (`16` / `32` / `64` / `128` by profile).

**`splice-pipe-kb`**: `usize`

Range `16..=1024` KiB. Linux `splice(2)` pipe size (`64` / `128` / `256` by profile).

**`tun-tcp-buffer-kb`**: `usize`

Range `8..=256` KiB. Per-buffer size for `smoltcp` TCP connections (`16` / `32` / `64` / `128` by profile).

**`dir24-8-min-ranges`**: `usize`

Default `64`, range `1..=65536`. Minimum IPv4 CIDR range count required before building the 2 MiB `dir24-8` table; smaller tables fall back to binary search.

**`huge-pages`**: `bool`

Defaults by profile. Enables Linux `MADV_HUGEPAGE` hints on large lookup tables such as `dir24-8`.

**`route-cache-size`**: `usize`

Range `0..=65536` (`0` disables), defaults by profile (`0` on server profiles). Maximum route decision cache entries.

**`route-cache-ttl-secs`**: `u64`

Default `300`, range `5..=3600`. Route decision cache entry TTL in seconds.

**`dns-answer-cache-size`**: `usize`

Range `0..=65536` (`0` disables), defaults by profile. Maximum upstream DNS answer cache entries.

**`dns-message-cache-size`**: `usize`

Range `0..=65536` (`0` disables), defaults by profile. Maximum full DNS response message cache entries.

**`stats-batch-kb`**: `usize`

Range `4..=1024` KiB, defaults by profile. Per-connection byte accumulation threshold before flushing to global traffic counters.

**`stats-batch-ops`**: `u16`

Range `1..=512`, defaults by profile. Per-connection read/write operation threshold before flushing to global traffic counters.

**`stats-max-buckets`**: `usize`

Range `64..=65536`, defaults by profile. Maximum tracked stats buckets (domains, apps, connections).

**`allocator-arenas`**: `usize`

Range `0..=128` (`0` uses allocator default), defaults by profile. Hint for memory allocator arena count.

**`allocator-trim`**: `bool`

Defaults by profile. Periodically trims unused heap memory (e.g. `malloc_trim`) to keep RSS low.

**`sqlite-cache-kb`**: `usize`

Range `64..=16384` KiB, defaults by profile. Page cache cap for runtime SQLite databases (`stat.db`, `select.db`, Fake-IP store, etc.).

**`dynamic-scaling`**: `bool`

Default `true` only for `dynamic`, `false` otherwise. Allows route and DNS caches to grow and shrink between `min..max` bounds under load.

**`dynamic-shrink-idle-secs`**: `u64`

Default `120`, range `15..=3600`. Idle duration in seconds before dynamic caches begin shrinking toward their minimum capacity.

**`dynamic-tick-secs`**: `u64`

Default `30`, range `5..=600`. Background polling interval in seconds for dynamic cache shrinking.

## Profiles

`checksum`, `salamander-xor`, and `gf256-fec` default to `auto` on all profiles (`simd` when AVX2/SSE2/NEON is detected, `scalar` otherwise).

| Field | `low-mem` | `low-compute` | `client-lite` | `client` (default) | `client-heavy` | `server-lite` | `server` | `server-heavy` | `max-throughput` | `dynamic` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ip-matcher` | `binary-search` | `binary-search` | `binary-search` | `binary-search` | `dir24-8` | `binary-search` | `dir24-8` | `dir24-8` | `dir24-8` | `binary-search` |
| `domain-matcher` | `compact` | `compact` | `compact` | `compact` | `fast` | `compact` | `fast` | `fast` | `fast` | `compact` |
| `huge-pages` | `false` | `false` | `false` | `false` | `true` | `false` | `true` | `true` | `true` | `false` |
| `relay-buffer-kb` | `16` | `32` | `32` | `64` | `128` | `32` | `64` | `32` | `128` | `64` |
| `splice-pipe-kb` | `64` | `128` | `128` | `256` | `256` | `128` | `128` | `128` | `256` | `256` |
| `tun-tcp-buffer-kb` | `16` | `32` | `32` | `64` | `128` | `32` | `64` | `64` | `128` | `64` |
| `route-cache-size` | `128` | `1024` | `256` | `512` | `2048` | `0` | `0` | `0` | `1024` | `64..4096` |
| `dns-answer-cache-size` | `256` | `1024` | `512` | `1024` | `2048` | `512` | `4096` | `16384` | `4096` | `256..8192` |
| `dns-message-cache-size` | `512` | `2048` | `1024` | `2048` | `4096` | `1024` | `8192` | `32768` | `8192` | `512..16384` |
| `stats-batch-kb` | `32` | `128` | `64` | `64` | `128` | `128` | `256` | `512` | `256` | `64` |
| `stats-batch-ops` | `16` | `64` | `32` | `32` | `48` | `48` | `64` | `128` | `64` | `32` |
| `stats-max-buckets` | `256` | `512` | `512` | `1024` | `2048` | `512` | `2048` | `4096` | `2048` | `2048` |
| `allocator-arenas` | `2` | `2` | `2` | `4` | `4` | `4` | `8` | `0` | `8` | `4` |
| `allocator-trim` | `true` | `true` | `true` | `true` | `true` | `true` | `false` | `false` | `false` | `true` |
| `sqlite-cache-kb` | `128` | `256` | `256` | `256` | `512` | `256` | `512` | `1024` | `1024` | `256` |
| `dynamic-scaling` | `false` | `false` | `false` | `false` | `false` | `false` | `false` | `false` | `false` | `true` |
