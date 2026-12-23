---
title: perf
sidebar_position: 3
---

# perf

```yaml
perf:
  profile: client
  route:
    find-process: on-demand
    find-uid: on-demand
    find-gid: on-demand
    find-geoasn: on-demand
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
  worker-threads: 0
  max-blocking-threads: 32
  thread-stack-kb: 4096
  tokio-event-interval: 61
  tokio-global-queue-interval: 31
  tcp-splice: true
  tcp-nodelay: true
  tcp-listen-backlog: 1024
  tcp-keepalive-secs: 0
  tcp-recv-buffer-kb: 0
  tcp-send-buffer-kb: 0
  udp-recv-buffer-kb: 512
  udp-send-buffer-kb: 512
  udp-session-idle-secs: 60
  udp-channel-capacity: 64
  fullcone-max-bindings: 2048
  dns-max-concurrent: 1024
  probe-concurrency: 16
  tun-icmp-concurrency: 256
  icmp-mux-pool-size: 8
  icmp-mux-idle-secs: 30
  adtp-conn-window-kb: 4096
  adtp-stream-window-kb: 1024
  adtp-fec-max-window: 32
  adtp-replay-window: 2048
  adtp-slab-pool-kb: 2048
```

Settings for lookup tables, buffers, caches, threads and sockets. Numeric and boolean fields are optional. If a field is not specified, its default comes from the selected `profile`.

CPU features are detected once at startup (AVX2 or SSE2 on x86_64, NEON on aarch64). The matching functions are then stored as function pointers, so no detection happens while traffic is forwarded.

**`profile`**: `string`

The preset that provides the defaults. Default value is `client`, with the compatibility alias `balanced`. The 10 available values are `low-mem` (alias `low-memory`), `low-compute`, `client-lite`, `client`, `client-heavy`, `server-lite`, `server`, `server-heavy`, `max-throughput` and `dynamic`.

**`route`**: [`object`](#perf-route)

What is looked up for the routing rules. The defaults are the same for every `profile`.

**`ip-matcher`**: `string`

The algorithm for matching CIDRs. Available values: `auto`, `binary-search`, `dir24-8`. Default value is `auto`. `dir24-8` uses a 2 MiB `/24` bitmap and an overflow table.

**`domain-matcher`**: `string`

The algorithm for matching domains. Available values: `auto`, `compact`, `fast`. Default value is `auto`. `fast` uses Aho-Corasick and `RegexSet`.

**`checksum`**: `string`

The implementation of the RFC 1071 checksum. Available values: `auto`, `scalar`, `simd`. Default value is `auto`.

**`salamander-xor`**: `string`

The implementation of the Hysteria 2 Salamander XOR. Available values: `auto`, `scalar`, `simd`. Default value is `auto`.

**`gf256-fec`**: `string`

The implementation of the ADTP GF(2⁸) FEC codec. Available values: `auto`, `scalar`, `simd`. Default value is `auto`.

**`relay-buffer-kb`**: `integer`

The size of the relay copy buffer, in KiB. The valid range is `4–1024`. The default is `16`, `32`, `64` or `128`, depending on `profile`.

**`splice-pipe-kb`**: `integer`

The size of the pipe used by Linux `splice(2)`, in KiB. The valid range is `16–1024`. The default is `64`, `128` or `256`, depending on `profile`.

**`tun-tcp-buffer-kb`**: `integer`

The size of each buffer of a `smoltcp` TCP connection, in KiB. The valid range is `8–256`. The default is `16`, `32`, `64` or `128`, depending on `profile`.

**`dir24-8-min-ranges`**: `integer`

The minimum number of IPv4 CIDR ranges needed to build the 2 MiB `dir24-8` table. Smaller sets use binary search. Default value is `64`. The valid range is `1–65536`.

**`huge-pages`**: `boolean`

Whether to apply the Linux `MADV_HUGEPAGE` hint to large lookup tables such as `dir24-8`. The default depends on `profile`.

**`route-cache-size`**: `integer`

The maximum number of entries in the route decision cache. The valid range is `0–65536`. `0` disables the cache. The default depends on `profile`, and is `0` on the server profiles.

**`route-cache-ttl-secs`**: `integer`

The TTL of entries in the route decision cache, in seconds. Default value is `300`. The valid range is `5–3600`.

**`dns-answer-cache-size`**: `integer`

The maximum number of entries in the cache of upstream DNS answers. The valid range is `0–65536`. `0` disables the cache. The default depends on `profile`.

**`dns-message-cache-size`**: `integer`

The maximum number of entries in the cache of complete DNS response messages. The valid range is `0–65536`. `0` disables the cache. The default depends on `profile`.

**`stats-batch-kb`**: `integer`

The amount of traffic a connection accumulates before it updates the global traffic counters, in KiB. The valid range is `4–1024`. The default depends on `profile`.

**`stats-batch-ops`**: `integer`

The number of reads and writes a connection accumulates before it updates the global traffic counters. The valid range is `1–512`. The default depends on `profile`.

**`stats-max-buckets`**: `integer`

The maximum number of statistics buckets for domains, apps and connections. The valid range is `64–65536`. The default depends on `profile`.

**`allocator-arenas`**: `integer`

A hint for the number of memory allocator arenas. The valid range is `0–128`. `0` uses the default of the allocator. The default depends on `profile`.

**`allocator-trim`**: `boolean`

Whether to return unused heap memory periodically, for example with `malloc_trim`, to keep RSS low. The default depends on `profile`.

**`sqlite-cache-kb`**: `integer`

The maximum page cache of the runtime SQLite databases, in KiB. This includes `stat.db`, `select.db` and the Fake-IP store. The valid range is `64–16384`. The default depends on `profile`.

**`dynamic-scaling`**: `boolean`

Whether the route and DNS caches grow and shrink with load, within their `min..max` bounds. The default is `true` for the `dynamic` profile and `false` for the others.

**`dynamic-shrink-idle-secs`**: `integer`

How long a dynamic cache must be idle before it starts to shrink towards its minimum capacity, in seconds. Default value is `120`. The valid range is `15–3600`.

**`dynamic-tick-secs`**: `integer`

How often the background task checks whether dynamic caches should shrink, in seconds. Default value is `30`. The valid range is `5–600`.

### Tokio Runtime & Scheduler

The following 5 fields are applied at process startup, before the Tokio runtime is created. Changing them requires a restart. Hot reload does not apply them.

**`worker-threads`**: `integer`

The number of worker threads of the Tokio multi-thread runtime. The valid range is `0–256`. `0` selects the number from the CPU cores. The default is `2` on `low-mem`, `low-compute` and `client-lite`, and `0` on the other profiles.

**`max-blocking-threads`**: `integer`

The maximum number of threads in the Tokio blocking pool. The valid range is `1–512`. The default depends on `profile`.

**`thread-stack-kb`**: `integer`

The stack size of each Tokio worker thread, in KiB. The valid range is `256–16384`. The default depends on `profile`.

**`tokio-event-interval`**: `integer`

The number of task ticks between polls of the I/O and timer drivers. The valid range is `1–1024`. The default depends on `profile`.

**`tokio-global-queue-interval`**: `integer`

The number of task ticks between checks of the global run queue. The valid range is `1–1024`. The default depends on `profile`.

### Kernel Socket & Zero-Copy Datapath

**`tcp-splice`**: `boolean`

Whether to forward TCP to TCP with Linux `splice(2)`, which avoids copying data to userspace. Default value is `true` on all profiles. When set to `false`, data is copied in userspace.

**`tcp-nodelay`**: `boolean`

Whether to set `TCP_NODELAY` on inbound and outbound TCP sockets. Default value is `true` on all profiles.

**`tcp-listen-backlog`**: `integer`

The `listen(2)` backlog of TCP listeners. The valid range is `16–65535`. The default depends on `profile`.

**`tcp-keepalive-secs`**: `integer`

The idle time before TCP keepalive probes are sent, in seconds. The valid range is `0–7200`. `0` disables keepalive. The default depends on `profile`.

**`tcp-recv-buffer-kb`**: `integer`

Overrides `SO_RCVBUF` of TCP sockets, in KiB. Accepts `0` or `4–16384`. Default value is `0` on all profiles, which leaves the size to kernel autotuning.

**`tcp-send-buffer-kb`**: `integer`

Overrides `SO_SNDBUF` of TCP sockets, in KiB. Accepts `0` or `4–16384`. Default value is `0` on all profiles, which leaves the size to kernel autotuning.

**`udp-recv-buffer-kb`**: `integer`

Overrides `SO_RCVBUF` of UDP sockets, in KiB. Accepts `0` or `16–32768`. `0` uses the kernel default. The default depends on `profile`.

**`udp-send-buffer-kb`**: `integer`

Overrides `SO_SNDBUF` of UDP sockets, in KiB. Accepts `0` or `16–32768`. `0` uses the kernel default. The default depends on `profile`.

### UDP Sessions & FullCone NAT

**`udp-session-idle-secs`**: `integer`

How long a UDP session can be idle before it is closed, in seconds. The valid range is `5–3600`. The default depends on `profile`.

**`udp-channel-capacity`**: `integer`

The capacity of the packet channel of each UDP session. The valid range is `8–4096`. The default depends on `profile`.

**`fullcone-max-bindings`**: `integer`

The maximum number of cached FullCone NAT port bindings. The valid range is `0–65536`. With `0`, bindings are released immediately and not cached. The default depends on `profile`.

### Concurrency & Warm ICMP Mux Pool

**`dns-max-concurrent`**: `integer`

The maximum number of concurrent DNS queries. The valid range is `16–65536`. The default depends on `profile`.

**`probe-concurrency`**: `integer`

The maximum number of concurrent health and latency probes for outbounds. The valid range is `1–256`. The default depends on `profile`.

**`tun-icmp-concurrency`**: `integer`

The maximum number of concurrent ICMP echo tasks in TUN. The valid range is `4–4096`. The default depends on `profile`.

**`icmp-mux-pool-size`**: `integer`

The maximum number of warm ICMP mux tunnels cached for each outbound. The valid range is `0–128`. `0` disables the pool. The default depends on `profile`.

**`icmp-mux-idle-secs`**: `integer`

How long a cached warm ICMP mux tunnel can be idle, in seconds. The valid range is `5–600`. The default depends on `profile`.

### ADTP Global Transport Defaults

These fields are the defaults for ADTP inbounds and outbounds. A field set in `transport.config.perf` of a node takes precedence.

**`adtp-conn-window-kb`**: `integer`

The receive flow control window of a connection, in KiB. The valid range is `64–65536`. The default depends on `profile`.

**`adtp-stream-window-kb`**: `integer`

The receive flow control window of a stream, in KiB. The valid range is `16–65536`, and the value must be `<= adtp-conn-window-kb`. The default depends on `profile`.

**`adtp-fec-max-window`**: `integer`

The maximum window of FEC data shards. The valid range is `1–64`. The default depends on `profile`.

**`adtp-replay-window`**: `integer`

The size of the anti-replay sliding window, in packets. The valid range is `64–65536`. The default depends on `profile`.

**`adtp-slab-pool-kb`**: `integer`

The memory budget of the ADTP slab buffer pool, in KiB. The valid range is `0–65536`. `0` disables the pool. The default depends on `profile`.

## `perf.route`

```yaml
perf:
  route:
    find-process: on-demand
    find-uid: on-demand
    find-gid: on-demand
    find-geoasn: on-demand
```

Each field is one of:

- `on-demand`: only if a rule needs it, including rules added at runtime at a `SLOT`. This is the default.
- `always`: also without such a rule, for example to see the process of every connection in the web UI.
- `off`: never.

**`find-process`**: `string`

The name and path of the process that opened a connection, for `PROCESS-*` and `LUA` rules. Rules of the modes `global` and `direct` are not used, so `on-demand` finds nothing there. If it is not looked up, the name and path are empty and `PROCESS-*` rules do not match. It can be changed at runtime with [`PATCH /configs`](/docs/other/webapi/configs/).

[`stats.apps`](/docs/config/stats/) only lists apps whose process or UID was looked up. Set `always` to list all of them.

**`find-uid`**: `string`

The user ID, for `UID` and `LUA` rules. If it is not looked up, the UID is unknown and `UID` rules do not match.

**`find-gid`**: `string`

The group ID, for `GID` rules. If it is not looked up, the GID is unknown and `GID` rules do not match.

**`find-geoasn`**: `string`

The [ASN database](/docs/config/route/#asn-database), for `IP-ASN` and `SRC-IP-ASN` rules. `always` loads it at startup even without such a rule, and the file must exist. With `off`, it is never loaded, every rule with such a condition is left out, and new ones are refused at runtime. In a `RULE-SET` or `SUB-RULE` file, only the line with the condition is left out. The setting does not apply to `dns-filter`.

### eBPF Process Lookup

On Linux, an eBPF program that records which process opens a socket makes the lookup take microseconds instead of milliseconds. It is loaded automatically when lookups are needed, and removed when calibox exits. It needs Linux 5.15 or later with BTF and cgroup v2, and `CAP_BPF`, `CAP_PERFMON` and `CAP_NET_ADMIN`. It is not used in a container with its own PID namespace. Without it, and for sockets that were opened before it was loaded, calibox searches `/proc`; the result is the same.

Unless calibox runs as `root` with all capabilities, finding the names of processes of other users needs `CAP_SYS_PTRACE`, and without eBPF also `CAP_DAC_READ_SEARCH`.

## Profiles

The following defaults are the same on all profiles and are not listed in the table:

- `checksum`, `salamander-xor` and `gf256-fec` default to `auto`. This selects `simd` when AVX2, SSE2 or NEON is detected, and `scalar` otherwise.
- `tcp-splice` and `tcp-nodelay` default to `true`.
- `tcp-recv-buffer-kb` and `tcp-send-buffer-kb` default to `0`, which means kernel autotuning.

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
| `worker-threads` | `2` | `2` | `2` | `0` | `0` | `0` | `0` | `0` | `0` | `0` |
| `max-blocking-threads` | `8` | `16` | `16` | `32` | `64` | `32` | `128` | `256` | `256` | `64` |
| `thread-stack-kb` | `1024` | `2048` | `2048` | `4096` | `4096` | `2048` | `4096` | `4096` | `4096` | `4096` |
| `tokio-event-interval` | `61` | `127` | `61` | `61` | `31` | `61` | `61` | `31` | `31` | `61` |
| `tokio-global-queue-interval` | `31` | `61` | `31` | `31` | `31` | `31` | `31` | `15` | `15` | `31` |
| `tcp-listen-backlog` | `128` | `256` | `256` | `1024` | `2048` | `2048` | `4096` | `8192` | `8192` | `1024` |
| `tcp-keepalive-secs` | `0` | `0` | `0` | `0` | `0` | `120` | `60` | `60` | `0` | `0` |
| `udp-recv-buffer-kb` | `0` | `256` | `256` | `512` | `1024` | `1024` | `2048` | `4096` | `4096` | `512` |
| `udp-send-buffer-kb` | `0` | `256` | `256` | `512` | `1024` | `1024` | `2048` | `4096` | `4096` | `512` |
| `udp-session-idle-secs` | `30` | `60` | `60` | `60` | `60` | `60` | `60` | `60` | `120` | `60` |
| `udp-channel-capacity` | `16` | `32` | `32` | `64` | `128` | `128` | `256` | `512` | `512` | `64` |
| `fullcone-max-bindings` | `256` | `512` | `512` | `2048` | `2048` | `2048` | `4096` | `8192` | `8192` | `2048` |
| `dns-max-concurrent` | `128` | `256` | `256` | `1024` | `2048` | `1024` | `4096` | `8192` | `8192` | `1024` |
| `probe-concurrency` | `8` | `8` | `12` | `16` | `32` | `16` | `32` | `32` | `32` | `16` |
| `tun-icmp-concurrency` | `32` | `64` | `64` | `256` | `512` | `256` | `512` | `512` | `512` | `256` |
| `icmp-mux-pool-size` | `2` | `4` | `4` | `8` | `16` | `8` | `16` | `16` | `16` | `8` |
| `icmp-mux-idle-secs` | `15` | `30` | `30` | `30` | `60` | `30` | `60` | `60` | `60` | `30` |
| `adtp-conn-window-kb` | `1024` | `1024` | `1024` | `4096` | `16384` | `1024` | `4096` | `16384` | `16384` | `4096` |
| `adtp-stream-window-kb` | `256` | `256` | `256` | `1024` | `4096` | `256` | `1024` | `4096` | `4096` | `1024` |
| `adtp-fec-max-window` | `16` | `16` | `16` | `32` | `64` | `16` | `32` | `64` | `64` | `32` |
| `adtp-replay-window` | `512` | `512` | `512` | `2048` | `4096` | `512` | `2048` | `4096` | `4096` | `2048` |
| `adtp-slab-pool-kb` | `512` | `512` | `512` | `2048` | `8192` | `512` | `2048` | `8192` | `8192` | `2048` |
