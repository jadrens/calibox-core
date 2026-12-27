---
title: perf
sidebar_position: 3
---

# perf

```yaml typical
perf:
  profile: client   # server for servers, low-mem for devices with little memory
```

```yaml full
perf:
  profile: client                            # The preset that sets everything below. See Profiles. Default: client
  # route:
  #   find-socket: on-demand                 # Look up the user. on-demand | always | off. Default: on-demand
  #   find-process: on-demand                # Look up the program. on-demand | always | off. Default: on-demand
  #   find-protocol: on-demand               # Detect the protocol. on-demand | always | off. Default: on-demand
  #   find-server-first-protocol: on-demand  # Same, for SMTP etc. on-demand | always | off. Default: on-demand
  #   load-asndata: on-demand                # ASN data. on-demand | always | off. Default: on-demand
  #   load-geoip: on-demand                  # GeoIP data. on-demand | always | off. Default: on-demand
  #   load-geosite: on-demand                # GeoSite data. on-demand | always | off. Default: on-demand
  #   geoip-load-mode: profile               # standard | low-mem. Default: profile
  #   geosite-load-mode: profile             # standard | low-mem. Default: profile
  # linux:                                   # Only has an effect on Linux and Android
  #   tcp-splice: profile                    # true | false. The kernel forwards, without copying. Default: profile
  #   splice-pipe-kb: profile                # Pipe for tcp-splice, 16-1024. Default: profile
  #   huge-pages: profile                    # true | false. Huge pages for large tables. Default: profile
  #   allocator-arenas: profile              # 0-128. 0: chosen by the allocator. Default: profile
  #   allocator-trim: profile                # true | false. Return unused memory regularly. Default: profile
  # win:                                     # Only has an effect on Windows
  #   precise-timer: profile                 # true | false. Timers of 1 ms for paced sending. Default: profile
  #   udp-segmentation: profile              # true | false. Send many UDP packets with one call. Default: profile
  #   udp-coalescing: profile                # true | false. Receive many UDP packets with one call. Default: profile
  # ip-matcher: profile                      # binary-search | dir24-8. Default: profile
  # domain-matcher: profile                  # compact | fast. Default: profile
  # checksum: profile                        # auto | scalar | simd. Default: profile
  # salamander-xor: profile                  # auto | scalar | simd. Default: profile
  # gf256-fec: profile                       # auto | scalar | simd. Default: profile
  # relay-buffer-kb: profile                 # Copy buffer of a connection, 4-1024. Default: profile
  # tun-tcp-buffer-kb: profile               # Buffer of a smoltcp connection, 8-256. Default: profile
  # dir24-8-min-ranges: profile              # Smallest list for dir24-8, 1-65536. Default: profile
  # route-cache-size: profile                # Route decisions to cache, 0-65536. Default: profile
  # route-cache-ttl-secs: profile            # 5-3600. Default: profile
  # dns-answer-cache-size: profile           # DNS answers to cache, 0-65536. Default: profile
  # dns-message-cache-size: profile          # DNS messages to cache, 0-65536. Default: profile
  # stats-batch-kb: profile                  # Traffic between two counter updates, 4-1024. Default: profile
  # stats-batch-ops: profile                 # Reads and writes between two updates, 1-512. Default: profile
  # stats-max-buckets: profile               # Domains, apps and connections to count, 64-65536. Default: profile
  # sqlite-cache-kb: profile                 # Cache of each database, 64-16384. Default: profile
  # dynamic-scaling: profile                 # true | false. Resize caches with the load. Default: profile
  # dynamic-shrink-idle-secs: profile        # Idle time before a cache shrinks, 15-3600. Default: profile
  # dynamic-tick-secs: profile               # Time between checks, 5-600. Default: profile
  # worker-threads: profile                  # 0-256. 0: from the number of CPU cores. Default: profile
  # max-blocking-threads: profile            # 1-512. Default: profile
  # thread-stack-kb: profile                 # 256-16384. Default: profile
  # tokio-event-interval: profile            # 1-1024. Default: profile
  # tokio-global-queue-interval: profile     # 1-1024. Default: profile
  # tcp-nodelay: profile                     # true | false. Default: profile
  # tcp-listen-backlog: profile              # 16-65535. Default: profile
  # tcp-keepalive-secs: profile              # 0-7200. 0: off. Default: profile
  # tcp-recv-buffer-kb: profile              # 0 or 4-16384. 0: set by the kernel. Default: profile
  # tcp-send-buffer-kb: profile              # 0 or 4-16384. 0: set by the kernel. Default: profile
  # udp-recv-buffer-kb: profile              # 0 or 16-32768. 0: set by the kernel. Default: profile
  # udp-send-buffer-kb: profile              # 0 or 16-32768. 0: set by the kernel. Default: profile
  # udp-session-idle-secs: profile           # Idle time before a UDP session is closed, 5-3600. Default: profile
  # udp-channel-capacity: profile            # Packets queued in each UDP session, 8-4096. Default: profile
  # fullcone-max-bindings: profile           # 0-65536. 0: not cached. Default: profile
  # dns-max-concurrent: profile              # DNS queries at the same time, 16-65536. Default: profile
  # probe-concurrency: profile               # Delay tests at the same time, 1-256. Default: profile
  # tun-icmp-concurrency: profile            # Pings at the same time in TUN, 4-4096. Default: profile
  # adtp-conn-window-kb: profile             # Receive window of a connection, 64-65536. Default: profile
  # adtp-stream-window-kb: profile           # Receive window of a stream, 16-65536. Default: profile
  # adtp-fec-max-window: profile             # 1-64. Default: profile
  # adtp-replay-window: profile              # Packets, 64-65536. Default: profile
  # adtp-slab-pool-kb: profile               # 0-65536. 0: off. Default: profile
```

Settings for lookup tables, buffers, caches, threads and sockets. All fields are optional.

The default value of every field except `profile` and `route` is `profile`, which means that the selected `profile` decides. The values of each profile are listed in [Profiles](#profiles). Set a value to override the profile for that field.

**`profile`**: `string`

The preset that provides the defaults. Default value is `client`. The 10 available values are `low-mem`, `low-compute`, `client-lite`, `client`, `client-heavy`, `server-lite`, `server`, `server-heavy`, `max-throughput` and `dynamic`.

**`route`**: [`object`](#perf-route)

What is looked up for the routing rules. The defaults are the same for every `profile`.

When the protocol of a connection is detected. The default is the same for every `profile`.

**`linux`**: [`object`](#perf-linux)

Options that only have an effect on Linux and Android.

**`win`**: [`object`](#perf-win)

Options that only have an effect on Windows.

**`ip-matcher`**: `string`

The algorithm for matching CIDRs. Available values: `binary-search`, `dir24-8`. `dir24-8` uses a 2 MiB `/24` bitmap and an overflow table. Default value is `profile`.

**`domain-matcher`**: `string`

The algorithm for matching domains. Available values: `compact`, `fast`. `fast` uses Aho-Corasick and `RegexSet`. Default value is `profile`.

**`checksum`**: `string`

The implementation of the RFC 1071 checksum. Available values: `auto`, `scalar`, `simd`. `auto` uses `simd` if the CPU supports it. Default value is `profile`.

**`salamander-xor`**: `string`

The implementation of the Hysteria 2 Salamander XOR. Available values: `auto`, `scalar`, `simd`. `auto` uses `simd` if the CPU supports it. Default value is `profile`.

**`gf256-fec`**: `string`

The implementation of the ADTP GF(2⁸) FEC codec. Available values: `auto`, `scalar`, `simd`. `auto` uses `simd` if the CPU supports it. Default value is `profile`.

**`relay-buffer-kb`**: `integer`

The size of the relay copy buffer, in KiB. The valid range is `4–1024`. Default value is `profile`.

**`tun-tcp-buffer-kb`**: `integer`

Base buffer unit for a TUN `smoltcp` TCP connection, in KiB (receive and send buffers are 2× this value each, 4× in total). The valid range is `8–256`. Default value is `profile`.

**`dir24-8-min-ranges`**: `integer`

The minimum number of IPv4 CIDR ranges needed to build the 2 MiB `dir24-8` table. Smaller sets use binary search. The valid range is `1–65536`. Default value is `profile`.

**`route-cache-size`**: `integer`

The maximum number of entries in the route decision cache. The valid range is `0–65536`. `0` disables the cache. Default value is `profile`.

**`route-cache-ttl-secs`**: `integer`

The TTL of entries in the route decision cache, in seconds. The valid range is `5–3600`. Default value is `profile`.

**`dns-answer-cache-size`**: `integer`

The maximum number of entries in the cache of upstream DNS answers. The valid range is `0–65536`. `0` disables the cache. Default value is `profile`.

**`dns-message-cache-size`**: `integer`

The maximum number of entries in the cache of complete DNS response messages. The valid range is `0–65536`. `0` disables the cache. Default value is `profile`.

**`stats-batch-kb`**: `integer`

The amount of traffic a connection accumulates before it updates the global traffic counters, in KiB. The valid range is `4–1024`. Default value is `profile`.

**`stats-batch-ops`**: `integer`

The number of reads and writes a connection accumulates before it updates the global traffic counters. The valid range is `1–512`. Default value is `profile`.

**`stats-max-buckets`**: `integer`

The maximum number of statistics buckets for domains, apps and connections. The valid range is `64–65536`. Default value is `profile`.

**`sqlite-cache-kb`**: `integer`

The maximum page cache of each of the databases `select.db`, `config.db`, `stat.db` and `history.db`, in KiB. The valid range is `64–16384`. Default value is `profile`.

**`dynamic-scaling`**: `boolean`

Whether the route and DNS caches grow and shrink with the load. A size set for a cache is then its maximum. Default value is `profile`.

**`dynamic-shrink-idle-secs`**: `integer`

How long a dynamic cache must be idle before it starts to shrink towards its minimum capacity, in seconds. The valid range is `15–3600`. Default value is `profile`.

**`dynamic-tick-secs`**: `integer`

How often the background task checks whether dynamic caches should shrink, in seconds. The valid range is `5–600`. Default value is `profile`.

### Tokio Runtime & Scheduler

These 5 fields are only read when calibox starts. Changing them requires a restart.

**`worker-threads`**: `integer`

The number of worker threads of the Tokio multi-thread runtime. The valid range is `0–256`. `0` selects the number from the CPU cores. Default value is `profile`.

**`max-blocking-threads`**: `integer`

The maximum number of threads in the Tokio blocking pool. The valid range is `1–512`. Default value is `profile`.

**`thread-stack-kb`**: `integer`

The stack size of each Tokio worker thread, in KiB. The valid range is `256–16384`. Default value is `profile`.

**`tokio-event-interval`**: `integer`

The number of task ticks between polls of the I/O and timer drivers. The valid range is `1–1024`. Default value is `profile`.

**`tokio-global-queue-interval`**: `integer`

The number of task ticks between checks of the global run queue. The valid range is `1–1024`. Default value is `profile`.

### Sockets

**`tcp-nodelay`**: `boolean`

Whether to set `TCP_NODELAY` on inbound and outbound TCP sockets. Default value is `profile`.

**`tcp-listen-backlog`**: `integer`

The `listen(2)` backlog of TCP listeners. The valid range is `16–65535`. Default value is `profile`.

**`tcp-keepalive-secs`**: `integer`

The idle time before TCP keepalive probes are sent, in seconds. The valid range is `0–7200`. `0` disables keepalive. Default value is `profile`.

**`tcp-recv-buffer-kb`**: `integer`

Overrides `SO_RCVBUF` of TCP sockets, in KiB. Accepts `0` or `4–16384`. `0` leaves the size to kernel autotuning. Default value is `profile`.

**`tcp-send-buffer-kb`**: `integer`

Overrides `SO_SNDBUF` of TCP sockets, in KiB. Accepts `0` or `4–16384`. `0` leaves the size to kernel autotuning. Default value is `profile`.

**`udp-recv-buffer-kb`**: `integer`

Overrides `SO_RCVBUF` of UDP sockets, in KiB. Accepts `0` or `16–32768`. `0` uses the kernel default. Default value is `profile`.

**`udp-send-buffer-kb`**: `integer`

Overrides `SO_SNDBUF` of UDP sockets, in KiB. Accepts `0` or `16–32768`. `0` uses the kernel default. Default value is `profile`.

### UDP Sessions & FullCone NAT

**`udp-session-idle-secs`**: `integer`

How long a UDP session can be idle before it is closed, in seconds. The valid range is `5–3600`. Default value is `profile`.

**`udp-channel-capacity`**: `integer`

The capacity of the packet channel of each UDP session. The valid range is `8–4096`. Default value is `profile`.

**`fullcone-max-bindings`**: `integer`

The maximum number of cached FullCone NAT port bindings. The valid range is `0–65536`. With `0`, bindings are released immediately and not cached. Default value is `profile`.

### Concurrency

**`dns-max-concurrent`**: `integer`

The maximum number of concurrent DNS queries. The valid range is `16–65536`. Default value is `profile`.

**`probe-concurrency`**: `integer`

The maximum number of concurrent health and latency probes for outbounds. The valid range is `1–256`. Default value is `profile`.

**`tun-icmp-concurrency`**: `integer`

The maximum number of concurrent ICMP echo tasks in TUN. The valid range is `4–4096`. Default value is `profile`.

### ADTP Global Transport Defaults

These fields are the defaults for ADTP inbounds and outbounds. A field set in `transport.config.perf` of a node takes precedence.

**`adtp-conn-window-kb`**: `integer`

The receive flow control window of a connection, in KiB. The valid range is `64–65536`. Default value is `profile`.

**`adtp-stream-window-kb`**: `integer`

The receive flow control window of a stream, in KiB. The valid range is `16–65536`, and the value must be `<= adtp-conn-window-kb`. Default value is `profile`.

**`adtp-fec-max-window`**: `integer`

The maximum window of FEC data shards. The valid range is `1–64`. Default value is `profile`.

**`adtp-replay-window`**: `integer`

The size of the anti-replay sliding window, in packets. The valid range is `64–65536`. Default value is `profile`.

**`adtp-slab-pool-kb`**: `integer`

The memory budget of the ADTP slab buffer pool, in KiB. The valid range is `0–65536`. `0` disables the pool. Default value is `profile`.

## `perf.route`

```yaml
perf:
  route:
    find-socket: on-demand
    find-process: on-demand
    find-protocol: on-demand
    find-server-first-protocol: on-demand
    load-asndata: on-demand
    load-geoip: on-demand
    load-geosite: on-demand
    geoip-load-mode: profile
    geosite-load-mode: profile
```

The `find-*` and `load-*` fields are one of:

- `on-demand`: only when a connection reaches a rule that needs it, including rules added at runtime at a `SLOT`. This is the default. A connection decided by an earlier rule is not looked up, so it has no process in the web UI.
- `always`: `find-*` looks up every connection, for example to see the process of every connection in the web UI. `load-*` loads the data at startup.
- `off`: never.

These rules need them, also inside `AND`, `OR`, `NOT`, `RULE-SET` and `SUB-RULE`:

| Rules | Field |
| --- | --- |
| `UID`, `FWMARK` (unless the packet itself has a mark) | `find-socket` |
| `GID` | `find-socket`, and without eBPF also `find-process` |
| `PROCESS-NAME`, `PROCESS-NAME-REGEX`, `PROCESS-PATH`, `PROCESS-PATH-REGEX` | `find-socket` and `find-process` |
| `PROTOCOL`, `LUA` | `find-protocol`, on ports where the server speaks first `find-server-first-protocol` |
| `LUA` with `uid` | `find-socket` |
| `LUA` with `process` | `find-socket` and `find-process` |
| `IP-ASN`, `SRC-IP-ASN` | `load-asndata` |
| `DST-GEOIP`, `SRC-GEOIP`, except `lan` | `load-geoip` |
| `GEOSITE` | `load-geosite` |

**`find-socket`**: `string`

Asks the kernel for the local socket of the connection. This gives the user ID and the mark of the socket, and with [eBPF](#ebpf-process-lookup) also the group ID. Sockets on Windows have none of these, only the process that owns them. It is fast, and also the first step of the process lookup: with `off`, no process is found either, and none of the rules above that need it match. Default value is `on-demand`.

**`find-process`**: `string`

Searches the process that owns the socket. This gives its name, path and group ID, and on Linux without eBPF is much slower than `find-socket`. On Windows it adds almost nothing. Rules of the modes `global` and `direct` are not used, so `on-demand` finds nothing there. If it is not looked up, the name and path are empty and `PROCESS-*` rules do not match. It can be changed at runtime with [`PATCH /configs`](/docs/other/webapi/configs/). Default value is `on-demand`.

While [`stats.apps`](/docs/config/stats/) is on, `find-socket` and `find-process` both work like `always`, because the traffic of each connection is counted for its app.

**`find-protocol`**: `string`

When to read the first data of a connection for [`PROTOCOL`](/docs/config/route/#protocol-detection) rules and `LUA` scripts. Default value is `on-demand`.

- `on-demand`: when a connection reaches such a rule. Only the protocols that some rule names are checked, and only those that exist over TCP or UDP. With `PROTOCOL,tls/ssh/dtls`, a TCP connection is checked for `tls` and `ssh`, and a UDP session for `dtls`. With `LUA`, all of them are checked.
- `always`: for every connection, before the rules, and for all protocols. A connection on which the client stays silent waits for [`sniffer.timeout`](/docs/config/sniffer/).
- `off`: never. `PROTOCOL` rules do not match, and `protocol` is `nil` in `LUA` scripts. This also switches `find-server-first-protocol` off.

It also decides when the [sniffer](/docs/config/sniffer/) reads a domain:

| `override-dest` | `find-protocol` | The domain is read |
| --- | --- | --- |
| `true` | Any | Before the rules, because it replaces the destination |
| `false` | `on-demand`, `off` | When a connection reaches a rule that needs the domain |
| `false` | `always` | Before the rules |

- The data is read once. The domain and the protocol both come from it, so a connection never waits twice.
- A connection to a [Fake-IP](/docs/config/dns/) whose domain is no longer known is always read before the rules.
- With `sniffer.enable: false`, nothing is read, whatever the value is.
- Rules are not used in the modes `global` and `direct`, so `on-demand` detects nothing there.
- The protocol is written to the log with `log-level: debug`. The [connections API](/docs/other/webapi/connections/) returns it too.

**`find-server-first-protocol`**: `string`

The same for TCP connections to ports where the server usually speaks first: `21`, `23`, `25`, `110`, `119`, `143`, `587`, `2525`, `3306` and `5900–5909`. The client sends nothing there until the server has, so detection waits about `10` ms in vain. With `off`, these connections do not wait, and `PROTOCOL` rules do not match them. They still match on all other ports. Default value is `on-demand`.

**`load-asndata`**: `string`

When to load the [ASN database](/docs/config/route/#asn-database). Default value is `on-demand`. With `always`, an existing database is loaded even if no rule uses it, to show the ASN of the destination for connections and captured traffic.

**`load-geoip`**: `string`

When to load the countries in the rules. Default value is `on-demand`.

**`load-geosite`**: `string`

When to load the groups in the rules. Default value is `on-demand`.

For all `load-*` fields:

- Only what the rules use is loaded. It is loaded once, stays in memory, and is shared by all rules.
- With `on-demand`, the first connection that needs the data waits until it is loaded, usually around `0.1` s on a PC. A missing file or group is still an error at startup. If the data turns out to be damaged, connections that need it fail.
- With `off`, every rule with such a condition is left out, and new ones are refused at runtime. In a `RULE-SET` or `SUB-RULE` file, only the line with the condition is left out.
- They do not apply to `fake-ip-filter`, `dns-filter` and `dns-route`, which load their data at startup.

**`geoip-load-mode`**: `string`

How to keep GeoIP data in memory:

- `standard`: with an MMDB file, the whole file. With `geoip.dat`, the networks of each country, with the matcher of `ip-matcher`.
- `low-mem`: only the networks of the countries in the rules, always with `binary-search`. An MMDB file takes longer to load.

Default value is `profile`: `low-mem` with the profile `low-mem`, otherwise `standard`.

**`geosite-load-mode`**: `string`

How to keep the domains of GeoSite groups in memory:

- `standard`: the domains.
- `low-mem`: an 8-byte hash of each domain. It takes about a third of the memory. Matching takes longer, about `1` to `2` µs for each connection.

Default value is `profile`, as above. Both modes also apply to the rules of `dns`.

### eBPF Process Lookup

On Linux, an eBPF program that records which process opens a socket makes the lookup take microseconds instead of milliseconds. It is loaded automatically when lookups are needed, and removed when calibox exits. It needs Linux 5.15 or later with BTF and cgroup v2, and `CAP_BPF`, `CAP_PERFMON` and `CAP_NET_ADMIN`. It is not used in a container with its own PID namespace. Without it, and for sockets that were opened before it was loaded, calibox searches `/proc`; the result is the same.

Unless calibox runs as `root` with all capabilities, finding the names of processes of other users needs `CAP_SYS_PTRACE`, and without eBPF also `CAP_DAC_READ_SEARCH`.

## `perf.linux`

```yaml
perf:
  linux:
    tcp-splice: true
    splice-pipe-kb: 256
    huge-pages: false
    allocator-arenas: 4
    allocator-trim: true
```

These options use features of the Linux kernel or glibc. On Windows and macOS they are accepted but do nothing, so all your devices can share one configuration.

**`tcp-splice`**: `boolean`

Whether the kernel forwards plain `DIRECT` TCP and suitable DirTLS connections with `splice(2)`, without copying the data to userspace. Default value is `profile`.

**`splice-pipe-kb`**: `integer`

The size of the pipe that `tcp-splice` uses, in KiB. The valid range is `16–1024`. Default value is `profile`.

**`huge-pages`**: `boolean`

Whether to ask the kernel for huge pages (`MADV_HUGEPAGE`) for large lookup tables such as `dir24-8`. Default value is `profile`.

**`allocator-arenas`**: `integer`

The maximum number of arenas of the memory allocator. Only has an effect with glibc, so not in the static musl build and not on Android. Only read when calibox starts. The valid range is `0–128`. `0` uses the default of the allocator. Default value is `profile`.

**`allocator-trim`**: `boolean`

Whether to return unused memory to the system regularly with `malloc_trim`. Only has an effect with glibc. Default value is `profile`.

## `perf.win`

```yaml
perf:
  win:
    precise-timer: true
    udp-segmentation: true
    udp-coalescing: false
```

These options use features of Windows. On other systems they are accepted but do nothing.

**`precise-timer`**: `boolean`

Whether timers are precise to 1 ms instead of 15.6 ms while [ADTP](/docs/protocols/adtp/) and [Hysteria 2](/docs/protocols/hysteria2/) pace what they send. Without it, paths with a very low latency, such as a local network, may stay far below the rate they should reach. From a latency of about 10 ms the difference is small. It is only on while needed, until about 1 second after, and uses more battery during that time. Default value is `profile`.

**`udp-segmentation`**: `boolean`

Whether `adtp-udp` hands many UDP packets to the system with one call (USO), which uses less CPU. Needs Windows 10 2004 or later. If the system does not support it, packets are sent one by one. Applies to sockets that are opened afterwards. Default value is `profile`.

**`udp-coalescing`**: `boolean`

Whether the system may join UDP packets that `adtp-udp` receives and deliver them with one call (URO). Needs Windows 10 2004 or later. On some computers the system joins packets without telling their size, and that batch is lost. calibox then turns it off for the socket. Applies to sockets that are opened afterwards. Default value is `profile`.

## Profiles

The following values are the same on all profiles and are not listed in the table:

- `checksum`, `salamander-xor` and `gf256-fec` are `auto`. This selects `simd` when AVX2, SSE2 or NEON is detected, and `scalar` otherwise.
- `dir24-8-min-ranges` is `64`.
- `route-cache-ttl-secs` is `300`, `dynamic-shrink-idle-secs` is `120` and `dynamic-tick-secs` is `30`.
- `linux.tcp-splice` and `tcp-nodelay` are `true`.
- `win.precise-timer` and `win.udp-segmentation` are `true`.
- `tcp-recv-buffer-kb` and `tcp-send-buffer-kb` are `0`.

| Field | `low-mem` | `low-compute` | `client-lite` | `client` (default) | `client-heavy` | `server-lite` | `server` | `server-heavy` | `max-throughput` | `dynamic` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ip-matcher` | `binary-search` | `binary-search` | `binary-search` | `binary-search` | `dir24-8` | `binary-search` | `dir24-8` | `dir24-8` | `dir24-8` | `binary-search` |
| `geoip-load-mode`, `geosite-load-mode` | `low-mem` | `standard` | `standard` | `standard` | `standard` | `standard` | `standard` | `standard` | `standard` | `standard` |
| `domain-matcher` | `compact` | `compact` | `compact` | `compact` | `fast` | `compact` | `fast` | `fast` | `fast` | `compact` |
| `linux.huge-pages` | `false` | `false` | `false` | `false` | `true` | `false` | `true` | `true` | `true` | `false` |
| `relay-buffer-kb` | `16` | `32` | `32` | `64` | `128` | `32` | `64` | `32` | `128` | `64` |
| `linux.splice-pipe-kb` | `64` | `128` | `128` | `256` | `256` | `128` | `128` | `128` | `256` | `256` |
| `tun-tcp-buffer-kb` | `16` | `32` | `32` | `64` | `128` | `32` | `64` | `64` | `128` | `64` |
| `route-cache-size` | `128` | `1024` | `256` | `512` | `2048` | `0` | `0` | `0` | `1024` | `64..4096` |
| `dns-answer-cache-size` | `256` | `1024` | `512` | `1024` | `2048` | `512` | `4096` | `16384` | `4096` | `256..8192` |
| `dns-message-cache-size` | `512` | `2048` | `1024` | `2048` | `4096` | `1024` | `8192` | `32768` | `8192` | `512..16384` |
| `stats-batch-kb` | `32` | `128` | `64` | `64` | `128` | `128` | `256` | `512` | `256` | `64` |
| `stats-batch-ops` | `16` | `64` | `32` | `32` | `48` | `48` | `64` | `128` | `64` | `32` |
| `stats-max-buckets` | `256` | `512` | `512` | `1024` | `2048` | `512` | `2048` | `4096` | `2048` | `2048` |
| `linux.allocator-arenas` | `2` | `2` | `2` | `4` | `4` | `4` | `8` | `0` | `8` | `4` |
| `linux.allocator-trim` | `true` | `true` | `true` | `true` | `true` | `true` | `false` | `false` | `false` | `true` |
| `win.udp-coalescing` | `false` | `false` | `false` | `false` | `false` | `false` | `false` | `false` | `true` | `false` |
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
| `adtp-conn-window-kb` | `1024` | `1024` | `1024` | `4096` | `16384` | `1024` | `4096` | `16384` | `16384` | `4096` |
| `adtp-stream-window-kb` | `256` | `256` | `256` | `1024` | `4096` | `256` | `1024` | `4096` | `4096` | `1024` |
| `adtp-fec-max-window` | `16` | `16` | `16` | `32` | `64` | `16` | `32` | `64` | `64` | `32` |
| `adtp-replay-window` | `512` | `512` | `512` | `2048` | `4096` | `512` | `2048` | `4096` | `4096` | `2048` |
| `adtp-slab-pool-kb` | `512` | `512` | `512` | `2048` | `8192` | `512` | `2048` | `8192` | `8192` | `2048` |
