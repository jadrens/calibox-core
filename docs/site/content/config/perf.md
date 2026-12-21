---
title: perf / 性能
sidebar_position: 3
---

# perf / 性能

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

启动期按 CPU 特性（x86_64 AVX2/SSE2、aarch64 NEON）解析为函数指针分发，热路径无配置分支。除 `profile`、`ip-matcher`、`domain-matcher` 与 SIMD 开关外，其余数值与开关字段均可选，省略时按所选 `profile` 自动填充默认值。

**`profile`**: `string`

默认 `client`（兼容别名 `balanced`）。共 10 个预设档位：`low-mem`（别名 `low-memory`）| `low-compute` | `client-lite` | `client`（默认）| `client-heavy` | `server-lite` | `server` | `server-heavy` | `max-throughput`（别名 `max-throughout`）| `dynamic`。

**`ip-matcher`**: `string`

默认 `auto`。IP CIDR 规则匹配器：`auto` | `binary-search` | `dir24-8`（2 MiB `/24` 位图 + 溢出表）。

**`domain-matcher`**: `string`

默认 `auto`。域名规则匹配器：`auto` | `compact` | `fast`（Aho-Corasick + `RegexSet`）。

**`checksum`**: `string`

默认 `auto`。RFC 1071 校验和实现：`auto` | `scalar` | `simd`。

**`salamander-xor`**: `string`

默认 `auto`。Hysteria 2 Salamander 混淆异或实现：`auto` | `scalar` | `simd`。

**`gf256-fec`**: `string`

默认 `auto`。ADTP GF(2⁸) FEC 编解码实现：`auto` | `scalar` | `simd`。

**`relay-buffer-kb`**: `usize`

范围 `4..=1024` KiB。转发拷贝缓冲区大小，默认随 `profile` 取 `16` / `32` / `64` / `128`。

**`splice-pipe-kb`**: `usize`

范围 `16..=1024` KiB。Linux `splice(2)` 管道缓冲区大小，默认随 `profile` 取 `64` / `128` / `256`。

**`tun-tcp-buffer-kb`**: `usize`

范围 `8..=256` KiB。`smoltcp` 单 TCP 连接每缓冲区大小，默认随 `profile` 取 `16` / `32` / `64` / `128`。

**`dir24-8-min-ranges`**: `usize`

默认 `64`，范围 `1..=65536`。启用 `dir24-8` 时构建 2 MiB 查表所需的最小 IPv4 CIDR 区间数，低于该阈值退回二分查找。

**`huge-pages`**: `bool`

默认随 `profile`。是否对大块查找表（如 `dir24-8`）发出 Linux `MADV_HUGEPAGE` 提示。

**`route-cache-size`**: `usize`

范围 `0..=65536`（`0` 表示关闭），默认随 `profile`。路由决策缓存条目上限（服务端档位默认 `0`）。

**`route-cache-ttl-secs`**: `u64`

默认 `300`，范围 `5..=3600`。路由决策缓存条目存活时间（秒）。

**`dns-answer-cache-size`**: `usize`

范围 `0..=65536`（`0` 表示关闭），默认随 `profile`。上游 DNS 解析结果缓存条目上限。

**`dns-message-cache-size`**: `usize`

范围 `0..=65536`（`0` 表示关闭），默认随 `profile`。DNS 完整响应报文缓存条目上限。

**`stats-batch-kb`**: `usize`

范围 `4..=1024` KiB，默认随 `profile`。流量统计在每连接本地累积达到该字节阈值后合并刷新至全局计数器。

**`stats-batch-ops`**: `u16`

范围 `1..=512`，默认随 `profile`。流量统计在每连接本地累积达到该次读写操作数后刷新至全局计数器。

**`stats-max-buckets`**: `usize`

范围 `64..=65536`，默认随 `profile`。流量统计（域名/应用/连接等）维度桶上限。

**`allocator-arenas`**: `usize`

范围 `0..=128`（`0` 表示使用分配器默认值），默认随 `profile`。内存分配器 arena 数提示。

**`allocator-trim`**: `bool`

默认随 `profile`。是否周期性触发堆内存回收（`malloc_trim` 等）以压低常驻 RSS。

**`sqlite-cache-kb`**: `usize`

范围 `64..=16384` KiB，默认随 `profile`。运行态 SQLite 数据库（`stat.db`、`select.db`、`fake-ip` 等）页缓存上限。

**`dynamic-scaling`**: `bool`

默认仅 `dynamic` 档位为 `true`，其余为 `false`。是否允许路由与 DNS 缓存在空闲与高峰间按 `min..max` 动态缩扩容。

**`dynamic-shrink-idle-secs`**: `u64`

默认 `120`，范围 `15..=3600`。开启动态缩容时，缓存空闲超过该秒数后开始向最小容量收缩。

**`dynamic-tick-secs`**: `u64`

默认 `30`，范围 `5..=600`。动态缩容后台巡检周期（秒）。

### Tokio 运行时与调度

以下 5 个字段在进程启动、创建 Tokio 运行时之前读取生效，修改后需重启进程（不支持热重载）。

**`worker-threads`**: `usize`

范围 `0..=256`（`0` 表示按 CPU 核数自动决定），默认随 `profile`（`low-mem` / `low-compute` / `client-lite` 为 `2`，其余为 `0`）。Tokio 多线程运行时工作线程数。

**`max-blocking-threads`**: `usize`

范围 `1..=512`，默认随 `profile`。Tokio 阻塞线程池线程数上限。

**`thread-stack-kb`**: `usize`

范围 `256..=16384` KiB，默认随 `profile`。Tokio 工作线程栈大小（KiB）。

**`tokio-event-interval`**: `u32`

范围 `1..=1024`，默认随 `profile`。Tokio 工作线程轮询 I/O 与定时器驱动前执行的任务 tick 数。

**`tokio-global-queue-interval`**: `u32`

范围 `1..=1024`，默认随 `profile`。Tokio 工作线程检查全局运行队列前执行的任务 tick 数。

### 内核套接字与零拷贝数据面

**`tcp-splice`**: `bool`

所有档位默认 `true`。是否启用 Linux TCP-to-TCP `splice(2)` 零拷贝转发；设为 `false` 时强制走用户态中继拷贝。

**`tcp-nodelay`**: `bool`

所有档位默认 `true`。是否在入站与出站 TCP 套接字上启用 `TCP_NODELAY`。

**`tcp-listen-backlog`**: `u32`

范围 `16..=65535`，默认随 `profile`。TCP 监听套接字 `listen(2)` backlog 队列长度。

**`tcp-keepalive-secs`**: `u32`

范围 `0..=7200`（`0` 表示关闭），默认随 `profile`。TCP keepalive 空闲探测阈值（秒）。

**`tcp-recv-buffer-kb`**: `usize`

范围 `0` 或 `4..=16384` KiB，所有档位默认 `0`（由内核自动调优）。显式覆盖 TCP 套接字 `SO_RCVBUF`。

**`tcp-send-buffer-kb`**: `usize`

范围 `0` 或 `4..=16384` KiB，所有档位默认 `0`（由内核自动调优）。显式覆盖 TCP 套接字 `SO_SNDBUF`。

**`udp-recv-buffer-kb`**: `usize`

范围 `0` 或 `16..=32768` KiB（`0` 表示使用内核默认值），默认随 `profile`。覆盖 UDP 套接字 `SO_RCVBUF`。

**`udp-send-buffer-kb`**: `usize`

范围 `0` 或 `16..=32768` KiB（`0` 表示使用内核默认值），默认随 `profile`。覆盖 UDP 套接字 `SO_SNDBUF`。

### UDP 会话与 FullCone NAT

**`udp-session-idle-secs`**: `u64`

范围 `5..=3600`，默认随 `profile`。UDP 会话空闲超时回收时间（秒）。

**`udp-channel-capacity`**: `usize`

范围 `8..=4096`，默认随 `profile`。单个 UDP 会话数据包通道容量。

**`fullcone-max-bindings`**: `usize`

范围 `0..=65536`（`0` 表示不缓存、立即释放），默认随 `profile`。FullCone NAT 端口绑定缓存条目上限。

### 并发控制与 ICMP 复用池

**`dns-max-concurrent`**: `usize`

范围 `16..=65536`，默认随 `profile`。并发 DNS 查询任务上限。

**`probe-concurrency`**: `usize`

范围 `1..=256`，默认随 `profile`。出站健康检查与延迟测速并发上限。

**`tun-icmp-concurrency`**: `usize`

范围 `4..=4096`，默认随 `profile`。TUN ICMP echo 并发处理任务上限。

**`icmp-mux-pool-size`**: `usize`

范围 `0..=128`（`0` 表示禁用预热池），默认随 `profile`。每个出站缓存的预热 ICMP 多路复用隧道数上限。

**`icmp-mux-idle-secs`**: `u64`

范围 `5..=600`，默认随 `profile`。预热 ICMP 多路复用隧道空闲存活时间（秒）。

### ADTP 全局传输默认值

作为各 ADTP 入站/出站的全局默认值；当节点自身省略 `transport.config.perf` 对应字段时自动继承，节点显式配置优先。

**`adtp-conn-window-kb`**: `usize`

范围 `64..=65536` KiB，默认随 `profile`。ADTP 连接级接收流控窗口大小。

**`adtp-stream-window-kb`**: `usize`

范围 `16..=65536` KiB（须 `<= adtp-conn-window-kb`），默认随 `profile`。ADTP 单流接收流控窗口大小。

**`adtp-fec-max-window`**: `u8`

范围 `1..=64`，默认随 `profile`。ADTP FEC 数据分片窗口上限。

**`adtp-replay-window`**: `usize`

范围 `64..=65536` 包，默认随 `profile`。ADTP 抗重放滑动窗口大小。

**`adtp-slab-pool-kb`**: `usize`

范围 `0..=65536` KiB（`0` 表示禁用），默认随 `profile`。ADTP slab 缓冲池预算上限。

## 预设档位对比

`checksum`、`salamander-xor`、`gf256-fec` 在所有档位默认均为 `auto`（支持 AVX2/SSE2/NEON 时解析为 `simd`，否则 `scalar`）；`tcp-splice` 与 `tcp-nodelay` 在所有档位默认均为 `true`；`tcp-recv-buffer-kb` 与 `tcp-send-buffer-kb` 在所有档位默认均为 `0`（内核自动调优）。

| 字段 | `low-mem` | `low-compute` | `client-lite` | `client`（默认） | `client-heavy` | `server-lite` | `server` | `server-heavy` | `max-throughput` | `dynamic` |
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
