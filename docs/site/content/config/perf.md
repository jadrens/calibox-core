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

## 预设档位对比

`checksum`、`salamander-xor`、`gf256-fec` 在所有档位默认均为 `auto`（支持 AVX2/SSE2/NEON 时解析为 `simd`，否则 `scalar`）。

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
