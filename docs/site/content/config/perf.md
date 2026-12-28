---
title: perf / 性能
sidebar_position: 3
---

# perf / 性能

```yaml typical
perf:
  profile: client   # 服务器用 server，内存小的设备用 low-mem
```

```yaml full
perf:
  profile: client                            # 决定以下各项的预设，见预设档位对比．默认：client
  # route:
  #   find-socket: on-demand                 # 查询连接的用户．on-demand | always | off．默认：on-demand
  #   find-process: on-demand                # 查询连接的程序．on-demand | always | off．默认：on-demand
  #   find-protocol: on-demand               # 识别协议．on-demand | always | off．默认：on-demand
  #   find-server-first-protocol: on-demand  # 同上，用于 SMTP 等端口．on-demand | always | off．默认：on-demand
  #   load-asndata: on-demand                # ASN 数据．on-demand | always | off．默认：on-demand
  #   load-geoip: on-demand                  # GeoIP 数据．on-demand | always | off．默认：on-demand
  #   load-geosite: on-demand                # GeoSite 数据．on-demand | always | off．默认：on-demand
  #   geoip-load-mode: profile               # standard | low-mem．默认：profile
  #   geosite-load-mode: profile             # standard | low-mem．默认：profile
  # linux:                                   # 仅对 Linux 和 Android 有效
  #   tcp-splice: profile                    # true | false．由内核直接转发，不拷贝数据．默认：profile
  #   splice-pipe-kb: profile                # tcp-splice 的管道，16-1024．默认：profile
  #   huge-pages: profile                    # true | false．大型查找表使用大页．默认：profile
  #   allocator-arenas: profile              # 0-128．0：由分配器决定．默认：profile
  #   allocator-trim: profile                # true | false．定期归还未使用的内存．默认：profile
  # win:                                     # 仅对 Windows 有效
  #   precise-timer: profile                 # true | false．限速发送时使用 1 毫秒的定时器．默认：profile
  #   udp-segmentation: profile              # true | false．一次系统调用发送多个 UDP 包．默认：profile
  #   udp-coalescing: profile                # true | false．一次系统调用接收多个 UDP 包．默认：profile
  # ip-matcher: profile                      # binary-search | dir24-8．默认：profile
  # domain-matcher: profile                  # compact | fast．默认：profile
  # checksum: profile                        # auto | scalar | simd．默认：profile
  # salamander-xor: profile                  # auto | scalar | simd．默认：profile
  # gf256-fec: profile                       # auto | scalar | simd．默认：profile
  # relay-buffer-kb: profile                 # 连接的拷贝缓冲区，4-1024．默认：profile
  # tun-tcp-buffer-kb: profile               # smoltcp 连接的缓冲区，8-256．默认：profile
  # dir24-8-min-ranges: profile              # 使用 dir24-8 的最少网段数，1-65536．默认：profile
  # route-cache-size: profile                # 缓存的路由结果数，0-65536．默认：profile
  # route-cache-ttl-secs: profile            # 5-3600．默认：profile
  # dns-answer-cache-size: profile           # 缓存的 DNS 解析结果数，0-65536．默认：profile
  # dns-message-cache-size: profile          # 缓存的 DNS 报文数，0-65536．默认：profile
  # stats-batch-kb: profile                  # 两次更新计数器之间的流量，4-1024．默认：profile
  # stats-batch-ops: profile                 # 两次更新之间的读写次数，1-512．默认：profile
  # stats-max-buckets: profile               # 统计的域名、应用和连接数，64-65536．默认：profile
  # sqlite-cache-kb: profile                 # 每个数据库的缓存，64-16384．默认：profile
  # dynamic-scaling: profile                 # true | false．缓存容量随负载变化．默认：profile
  # dynamic-shrink-idle-secs: profile        # 缓存收缩前的空闲时间，15-3600．默认：profile
  # dynamic-tick-secs: profile               # 检查间隔，5-600．默认：profile
  # worker-threads: profile                  # 0-256．0：按 CPU 核数决定．默认：profile
  # max-blocking-threads: profile            # 1-512．默认：profile
  # thread-stack-kb: profile                 # 256-16384．默认：profile
  # tokio-event-interval: profile            # 1-1024．默认：profile
  # tokio-global-queue-interval: profile     # 1-1024．默认：profile
  # tcp-nodelay: profile                     # true | false．默认：profile
  # tcp-listen-backlog: profile              # 16-65535．默认：profile
  # tcp-keepalive-secs: profile              # 0-7200．0：关闭．默认：profile
  # tcp-recv-buffer-kb: profile              # 0 或 4-16384．0：由系统决定．默认：profile
  # tcp-send-buffer-kb: profile              # 0 或 4-16384．0：由系统决定．默认：profile
  # udp-recv-buffer-kb: profile              # 0 或 16-32768．0：由系统决定．默认：profile
  # udp-send-buffer-kb: profile              # 0 或 16-32768．0：由系统决定．默认：profile
  # udp-session-idle-secs: profile           # UDP 会话关闭前的空闲时间，5-3600．默认：profile
  # udp-channel-capacity: profile            # 每个 UDP 会话排队的包数，8-4096．默认：profile
  # fullcone-max-bindings: profile           # 0-65536．0：不缓存．默认：profile
  # dns-max-concurrent: profile              # 同时进行的 DNS 查询数，16-65536．默认：profile
  # probe-concurrency: profile               # 同时进行的测速数，1-256．默认：profile
  # tun-icmp-concurrency: profile            # TUN 中同时处理的 ping 数，4-4096．默认：profile
  # adtp-conn-window-kb: profile             # 连接的接收窗口，64-65536．默认：profile
  # adtp-stream-window-kb: profile           # 流的接收窗口，16-65536．默认：profile
  # adtp-fec-max-window: profile             # 1-64．默认：profile
  # adtp-replay-window: profile              # 包数，64-65536．默认：profile
  # adtp-slab-pool-kb: profile               # 0-65536．0：关闭．默认：profile
```

调整匹配器、缓冲区、缓存、线程和套接字．所有字段均可选．

除 `profile` 和 `route` 外，每个字段的默认值都是 `profile`，表示由所选的 `profile` 决定．各档位的取值见[预设档位对比](#yu-she-dang-wei-dui-bi)．设为具体的值时，该字段不再跟随档位．

**`profile`**: `string`

性能预设档位，决定其他字段的默认值．默认为 `client`．共有 10 个档位：`low-mem`、`low-compute`、`client-lite`、`client`、`client-heavy`、`server-lite`、`server`、`server-heavy`、`max-throughput` 和 `dynamic`．

**`route`**: [`object`](#perf-route)

为路由规则查询哪些信息．默认值与 `profile` 无关．

何时识别连接的协议．默认值与 `profile` 无关．

**`linux`**: [`object`](#perf-linux)

只对 Linux 和 Android 有效的选项．

**`win`**: [`object`](#perf-win)

只对 Windows 有效的选项．

**`ip-matcher`**: `string`

IP CIDR 规则的匹配器．可选值为 `binary-search` 和 `dir24-8`．`dir24-8` 使用 2 MiB 的 `/24` 位图和溢出表．默认为 `profile`．

**`domain-matcher`**: `string`

域名规则的匹配器．可选值为 `compact` 和 `fast`．`fast` 使用 Aho-Corasick 和 `RegexSet`．默认为 `profile`．

**`checksum`**: `string`

RFC 1071 校验和的计算方式．可选值为 `auto`、`scalar` 和 `simd`．`auto` 表示 CPU 支持时使用 `simd`．默认为 `profile`．

**`salamander-xor`**: `string`

Hysteria 2 Salamander 混淆的异或计算方式．可选值为 `auto`、`scalar` 和 `simd`．`auto` 表示 CPU 支持时使用 `simd`．默认为 `profile`．

**`gf256-fec`**: `string`

ADTP GF(2⁸) FEC 的编解码方式．可选值为 `auto`、`scalar` 和 `simd`．`auto` 表示 CPU 支持时使用 `simd`．默认为 `profile`．

**`relay-buffer-kb`**: `integer`

转发时拷贝缓冲区的大小．取值范围为 `4–1024` KiB．默认为 `profile`．

**`tun-tcp-buffer-kb`**: `integer`

TUN 的 `smoltcp` 中单个 TCP 连接的缓冲基数（收发缓冲各为该值的 2 倍，总计 4 倍）．取值范围为 `8–256` KiB．默认为 `profile`．

**`dir24-8-min-ranges`**: `integer`

使用 `dir24-8` 时，构建 2 MiB 查找表所需的最少 IPv4 CIDR 区间数．低于该值时改用二分查找．取值范围为 `1–65536`．默认为 `profile`．

**`route-cache-size`**: `integer`

路由决策缓存的条目上限．取值范围为 `0–65536`，`0` 表示关闭．默认为 `profile`．

**`route-cache-ttl-secs`**: `integer`

路由决策缓存条目的存活时间，单位为秒．取值范围为 `5–3600`．默认为 `profile`．

**`dns-answer-cache-size`**: `integer`

上游 DNS 解析结果缓存的条目上限．取值范围为 `0–65536`，`0` 表示关闭．默认为 `profile`．

**`dns-message-cache-size`**: `integer`

完整 DNS 响应报文缓存的条目上限．取值范围为 `0–65536`，`0` 表示关闭．默认为 `profile`．

**`stats-batch-kb`**: `integer`

每个连接在本地累积多少流量后，刷新到全局计数器．取值范围为 `4–1024` KiB．默认为 `profile`．

**`stats-batch-ops`**: `integer`

每个连接在本地累积多少次读写操作后，将流量统计刷新到全局计数器．取值范围为 `1–512`．默认为 `profile`．

**`stats-max-buckets`**: `integer`

流量统计中域名、应用、连接等维度的桶数上限．取值范围为 `64–65536`．默认为 `profile`．

**`sqlite-cache-kb`**: `integer`

`select.db`、`config.db`、`stat.db` 和 `history.db` 各自的页缓存上限．取值范围为 `64–16384` KiB．默认为 `profile`．

**`dynamic-scaling`**: `boolean`

路由缓存和 DNS 缓存的容量是否随负载变化．启用时，为缓存设置的大小是其上限．默认为 `profile`．

**`dynamic-shrink-idle-secs`**: `integer`

开启动态缩容时，缓存空闲多少秒后开始向最小容量收缩．取值范围为 `15–3600`．默认为 `profile`．

**`dynamic-tick-secs`**: `integer`

动态缩容的后台检查周期，单位为秒．取值范围为 `5–600`．默认为 `profile`．

### Tokio 运行时与调度

以下 5 个字段只在启动时读取，修改后需要重启．

**`worker-threads`**: `integer`

Tokio 多线程运行时的工作线程数．取值范围为 `0–256`，`0` 表示按 CPU 核数决定．默认为 `profile`．

**`max-blocking-threads`**: `integer`

Tokio 阻塞线程池的线程数上限．取值范围为 `1–512`．默认为 `profile`．

**`thread-stack-kb`**: `integer`

Tokio 工作线程的栈大小．取值范围为 `256–16384` KiB．默认为 `profile`．

**`tokio-event-interval`**: `integer`

Tokio 工作线程每执行多少个任务 tick，轮询一次 I/O 与定时器驱动．取值范围为 `1–1024`．默认为 `profile`．

**`tokio-global-queue-interval`**: `integer`

Tokio 工作线程每执行多少个任务 tick，检查一次全局运行队列．取值范围为 `1–1024`．默认为 `profile`．

### 套接字

**`tcp-nodelay`**: `boolean`

是否在入站与出站 TCP 套接字上启用 `TCP_NODELAY`．默认为 `profile`．

**`tcp-listen-backlog`**: `integer`

TCP 监听套接字的 `listen(2)` backlog 队列长度．取值范围为 `16–65535`．默认为 `profile`．

**`tcp-keepalive-secs`**: `integer`

TCP 连接空闲多少秒后开始发送 keepalive 探测．取值范围为 `0–7200`，`0` 表示关闭．默认为 `profile`．

**`tcp-recv-buffer-kb`**: `integer`

TCP 套接字的 `SO_RCVBUF`．取值为 `0` 或 `4–16384` KiB．`0` 表示由内核自动调整．默认为 `profile`．

**`tcp-send-buffer-kb`**: `integer`

TCP 套接字的 `SO_SNDBUF`．取值为 `0` 或 `4–16384` KiB．`0` 表示由内核自动调整．默认为 `profile`．

**`udp-recv-buffer-kb`**: `integer`

UDP 套接字的 `SO_RCVBUF`．取值为 `0` 或 `16–32768` KiB，`0` 表示使用内核默认值．默认为 `profile`．

**`udp-send-buffer-kb`**: `integer`

UDP 套接字的 `SO_SNDBUF`．取值为 `0` 或 `16–32768` KiB，`0` 表示使用内核默认值．默认为 `profile`．

### UDP 会话与 FullCone NAT

**`udp-session-idle-secs`**: `integer`

UDP 会话空闲多少秒后回收．取值范围为 `5–3600`．默认为 `profile`．

**`udp-channel-capacity`**: `integer`

单个 UDP 会话的数据包通道容量．取值范围为 `8–4096`．默认为 `profile`．

**`fullcone-max-bindings`**: `integer`

FullCone NAT 端口绑定缓存的条目上限．取值范围为 `0–65536`，`0` 表示不缓存并立即释放．默认为 `profile`．

### 并发控制

**`dns-max-concurrent`**: `integer`

并发 DNS 查询任务的上限．取值范围为 `16–65536`．默认为 `profile`．

**`probe-concurrency`**: `integer`

出站健康检查与延迟测速的并发上限．取值范围为 `1–256`．默认为 `profile`．

**`tun-icmp-concurrency`**: `integer`

TUN 中并发处理 ICMP echo 的任务上限．取值范围为 `4–4096`．默认为 `profile`．

### ADTP 全局传输默认值

本节字段是所有 ADTP 入站和出站的默认值．节点的 `transport.config.perf` 中有对应字段时，以节点的配置为准．

**`adtp-conn-window-kb`**: `integer`

ADTP 连接级接收流控窗口的大小．取值范围为 `64–65536` KiB．默认为 `profile`．

**`adtp-stream-window-kb`**: `integer`

ADTP 单个流的接收流控窗口大小．取值范围为 `16–65536` KiB，且必须 `<= adtp-conn-window-kb`．默认为 `profile`．

**`adtp-fec-max-window`**: `integer`

ADTP FEC 数据分片窗口的上限．取值范围为 `1–64`．默认为 `profile`．

**`adtp-replay-window`**: `integer`

ADTP 抗重放滑动窗口的大小．取值范围为 `64–65536` 包．默认为 `profile`．

**`adtp-slab-pool-kb`**: `integer`

ADTP slab 缓冲池的内存上限．取值范围为 `0–65536` KiB，`0` 表示禁用．默认为 `profile`．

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

`find-*` 和 `load-*` 字段的可选值相同：

- `on-demand`：仅当连接匹配到需要该信息的规则时查询或加载，包括运行时通过 `SLOT` 添加的规则．此为默认值．已由前面的规则决定的连接不会查询，因此在 Web 面板中不显示进程．
- `always`：`find-*` 对每个连接都查询，例如需要在 Web 面板中查看每个连接的进程．`load-*` 在启动时加载数据．
- `off`：从不查询或加载．

以下规则需要这些信息，在 `AND`、`OR`、`NOT`、`RULE-SET` 和 `SUB-RULE` 中使用时也一样：

| 规则 | 字段 |
| --- | --- |
| `UID`、`FWMARK`（数据包自身带有标记时除外） | `find-socket` |
| `GID` | `find-socket`，不使用 eBPF 时还需要 `find-process` |
| `PROCESS-NAME`、`PROCESS-NAME-REGEX`、`PROCESS-PATH`、`PROCESS-PATH-REGEX` | `find-socket` 和 `find-process` |
| `PROTOCOL`、`LUA` | `find-protocol`，在服务器先发送数据的端口上为 `find-server-first-protocol` |
| 带 `uid` 的 `LUA` | `find-socket` |
| 带 `process` 的 `LUA` | `find-socket` 和 `find-process` |
| `IP-ASN`、`SRC-IP-ASN` | `load-asndata` |
| `DST-GEOIP`、`SRC-GEOIP`，`lan` 除外 | `load-geoip` |
| `GEOSITE` | `load-geosite` |

**`find-socket`**: `string`

向系统内核查询连接对应的本机套接字，得到用户 ID 和套接字的标记，使用 [eBPF](#ebpf-jin-cheng-cha-zhao) 时还能得到组 ID．Windows 的套接字没有这些信息，只能得到所属的进程．查询很快，同时也是查找进程的第一步：设为 `off` 时也无法找到进程，上表中需要它的规则都不会命中．默认为 `on-demand`．

**`find-process`**: `string`

查找套接字所属的进程，得到进程名、路径和组 ID．在 Linux 上不使用 eBPF 时比 `find-socket` 慢得多；在 Windows 上几乎没有额外开销．`global` 和 `direct` 模式不使用规则，因此 `on-demand` 在这两种模式下不会查询．未查询时进程名和路径为空，`PROCESS-*` 规则不会命中．可以在运行时通过 [`PATCH /configs`](/docs/other/webapi/configs/) 修改．默认为 `on-demand`．

开启 [`stats.apps`](/docs/config/stats/) 时，每个连接的流量都要计入对应的应用，因此 `find-socket` 和 `find-process` 都等同于 `always`．

**`find-protocol`**: `string`

何时为 [`PROTOCOL`](/docs/config/route/#xie-yi-shi-bie) 规则和 `LUA` 脚本读取连接的首段数据．默认为 `on-demand`．

- `on-demand`：连接匹配到此类规则时读取．只检查规则中写出的协议，且只检查 TCP 或 UDP 中可能出现的协议．例如 `PROTOCOL,tls/ssh/dtls`：TCP 连接只检查 `tls` 和 `ssh`，UDP 会话只检查 `dtls`．有 `LUA` 规则时检查所有协议．
- `always`：在匹配规则之前读取每个连接，并检查所有协议．如果客户端不发送数据，连接会等待 [`sniffer.timeout`](/docs/config/sniffer/)．
- `off`：从不识别．`PROTOCOL` 规则不会命中，`LUA` 脚本中的 `protocol` 为 `nil`．同时也关闭 `find-server-first-protocol`．

它还决定[嗅探器](/docs/config/sniffer/)何时读取域名：

| `override-dest` | `find-protocol` | 读取域名的时机 |
| --- | --- | --- |
| `true` | 任意 | 匹配规则之前，因为域名会替换连接目标 |
| `false` | `on-demand`、`off` | 连接匹配到需要域名的规则时 |
| `false` | `always` | 匹配规则之前 |

- 数据只读取一次，域名和协议都从中得出，因此连接不会等待两次．
- 如果连接的目标是 [Fake-IP](/docs/config/dns/)，且其域名已经无法查到，则始终在匹配规则之前读取．
- `sniffer.enable: false` 时，无论此项为何值都不会读取．
- `global` 和 `direct` 模式不使用规则，因此 `on-demand` 在这两种模式下不会识别．
- `log-level: debug` 时，协议会写入日志．[连接接口](/docs/other/webapi/connections/)也会返回协议．

**`find-server-first-protocol`**: `string`

与上一项相同，但用于通常由服务器先发送数据的 TCP 端口：`21`、`23`、`25`、`110`、`119`、`143`、`587`、`2525`、`3306` 和 `5900–5909`．在这些端口上，客户端会等服务器先发送，因此识别只会白白等待约 `10` 毫秒．设为 `off` 后，这些连接不再等待，`PROTOCOL` 规则也不会命中它们，但在其他端口上仍然有效．默认为 `on-demand`．

**`load-asndata`**: `string`

何时加载 [ASN 数据库](/docs/config/route/#asn-shu-ju-ku)．默认为 `on-demand`．设为 `always` 时，即使没有规则使用，也会加载已有的数据库，用于在连接和抓包记录中显示目标的 ASN．

**`load-geoip`**: `string`

何时加载规则中用到的国家．默认为 `on-demand`．

**`load-geosite`**: `string`

何时加载规则中用到的分组．默认为 `on-demand`．

所有 `load-*` 字段：

- 只加载规则用到的数据．数据只加载一次，之后保留在内存中，由所有规则共用．
- 设为 `on-demand` 时，第一个需要该数据的连接会等待加载完成，在 PC 上通常约为 `0.1` 秒．缺少文件或分组仍会在启动时报错．如果加载时发现数据损坏，需要该数据的连接会失败．
- 设为 `off` 时，含有此类条件的规则会被整条忽略，运行时也不能添加．在 `RULE-SET` 或 `SUB-RULE` 文件中，只忽略含有此类条件的那一行．
- 不影响 `fake-ip-filter`、`dns-filter` 和 `dns-route`，它们的数据在启动时加载．

**`geoip-load-mode`**: `string`

GeoIP 数据在内存中的保存方式：

- `standard`：使用 MMDB 文件时保存整个文件；使用 `geoip.dat` 时保存各个国家的网段，匹配器由 `ip-matcher` 决定．
- `low-mem`：只保存规则中用到的国家的网段，始终使用 `binary-search`．加载 MMDB 文件需要更长时间．

默认为 `profile`：档位为 `low-mem` 时使用 `low-mem`，否则使用 `standard`．

**`geosite-load-mode`**: `string`

GeoSite 分组中的域名在内存中的保存方式：

- `standard`：保存域名．
- `low-mem`：每个域名只保存 8 字节的哈希值，内存占用约为三分之一．匹配耗时更长，每个连接约增加 `1` 到 `2` 微秒．

默认为 `profile`，规则同上．这两种方式也用于 `dns` 中的规则．

### eBPF 进程查找

在 Linux 上，由 eBPF 程序记录打开 socket 的进程，查找耗时从毫秒级降到微秒级．需要查找时自动加载，calibox 退出后自动移除．需要 Linux 5.15 及以上、BTF、cgroup v2，以及 `CAP_BPF`、`CAP_PERFMON` 和 `CAP_NET_ADMIN`．在有独立 PID 命名空间的容器中不使用．未加载时，以及对加载前已打开的 socket，改为搜索 `/proc`，结果相同．

除非以拥有全部 capability 的 `root` 运行，否则查找其他用户的进程名需要 `CAP_SYS_PTRACE`，不使用 eBPF 时还需要 `CAP_DAC_READ_SEARCH`．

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

这些选项使用 Linux 内核或 glibc 的功能．在 Windows 和 macOS 上可以写，但没有任何效果，因此各台设备可以共用一份配置．

**`tcp-splice`**: `boolean`

转发普通 `DIRECT` TCP、SOCKS5 出站、不带 TLS 的 HTTP 出站和符合条件的 DirTLS 连接时，是否用 `splice(2)` 由内核直接转发，不把数据拷贝到用户态．默认为 `profile`．

**`splice-pipe-kb`**: `integer`

`tcp-splice` 使用的管道缓冲区的大小．取值范围为 `16–1024` KiB．默认为 `profile`．

**`huge-pages`**: `boolean`

是否请求内核用大页（`MADV_HUGEPAGE`）存放 `dir24-8` 等大型查找表．默认为 `profile`．

**`allocator-arenas`**: `integer`

内存分配器的 arena 数上限．只在使用 glibc 时有效，因此对静态 musl 版本和 Android 无效．只在启动时读取．取值范围为 `0–128`，`0` 表示使用分配器的默认值．默认为 `profile`．

**`allocator-trim`**: `boolean`

是否定期用 `malloc_trim` 将未使用的内存归还系统．只在使用 glibc 时有效．默认为 `profile`．

## `perf.win`

```yaml
perf:
  win:
    precise-timer: true
    udp-segmentation: true
    udp-coalescing: false
```

这些选项使用 Windows 的功能．在其他系统上可以写，但没有任何效果．

**`precise-timer`**: `boolean`

[ADTP](/docs/protocols/adtp/) 和 [Hysteria 2](/docs/protocols/hysteria2/) 按速率发送时，是否把定时器精度从 15.6 毫秒提高到 1 毫秒．关闭时，在局域网等延迟很低的线路上可能远远达不到应有的速率；延迟在 10 毫秒以上时影响很小．只在需要时提高，约 1 秒不用后恢复，期间会增加耗电．默认为 `profile`．

**`udp-segmentation`**: `boolean`

`adtp-udp` 是否把多个 UDP 包交给系统一次发送（USO），以减少 CPU 占用．需要 Windows 10 2004 及以上，系统不支持时自动逐个发送．对之后打开的套接字生效．默认为 `profile`．

**`udp-coalescing`**: `boolean`

`adtp-udp` 是否让系统把收到的多个 UDP 包合并后一次交付（URO）．需要 Windows 10 2004 及以上．在部分电脑上，系统合并后不提供包的大小，这一批包会丢失；calibox 发现后会对该套接字关闭此功能．对之后打开的套接字生效．默认为 `profile`．

## 预设档位对比

以下字段在所有档位中取值相同，不列入表格：

- `checksum`、`salamander-xor` 和 `gf256-fec` 为 `auto`．CPU 支持 AVX2/SSE2/NEON 时使用 `simd`，否则使用 `scalar`．
- `dir24-8-min-ranges` 为 `64`．
- `route-cache-ttl-secs` 为 `300`，`dynamic-shrink-idle-secs` 为 `120`，`dynamic-tick-secs` 为 `30`．
- `linux.tcp-splice` 和 `tcp-nodelay` 为 `true`．
- `win.precise-timer` 和 `win.udp-segmentation` 为 `true`．
- `tcp-recv-buffer-kb` 和 `tcp-send-buffer-kb` 为 `0`．

| 字段 | `low-mem` | `low-compute` | `client-lite` | `client`（默认） | `client-heavy` | `server-lite` | `server` | `server-heavy` | `max-throughput` | `dynamic` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ip-matcher` | `binary-search` | `binary-search` | `binary-search` | `binary-search` | `dir24-8` | `binary-search` | `dir24-8` | `dir24-8` | `dir24-8` | `binary-search` |
| `geoip-load-mode`、`geosite-load-mode` | `low-mem` | `standard` | `standard` | `standard` | `standard` | `standard` | `standard` | `standard` | `standard` | `standard` |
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
