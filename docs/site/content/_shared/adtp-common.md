**`cipher`**: `string`

ADTP 层的加密套件．默认为 `none`，以免与上层协议重复加密．`adtp-udp-quic` 不能使用 `none`．

可选值为 `none`、`auto`、`auto-fast`、`chacha20-poly1305`、`aes-128-gcm`、`chacha8-poly1305`、`chacha12-poly1305` 和 `chacha8-lite`．

**`obfs-password`**: `string`

`adtp-udp-obfs` 的加扰口令，长度为 `4–4096` 字节，两端必须一致．使用 `adtp-udp-obfs` 时必填，不能用于其他传输．建议使用随机生成的长口令．它只用来隐藏报文特征，不能代替 `cipher`．

**`mode`**: `string`

丢包恢复方式．可选值为 `fec`（前向纠错）和 `retransmit`（纯重传）．默认为 `fec`．

**`dial`**: `integer`

在残余丢包与吞吐之间调节．默认为 `0`，取值范围为 `-100 ~ 100`．`< 0` 时降低残余丢包，`> 0` 时偏向吞吐．只有 `fec` 模式可以使用非 `0` 值．

**`startup`**: `string`

发送端的启动档位．可选值为 `conservative`、`normal`、`aggressive` 和 `insane`．默认为 `normal`．

该设置只在本地生效，不与对端协商．客户端的设置控制上传，服务端的设置控制下载．使用非 `normal` 档位时，`congestion.algo` 必须为 `auto` 或 `bbr3`，并且 `ml-startup: false`．该限制在 `fec` 和 `retransmit` 模式下都有效．

| 档位 | 初始 `cwnd` | 初始 `pacing` | 每 4B 确认增长（%） | 发送热启动上限 |
| --- | :---: | :---: | :---: | :---: |
| `conservative` | `12 KiB` | `32 MiB/s` | `50%` | `128 KiB` |
| `normal` | `24 KiB` | `64 MiB/s` | `175%` | `512 KiB` |
| `aggressive` | `48 KiB` | `128 MiB/s` | `250%` | `2 MiB` |
| `insane` | `96 KiB` | `256 MiB/s` | `400%` | 传输上限 |

**`startup-overrides`**: `object`

逐项覆盖发送端的启动参数，共 22 项．可选．`congestion.algo` 必须为 `auto` 或 `bbr3`，并且 `ml-startup: false`．

省略的字段沿用 `startup` 档位，未知字段会报错．`warm-cap-kib` 不能小于最终的初始窗口．

以下 5 项在 FEC 和 Retransmit 模式下都可以使用：

- `initial-cwnd-kib`：`6–1024`．
- `initial-pacing-mib-s`：`1–1024`．
- `ack-growth-percent`：`1–800`．
- `warm-cap-kib`：`6–32768`．
- `probe-limit-percent`：`0–400`，`0` 表示关闭限速．

以下 8 项仅用于 `mode: fec`：

- `fec-warm-percent`：`1–100`．
- `fec-reopen-percent`：`100–400`．
- `fec-slow-percent`：`1–100`．
- `fec-slow-delay-us`：`1–15000`．
- `fec-max-rounds`：`1–64`．
- `fec-validation-rounds`：`1–8`．
- `fec-validation-growth-percent`：`0–100`．
- `fec-validation-cap-percent`：`100–200`．

以下 9 项仅用于 `mode: retransmit`：

- `retx-warm-percent`：`1–100`．
- `retx-warm-bdp-percent`：`1–200`．
- `retx-warm-cap-mb-s`：`1–1024`．
- `retx-pacing-gain-percent`：`100–800`．
- `retx-cwnd-gain-percent`：`100–800`．
- `retx-progress-percent`：`101–200`．
- `retx-stall-rounds`：`1–32`．
- `retx-flight-limit-percent`：`0–800`，`0` 表示不额外限制．
- `retx-early-brake`：类型为 `bool`．

**`fec`**: `object`

FEC 参数．可选．仅用于 `fec` 模式．

- `policy`：冗余策略．可选值为 `auto`、`fixed` 和 `off`．默认为 `auto`．
- `max-window`：一个修复包最多覆盖的包数．默认为 `64`，取值范围为 `1–64`，同时受 `perf` 的 `fec-max-window` 限制．
- `fixed-redundancy-bps`：`policy: fixed` 时的冗余率，单位为万分之一．取值范围为 `0–10000`．默认为 `2000`，即 20%．
- `recovery`：`policy` 为 `auto` 时的冗余决策方式．默认为 `analytic`．可选值：
  - `analytic`：发送端有积压时只用重传，其他情况下沿用 `legacy` 的规则．
  - `legacy`：根据 `dial` 和实测丢包率计算冗余．
  - `delay-model`：发送端有积压时只用重传，其他情况下按时延与开销的代价模型计算冗余．
  - `online`：在 `delay-model` 的基础上，运行时自动调整冗余的价格．
  - `neural`：在 `delay-model` 的基础上，用内置的神经网络修正冗余．
- `overhead-price-milli`：代价模型中冗余的价格，单位为千分之一．值越大，冗余越少．默认为 `250`．用于 `delay-model`、`online` 和 `neural`．
- `exogenous-delay-filter`：估计排队时延时，是否排除不随发送速率变化的时延，例如 Wi-Fi 抖动．默认为 `true`．

**`congestion`**: `object`

拥塞控制参数．可选．仅用于 `retransmit` 模式．

- `algo`：拥塞控制算法．可选值为 `auto`、`bbr3`、`copa`、`brutal-guarded` 和 `brutal`．默认为 `auto`．
- `warm-start`：是否用本端的发送历史热启动．默认为 `true`．
- `rx-warm-start`：是否用反向的接收历史提示热启动．默认为 `true`．
- `ml-startup`：是否用 ML 动态选择启动档位．默认为 `false`．仅支持 `auto`/`bbr3`，开启时不能使用 `startup-overrides`．
- `up-bps` 和 `down-bps`：`brutal` 和 `brutal-guarded` 的上下行速率，单位为字节每秒．默认分别为 `13107200` 和 `26214400`，按 1024 进制即 100 和 200 Mbps．
- `guard-delay-ms`：默认为 `45`，取值范围为 `1–5000`．

**`max-rate-bps`**: `integer`

本端发送速率的上限，单位为字节每秒，计入报头、重传和修复包．可选，默认为 `0`，不限制．其他取值范围为 `16384–400000000`．

两种模式都适用，由同一节点的所有连接共用．上限只会压低速率，拥塞控制照常工作．客户端的设置限制上传，服务端的设置限制下载．线路有限速时，设为略低于限速值可以避免排队和丢包．

**`mtu`**: `{ initial, max }`

ADTP 的初始 MTU 与最大 MTU．默认为 `{ initial: 1380, max: 1460 }`．`initial` 至少为 `1200`，`max` 最大为 `9000`．

**`driver-type`**: `string`

用哪种内核驱动构造 Fake-TCP．可选值为 `default` 和 `ebpf`．默认为 `default`，由 calibox 选择，目前即 `ebpf`．仅用于 `adtp-ftcp-driver`．

**`driver-iface` / `ebpf-object`**: `string`

驱动挂载的网卡与 eBPF 对象．可选．仅用于 `adtp-ftcp-driver`．省略网卡时按路由探测，eBPF 对象默认为 `built-in`．

**`tun-name` / `tun-ip`**: `string`

专用 TUN 的网卡名与点对点 CIDR．可选．仅用于 `adtp-ftcp-tun`．省略时自动分配 `100.127.x.1/30`．

**`enable-tfo`**: `boolean`

是否把握手和首包数据放进 `SYN`，使新连接少用一个 RTT．仅用于 `adtp-ftcp-*`，两端都要开启．原理与限制见 [TCP Fast Open](/docs/protocols/adtp/#tcp-fast-open)．默认为 `false`．

**`max-streams`**: `integer`

单个连接的并发流上限．默认为 `256`．

**`max-datagram-size`**: `integer`

数据报的大小上限．默认为 `1200`．

**`keepalive-interval-sec` / `idle-timeout-sec`**: `integer`

保活间隔与空闲超时，单位为秒．默认分别为 `15` 和 `120`．保活间隔的取值范围为 `5–120`，空闲超时不能小于保活间隔．

**`path-cache-capacity` / `path-cache-ttl-secs`**: `integer`

路径画像缓存的容量与 TTL．默认分别为 `256` 和 `1800`，TTL 的单位为秒．容量为 `0` 时关闭缓存．路径画像按对端 IP 缓存，其中 FEC 路径缓存按 TTL 过期．

**`algo-switch-caps`**: `integer`

动态算法协商的能力位掩码．默认为 `7`．

**`supported-versions`**: `整数列表`

允许协商的 ADTP 协议版本号列表．默认为 `[1]`．

**`perf`**: `object`

为该节点单独设置窗口与内存池．可选，省略的项沿用全局 [`perf`](/docs/config/perf/)．

- `profile`：档位．可选值为 `low-memory`、`balanced` 和 `max-throughput`．
- `conn-window`：连接级窗口，单位为字节，至少为 `65536`．三个档位分别为 1、4 和 16 MiB．
- `stream-window`：流级窗口，单位为字节，至少为 `16384`，不能大于 `conn-window`．三个档位分别为 256 KiB、1 MiB 和 4 MiB．
- `fec-max-window`：FEC 窗口上限，取值范围为 `1–64`．三个档位分别为 `16`、`32` 和 `64`．
- `replay-window-packets`：防重放窗口的包数，至少为 `64`．三个档位分别为 `512`、`2048` 和 `4096`．
- `slab-pool-bytes`：内存池大小，单位为字节．三个档位分别为 512 KiB、2 MiB 和 8 MiB．
- `gf256-fec` 和 `checksum`：SIMD 选择．可选值为 `auto`、`scalar` 和 `simd`．
