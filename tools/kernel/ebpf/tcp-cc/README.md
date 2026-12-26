# TCP 拥塞控制 eBPF 模块

以 BPF struct_ops 注册的 TCP 拥塞控制，供 calibox 按条连接选用，也可由任何程序通过 `TCP_CONGESTION` 选择。只修改选中它的套接字，不改全局 sysctl。

四档 BBR 基于 [Google BBRv3](https://github.com/google/bbr/blob/v3/net/ipv4/tcp_bbr.c) 适配。另有 `cb_brutal`，按丢包补偿固定速率，算法同 apernet/tcp-brutal（单连接，不支持速率组）。

| bbr-profile | TCP 名称 | Startup pacing / cwnd 增益 | 增长不足的退出轮数 | 发送历史上限（包） | 仅接收历史上限（包） | 热启动 pacing / BDP 比例 | 最多维持轮数 |
|---|---|---|---:|---:|---:|---|---:|
| conservative | `cb_bbr_cons` | 2.25 / 2 | 2 | 96 | 16 | 75% / 75% | 3 |
| standard（默认） | `cb_bbr` | 2.77 / 2 | 3 | 384 | 32 | 100% / 100% | 4 |
| aggressive | `cb_bbr_aggr` | 3.5 / 2.5 | 4 | 1536 | 64 | 100% / 100% | 6 |
| insane | `cb_bbr_insane` | 5 / 3 | 5 | 无档位上限 | 96 | 125% / 125% | 8 |

冷启动沿用 TCP 初始窗口。pacing 增益作用于速率估计，cwnd 增益作用于 BDP 目标，每次 ACK 最多按新确认包数增加窗口。多连接共享瓶颈建议 conservative，高带宽长 RTT 且对端接收窗口充足时可试 aggressive。insane 有突发、丢包和排队风险。

## BBRv3 适配范围

- Startup 以 25% 带宽增长为门槛。单轮至少 8 次携带丢包的 ACK 且丢包占比超过 2% 也会退出，关闭历史学习仍然生效。
- Drain 后进入 ProbeBW，按 DOWN、CRUISE、REFILL、UP 循环。两个探测周期的峰值估计带宽，每 2–3 秒或按 BDP 对应的轮数（最多 63 轮）发起探测。通常在非探测期丢包时，若丢包率不超过阈值且 srtt 不高于最小 RTT 的 112.5%，跳过该轮短期降速；其余情况用本轮交付样本和原估计的 70% 中较大者限制带宽和在途量，REFILL 解除短期限制。UP 丢包超过 2% 时建立在途量上界，CRUISE 留出 15% 余量。受上界限制时按轮加速扩大探测。
- 持续高丢包时，成功交付速率会低估发送速率。ProbeBW 在平滑 RTT 不超过最小 RTT 的 112.5%、有交付且无有效 ECN 反馈时，按轮更新丢包率（本轮权重 1/4，单轮采样上限 33%）。平滑值达到 10% 后暂停因丢包反复下调带宽和在途量上限，仅在 UP 阶段按成功率的倒数补偿探测速率，增幅低于 50%。超时或上述条件失效时清除估计。
- 最小 RTT 与 BBRv3 一样用两级窗口。短窗口为 5 秒（`min_rtt_win_ms` 的一半），无刷新时尝试 ProbeRTT。空闲后的首个样本会刷新它，突发流量不会一开始就进入 ProbeRTT。长窗口默认 10 秒，过期时取短窗口的结果，不取带排队的样本。ProbeRTT 降至半个 BDP（至少 4 包），保持至少 200 ms 并经过一轮。
- ECN 反馈按轮处理，见下节。
- 通用内核缺少 Google 补丁的逐包丢包快照，使用 TCP 计数器与 ACK 交付样本按轮近似。未移植逐包损失归因。控制状态放在 104 字节的 TCP 私有区内，跨连接只复用历史速率。

## ECN

连接协商了 ECN 时自动启用，否则不受影响。模块只响应标记，不负责协商：Linux 默认 `net.ipv4.tcp_ecn=2` 只接受对端请求，主动连接要用 ECN 需设 `tcp_ecn=1`，或对路由加 `features ecn`。瓶颈队列也要支持标记，如 `fq_codel`、`cake`。

| 反馈类型 | 条件 | Startup | UP 探测 | DOWN / CRUISE |
|---|---|---|---|---|
| AccECN | 6.18+ 且两端协商成功，最小 RTT ≤ 5 ms | 连续 2 轮 CE 占比 ≥ 50% 退出 | CE 占比 ≥ 50% 建立在途量上界并结束 | 在途量按 `33% × alpha` 降低，alpha 为 CE 占比的 1/16 EWMA |
| 经典 ECN（RFC 3168） | 其余已协商的连接 | 首个标记轮退出 | 首个标记轮建立上界并结束 | 每次事件在途量降 15% |

AccECN 一行沿用 BBRv3 的公式和常量。经典接收端会重复 ECE 直到收到 CWR，CE 占比没有意义，因此按每轮一次事件处理，并忽略随后的回显轮（探测结束后忽略两轮）。标记也算作热启动降档的拥塞证据。

与 Google BBRv3 的差异：Google 只在路由标为 `ecn_low` 时启用 ECN，该特性不在主线内核中。未移植 DCTCP 式接收端逐包回显（需要 `TCP_CONG_NEEDS_ECN`）、`ecn_reprobe_gain` 和 PLB。

各档位的默认值不同，上表为 standard。越激进的档位对标记让步越少：

| bbr-profile | `ecn_classic_cut_pct` | `ecn_factor_pct` | `ecn_thresh_pct` |
|---|---:|---:|---:|
| conservative | 20 | 40 | 40 |
| standard | 15 | 33 | 50 |
| aggressive | 10 | 25 | 60 |
| insane | 7 | 20 | 75 |

可用 `ctl.py` 按档位调整，或在 `bbr-overrides` 中按连接覆盖。calibox 的 `ecn: off` 把三项都设为 0，只是不再响应标记，不会取消协商。队列仍会标记而不丢包，容易积压，要停用 ECN 应设 `tcp_ecn=0`。

## 要求

- Linux 5.15 以上（arm64 需 6.0 以上，更早的内核没有 arm64 struct_ops 支持），带 `/sys/kernel/btf/vmlinux`，root。
- `bpftool` 7.4 以上（libbpf 1.4），`clang`。旧发行版自带的版本不够，可换用新版静态构建。调参需要 `python3`。
- 加载器按内核 BTF 自动选择对象，任一内核的 `vmlinux.h` 都能构建全部对象。

| 对象 | 内核 | 接口 |
|---|---|---|
| `cc.bpf.o` | 有 `cwnd_event_tx_start` 的 7.x | 四参数 `cong_control` |
| `cc-legacy.bpf.o` | 6.10–7.2 | 四参数 `cong_control`，`cwnd_event` |
| `cc-v60.bpf.o` | 6.0–6.9 | 两参数 `cong_control`，不写 `app_limited` |
| `cc-v515.bpf.o` | 5.15–5.19 | `cong_avoid` + `in_ack_event`，见下 |

### 5.15–5.19 的限制

这些内核不允许 BPF 写 `sk_pacing_rate`。模块不注册 `cong_control`，由内核按 cwnd 计算 pacing，再用 `SO_MAX_PACING_RATE` 压到模型速率。交付样本取自 `tcp_sock`，每轮以轮初在途包全部交付或丢失为界。

- pacing 上限为 `1.2`–`2 × cwnd / srtt`，且单连接不超过约 34 Gbps。
- `getsockopt(SO_MAX_PACING_RATE)` 会读到模型速率。应用自己设置的上限仍然遵守，但设为与模型当前值恰好相同的数会被忽略。
- 连接中途切换到其他拥塞控制后，最后一次的限速会留在套接字上，需要应用重设 `SO_MAX_PACING_RATE`。
- 未 root 的 Android 无法加载，calibox 会回退到内核实现或系统默认。

## 自动加载

四个内核版本的对象和参数钩子都内置于 calibox-core（`crates/tcp-cc`）。配置中有节点使用 eBPF 拥塞控制时，calibox 在启动或重载时加载，不需要 `bpftool`。固定路径与 `load.sh` 相同，`unload.sh` 和 `ctl.py` 可以直接使用。

- 固定目录中的 `version_*` 标记内置对象的版本，版本不同时自动替换。没有该标记的视为手动加载，保持不变。
- 卸载后，calibox 下次启动或重载时会重新加载。不需要时在配置中使用 `prefer: kernel`。
- 加载失败只产生警告 `tcp_cc.not_loaded`，连接回退到内核实现。

修改 `cc.bpf.c`、`hook.bpf.c` 或头文件后，运行 `make -C tools/kernel/ebpf/tcp-cc embed` 更新内置对象，并一起提交。

## 手动构建与加载

用于调整 `CAPACITY`、`BRUTAL_NAME`，或在不运行 calibox 的机器上使用。

```sh
make -C tools/kernel/ebpf/tcp-cc                     # CAPACITY=256 调整历史条目数，默认 128，须与已固定的 cbcc_peak 一致
sudo tools/kernel/ebpf/tcp-cc/load.sh [CGROUP]       # 默认根 cgroup
sudo tools/kernel/ebpf/tcp-cc/unload.sh [CGROUP]     # 加 --purge 同时清空历史
cat /proc/sys/net/ipv4/tcp_available_congestion_control
```

`load.sh` 把五个拥塞控制注册并固定在 `/sys/fs/bpf/calibox-tcp-cc/`，并把参数钩子挂到指定 cgroup。CGROUP 可以是服务的 cgroup（如 `/sys/fs/cgroup/system.slice/calibox.service`），也可以是根 cgroup，后者也让其他程序能设置 `cb_brutal` 的速率。卸载时传同一个 CGROUP。历史表和套接字表固定在 `/sys/fs/bpf/cbcc_peak` 和 `/sys/fs/bpf/cbcc_sock`，重新加载会沿用，重启后清空。

## calibox 配置

DirTLS 两端分别在 `transport.config.tcp-congestion` 中配置，互不依赖。Shadowsocks 入站与出站（`tcp`、`tcp-plug-obfs`、`ws-plug-v2ray`，含 UoT）以及 `direct` / `direct-lab` 出站在节点顶层的 `tcp-congestion` 中配置，字段相同，省略时保留系统默认。直连目标 IP 多，会占用共用的热启动历史表，可设 `warm-start: false` 或调大 `CAPACITY`。

```yaml
tcp-congestion:
  algorithm: bbr            # bbr（DirTLS 默认）| brutal | system
  prefer: ebpf              # ebpf（默认）| kernel，失败换另一个
  bbr-profile: standard     # standard | conservative | aggressive | insane
  warm-start: true
  ecn: auto                 # auto（默认，按档位响应标记）| off（忽略标记）
  # 可选：按连接覆盖单项参数，省略字段沿用所选档位默认值
  bbr-overrides:
    warm-cwnd-cap: 768
    warm-rounds: 1
    ecn-classic-cut-pct: 15
    ecn-factor-pct: 33
    ecn-thresh-pct: 50
# 或
tcp-congestion:
  algorithm: brutal
  brutal-rate: 100 Mbps
  brutal-cwnd-gain: 2.0
  prefer: kernel            # 优先 tcp-brutal 内核模块
```

候选顺序：

| algorithm | prefer: ebpf | prefer: kernel |
|---|---|---|
| bbr | `cb_bbr*` → `bbr` | `bbr` → `cb_bbr*` |
| brutal | `cb_brutal` → `brutal` | `brutal` → `cb_brutal` |

内核 `bbr` 不区分档位，也没有热启动。`bbr-overrides` 仅在 `algorithm: bbr` 的 eBPF 实现（`cb_bbr*`）上生效，只覆盖对应连接的快照，不修改共享档位；内核 BBR 或系统回退、以及旧版钩子拒绝扩展参数时会告警并回退。`cb_brutal` 需要钩子传入速率，钩子未挂载时跳过。都不可用时保持系统默认，每种结果只记一次 debug 日志。

## 参数传递

钩子 `hook.bpf.c` 处理两个 TCP 层 setsockopt。

- `CBCC_OPT`（0x4342）：`struct cbcc_opt`（32 字节），含节点作用域、网络标识、Brutal 速率与增益、热启动开关，见 `cbcc.h`。calibox 在设置 `TCP_CONGESTION` 之前发出，init 即可读到。带 `bbr-overrides` 时发送 136 字节的 `struct cbcc_opt_v2`（`cbcc_opt` + `cbcc_override { profile, mask, values }`），按位掩码写入逐连接固定的 `BPF_MAP_TYPE_SK_STORAGE`（`cbcc_tune`，`unload.sh --purge` 会一并删除 `/sys/fs/bpf/cbcc_tune`），在 `TCP_CONGESTION` 初始化时与所选档位合并为该套接字快照，之后不受 `ctl.py set` 影响，也不改动共享档位表。重新发送 32 字节 `cbcc_opt` 会清除该套接字待生效的覆盖项。
- `TCP_BRUTAL_PARAMS`（23301）：tcp-brutal 的 `{u64 rate; u32 cwnd_gain}`，也接受 v2 的 20 字节结构但要求 `group_id` 为 0。只在套接字正在使用 `cb_brutal` 时消费，否则透传，内核 tcp-brutal 模块照常工作。

编译时 `make BRUTAL_NAME=brutal` 可让 `cb_brutal` 以 `brutal` 名义注册，sing-box、mihomo 的 TCP Brutal 不装内核模块也能用。此时不要同时加载 tcp-brutal 模块。

## 热启动

- 按（节点作用域、网络标识、对端 IP）记录峰值，节点作用域由入站或出站的节点名得出，网络标识由启动时的网络状态与之后的变化次数得出，网络不变时重启或重载仍能沿用。默认最多 128 条，按 LRU 淘汰，不设过期。
- srtt 在 2–500 ms 时，以发送峰值为 P。仅有接收历史时取接收峰值的 1/4。P 受套接字最大 pacing 限制。起始 pacing 和窗口分别按 P × `warm_pacing_pct` / 100 和 P × srtt × `warm_bdp_pct` / 100 / MSS 推算，只提高初值。两项百分比独立。发送上限 `warm_cwnd_cap=0` 仍遵守 TCP 的 cwnd clamp，接收历史单独限幅。同一路径每两个 RTT 只允许一条连接试发。
- 丢包、超时、排队（srtt 超过最小 RTT 的 125% 加 2 ms）、Startup 结束或经过 `warm_rounds` 轮后，pacing 交回模型。
- 每轮开始时用 BBR 最大带宽估计只升不降地更新发送峰值。连接关闭时用接收自动调优的估计更新接收峰值。
- 降档：用历史目标试发后，Startup 在目标的 `downgrade_pct`（75%）以下结束，并伴随丢包或排队，才把峰值改为实测平台值。短连接、低需求不会降低峰值。

## 运行时调参

```sh
sudo tools/kernel/ebpf/tcp-cc/ctl.py show aggressive
sudo tools/kernel/ebpf/tcp-cc/ctl.py set aggressive startup_pacing_gain=3.2 warm_cwnd_cap=1024
```

增益类字段按倍数填写。热启动参数在连接初始化时读取，模型参数在后续计算时读取，卸载后恢复编译默认值；带 `bbr-overrides` 的连接在初始化时已固化快照，不受后续 `ctl.py set` 影响。字段含义见 `cbcc.h` 的 `struct cbcc_profile`。

## 验证

运行 `make -C tools/kernel/ebpf/tcp-cc test` 编译四个对象，并执行无需 root 的状态机、热启动、ECN 测试和单瓶颈闭环仿真。仿真覆盖新版 `cong_control`、Android 模块共用的双参数入口和 5.15 eBPF 兼容路径，包含 60 ms RTT、25% 随机丢包的恢复回归。隔离 Linux VM 的 netem 结果见 [调试日志](../../../../docs/debug-log.md)。

x86-64 隔离 VM（主线 5.15、5.19、6.1、6.6、6.12，100 Mbit/s、20 ms 瓶颈，每项单次 3–6 秒）中，`load.sh` 均选中对应对象，加载、传输和卸载正常：

| 场景 | 五个内核的结果 |
|---|---|
| 无丢包 `cb_bbr` | 95.6–95.7 Mbit/s |
| 1% 随机丢包 `cb_bbr`（对照 `cubic` 8–12） | 63–90 Mbit/s，单次波动大 |
| `SO_MAX_PACING_RATE` 20 Mbit/s | 19.8–20.0 Mbit/s |
| `cb_brutal` 40 Mbit/s，无丢包 / 1% 丢包 | 40.0 / 40.0–40.4 Mbit/s |
| `fq_codel`，不协商 ECN | 84–87 Mbit/s，重传 124–191 |
| `fq_codel`，经典 ECN | 89–91 Mbit/s，重传 0 |

上表在按档位区分 ECN 参数之前测得，standard 的参数未变。之后修复了 5.15 版冷启动时多计一轮的问题（conservative 会提前退出 Startup，只有约 30–36 Mbit/s），清空历史后四次冷启动均为 90–92 Mbit/s，与 6.12 一致。`ecn: off` 时 `fq_codel` 下 RTT 由约 23 ms 升至 41–44 ms，吞吐没有提高。

7.3 用 CachyOS 7.3.9 和主线 7.3.10 在 VM 中实测：无丢包 95.5 Mbit/s，1% 丢包 55–87 Mbit/s（`cubic` 8–9），经典 ECN 下 standard 88–89 Mbit/s 且无重传，限速和 Brutal 与上表一致。1 ms 路径上 AccECN 协商成功，四档均约 95 Mbit/s 且无重传。`ctl.py` 在 5.15、6.1、6.12 和两个 7.3 内核上验证过修改会影响流量。此前 7.x 上加载器找不到参数表（映射名为 `cc.data`），`ctl.py` 不可用，现已修复。arm64 未测。未在公网测试。升级时先用旧版 unload.sh 卸载并保留历史，再加载新版。调参表已扩至四档，`lt_bw` 替换为 `loss_thresh_pct`，需配套更新 ctl.py。

改用两级最小 RTT 窗口后，在 5.15、5.19、6.1、6.6、6.12、7.3.10 的 VM 中用内置加载器从旧版替换到新版并复测。每 6.5 秒发送 1 秒的 `cb_bbr` 连接，旧版 18 次突发（不计首次）中有 11 次窗口减半，约 84–86 Mbit/s；新版没有出现，约 95 Mbit/s。持续传输 12 秒为 92.1–92.6 Mbit/s，Brutal 与限速不变。
