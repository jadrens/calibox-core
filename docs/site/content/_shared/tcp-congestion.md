```yaml typical
tcp-congestion:
  algorithm: bbr
  bbr-profile: standard   # 更激进可用 aggressive
```

```yaml full
tcp-congestion:
  <!-- quote: yaml-tcp-congestion -->
```

使用固定速率：

```yaml
tcp-congestion:
  algorithm: brutal
  prefer: ebpf
  brutal-rate: 100 Mbps
  brutal-cwnd-gain: 2.0
```

只对当前 TCP 连接的套接字生效，不修改全局 `sysctl`．

拥塞控制只影响本机发出的数据，每段连接在发送端配置：

| 发送方向 | 配置位置 |
| --- | --- |
| 客户端 → 代理服务器 | 客户端的 VLESS 或 Shadowsocks 出站 |
| 代理服务器 → 客户端 | 服务器的 VLESS 或 Shadowsocks 入站 |
| 中转 → 下一跳 | 中转的 VLESS 或 Shadowsocks 出站 |
| 代理服务器 → 目标网站 | 服务器的 [Direct 出站](/docs/config/outbounds/direct/#tcp-congestion) |

目标网站 → 代理服务器方向由目标网站决定，本机无法控制．

eBPF 模块内置于 calibox．配置中有节点使用它时，calibox 在启动或重载时自动加载．退出后模块仍保持加载，网络不变时，重启不会丢失学到的带宽．更新 calibox 后会替换为新版本，已有连接继续使用原来的版本．

加载需要 root 和 Linux 5.15 及以上（arm64 需 6.0 及以上）．在 systemd 中限制了 `CapabilityBoundingSet` 时，需要包含 `CAP_BPF`、`CAP_PERFMON` 和 `CAP_NET_ADMIN`．无法加载时，连接按 `prefer` 中说明的顺序回退，原因见 [`GET /warnings`](/docs/other/webapi/system/#get-warnings)．用 `tools/kernel/ebpf/tcp-cc/load.sh` 手动加载的模块不会被替换．卸载方法和运行参数见 `tools/kernel/ebpf/tcp-cc/README.md`．

Linux eBPF 和 Android `tcp_cbcc.ko` 的四档 BBR 共用丢包恢复逻辑．当丢包持续、平滑 RTT 接近最小 RTT 且没有有效 ECN 反馈时，发送端会暂缓下调窗口上限，并在探测带宽时适度提高发送速率．排队延迟升高或收到拥塞标记后，恢复常规退让．

连接协商了 ECN 时，`cb_bbr*` 会响应拥塞标记．Linux 默认不为主动连接请求 ECN，需要时设置 `net.ipv4.tcp_ecn=1`．

Android 上只选用内核已注册的算法．GKI 内核通常不带 BBR，需要 root 后自行加载内核模块．`tools/kernel/module/tcp-cc` 为 6.0 以前的 arm64 内核提供 `cb_bbr*` 和 `cb_brutal`，支持本页全部字段．编译 calibox 时可以内置这个模块，方法见 `tools/kernel/module/tcp-cc/README.md`．内置后，配置中有节点使用它、有 root 且内核版本完全一致时自动加载．如果加载后手机异常重启，就不再自动加载．未加载时保留系统默认，加载后新建的连接即可使用，无需重启 calibox．

Windows 上由驱动 `tcp-cc-win.sys` 实现 `cb_bbr*` 和 `cb_brutal`，支持本页全部字段，`prefer` 不起作用．只在需要时使用：

- 把 `tcp-cc-win.sys` 放在 `calibox-core.exe` 所在的目录，并以管理员身份运行．驱动自动加载，calibox 退出时停止，因此学到的带宽不会保留到下次启动．没有它时按 [`config.on-unprivileged.tcp-cc`](/docs/config/config/#config-on-unprivileged) 处理．
- 只用于出站，不支持入站．最多同时处理 128 个连接，其余连接使用系统默认算法．连接空闲 2 分钟后也改用系统默认算法．
- 驱动逐个处理报文，适合有丢包的线路，在很快的网络上会降低速度．虚拟机测试中，延迟 20 ms、丢包 1% 时上传从约 30 Mbit/s 提高到 130 至 190 Mbit/s，没有丢包的本地网络则从约 1600 Mbit/s 降到 250 至 430 Mbit/s．
- 它没有微软签名，只能在测试模式下加载，因此不在发布包中．加载前同样[核对哈希](/docs/protocols/adtp/#windows-qu-dong)．编译方法见 `tools/kernel/windows/README.md`．

**`algorithm`**: `string`

拥塞控制算法．可选值为 `bbr`、`brutal` 和 `system`．默认为 `bbr`．`brutal` 以固定速率发送．`system` 表示不覆盖系统设置，此时只能同时填写 `prefer`．

**`prefer`**: `string`

优先使用的实现．可选值为 `ebpf` 和 `kernel`．默认为 `ebpf`．首选实现不可用时尝试另一种，两者都不可用时保留系统默认．

| `algorithm` | `prefer: ebpf` | `prefer: kernel` |
| --- | :---: | :---: |
| `bbr` | `cb_bbr*` → `bbr` | `bbr` → `cb_bbr*` |
| `brutal` | `cb_brutal` → `brutal` | `brutal` → `cb_brutal` |

**`bbr-profile`**: `string`

BBR 档位．可选值为 `conservative`、`standard`、`aggressive` 和 `insane`．默认为 `standard`．仅当 `algorithm: bbr` 时有效．内核自带的 `bbr` 不区分档位．

| 档位 | TCP 名称 | Startup pacing / cwnd | 退出轮数 | 发送历史上限（包） | 仅接收历史上限（包） | 热启动 pacing / BDP | 最多维持轮数 |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `conservative` | `cb_bbr_cons` | `2.25 / 2` | `2` | `96` | `16` | `75% / 75%` | `3` |
| `standard` | `cb_bbr` | `2.77 / 2` | `3` | `384` | `32` | `100% / 100%` | `4` |
| `aggressive` | `cb_bbr_aggr` | `3.5 / 2.5` | `4` | `1536` | `64` | `100% / 100%` | `6` |
| `insane` | `cb_bbr_insane` | `5 / 3` | `5` | 无档位上限 | `96` | `125% / 125%` | `8` |

**`warm-start`**: `boolean`

是否根据学习到的历史峰值热启动．默认为 `true`．仅当使用 `algorithm: bbr` 和 eBPF 实现时有效．历史峰值按节点名、网络和对端 IP 分别记录．

**`ecn`**: `string`

eBPF BBR 如何响应 ECN 拥塞标记．可选值为 `auto` 和 `off`．默认为 `auto`，按所选档位响应．`off` 忽略标记，不能与 `bbr-overrides` 中的 `ecn-*` 同时使用．仅当 `algorithm: bbr` 时可用．

此选项不控制 ECN 协商．要停用 ECN，应设置 `net.ipv4.tcp_ecn=0`．只设 `ecn: off` 时，路由器仍以标记代替丢包，容易造成排队．

| 档位 | `ecn-classic-cut-pct` | `ecn-factor-pct` | `ecn-thresh-pct` |
| --- | :---: | :---: | :---: |
| `conservative` | `20` | `40` | `40` |
| `standard` | `15` | `33` | `50` |
| `aggressive` | `10` | `25` | `60` |
| `insane` | `7` | `20` | `75` |

**`brutal-rate`**: `string` | `integer`

目标发送速率．使用 `algorithm: brutal` 时必填，其他算法不可用．取值范围为 `500 Kbps ~ 1 Tbps`．纯整数的单位为字节每秒．

**`brutal-cwnd-gain`**: `number`

Brutal 的窗口增益．默认为 `2.0`，取值范围为 `0.5–8.0`．仅当 `algorithm: brutal` 时可用．

**`bbr-overrides`**: `object`

逐项覆盖 BBR 档位中的参数．可选．仅当使用 `algorithm: bbr` 和 eBPF 实现时有效．

- 省略的字段沿用所选的 `bbr-profile`，显式填写的 `0` 会生效．出现未知或重复字段时报错．
- 参数以快照形式保存在每个套接字上．它不修改共享的档位表，也不受之后的 `ctl.py set` 影响．
- 倍率字段的上限为 `16`，按 `1/256` 舍入．除 `extra-acked-gain` 外，舍入结果必须 `> 0`．

| 分类 | 字段 | 约束 / 说明 |
| --- | --- | --- |
| 增益倍率（8 项） | `startup-pacing-gain`, `startup-cwnd-gain`, `drain-gain`, `cwnd-gain`, `probe-up-gain`, `probe-down-gain`, `full-bw-thresh` | `0 < gain <= 16`（1/256 舍入后 `> 0`） |
| 增益倍率 | `extra-acked-gain` | `0 <= gain <= 16`（允许舍入为 `0`） |
| 模型阈值（6 项） | `full-bw-cnt` | `1–255`（连续无显著增长轮数） |
| | `startup-loss-pct`, `loss-thresh-pct` | `0–100`（丢包百分比阈值） |
| | `min-rtt-win-ms` | `1–3600000`（最小 RTT 过滤窗口 ms） |
| | `probe-rtt-ms` | `0–60000`（ProbeRTT 维持时长 ms） |
| | `cwnd-min-target` | `1–65535`（最小拥塞窗口包数） |
| 热启动（6 项） | `warm-cwnd-cap` | `0–4294967295`（发送历史上限包数，`0` 取消档位上限） |
| | `warm-rx-cwnd-cap` | `0–4294967295`（仅接收历史上限包数，`0` 禁止放大） |
| | `warm-pacing-pct`, `warm-bdp-pct` | `0–1000`（热启动 pacing / BDP 百分比） |
| | `warm-rounds` | `0–255`（热启动最大维持轮数） |
| | `downgrade-pct` | `0–100`（历史峰值降档百分比阈值） |
| ECN（3 项） | `ecn-classic-cut-pct` | `0–90`（经典 ECN 每次拥塞事件的在途量降幅，`0` 关闭） |
| | `ecn-factor-pct` | `0–100`（AccECN 且最小 RTT ≤ 5 ms 时的降幅系数，`0` 关闭） |
| | `ecn-thresh-pct` | `0–100`（AccECN 标记占比达到该值时结束探测，`0` 关闭） |
