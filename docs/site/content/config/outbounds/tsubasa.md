---
title: Tsubasa 出站
sidebar_label: Tsubasa
sidebar_position: 15.082
description: Tsubasa v2 客户端，支持 UDP、Linux/Windows FakeTCP、自适应切换与 QUIC / TLS 1.3 伪装．
tag: outbounds
---

# Tsubasa 出站

```yaml typical
outbounds:
  - name: upstream-tsubasa
    type: tsubasa
    server: edge.example.org
    port: 443
    password: '<password>'
    transport: auto
    look: quic
    look-name: cover.example.org
```

```yaml full
outbounds:
  - name: upstream-tsubasa                      # 名称，不能重复．必填
    type: tsubasa                               # 必填（需启用 --features tsubasa 编译）
    server: edge.example.org                    # 域名或 IP．必填
    port: 443                                   # 1-65535．必填
    # servers: ['edge2.example.org:443']        # 备用服务器地址列表（host:port）
    password: '<password>'                      # 共享口令．没有 user 时必填
    # user: alice                               # 代替 password，引用顶层 users
    # transport: udp                            # udp | faketcp | auto（faketcp 仅限 Linux 与 Windows x86_64）．默认：udp
    # allow-udp: true                           # 转发 UDP．默认：true
    # pq: true                                  # ML-KEM-768 后量子密钥升级．默认：true
    # obfs: false                               # 外层 AES-256-CTR 混淆．默认：false
    # obfs-prefix: auto                         # auto | none | tls．默认：auto
    # autotune: 0                               # UDP 混淆头自动择优周期秒数（0 关闭）
    # look: none                                # none | quic | tls．默认：none
    # look-name: cover.example.org              # 伪装握手的 SNI 域名，可用逗号写多个．默认：由内核挑选网站
    # hello: browser                            # 首次握手即发送双密钥浏览器 ClientHello（服务端需 >= 313）
    # paths: 1                                  # 多路径并发套接字数（1..=16）．默认：1
    # hop: 0                                    # 无损会话轮换周期秒数（0 关闭）
    # calibrate: false                          # 握手后探测路径丢包窗口．默认：false
    # pmtu: false                               # 校准时同时探测路径 MTU．默认：false
    # mtu: 1320                                 # 外层载荷上限字节数．默认：1320
    # window: 'none'                            # none | auto | lo-hi
    # policy: auto                              # auto | pad-up | split | pad-only．默认：auto
    # tail-repair: true                         # 条带尾部前向冗余修复．默认：true
    # stream-window: 8388608                    # 单流接收窗口字节数（0 表示从 conn-window 的四分之一开始，读得快时增到一半）
    # conn-window: 33554432                     # 连接总接收窗口字节数（0 使用默认 32 MiB）
    # send-buffer: 8388608                      # 一个连接内所有流共用的发送缓冲字节数（0 使用默认 8 MiB）
    # max-streams: 1024                         # 最大并发流数（0 使用默认 1024）
    # max-rate: '500Mbps'                       # 流发送速率上限
    # idle-timeout: 120                         # 空闲超时秒数．默认：120
    # keepalive: 20                             # 保活间隔秒数（0 关闭；默认：普通 20、quic 27、tls 45）
    # report-interval: 0                        # 统计日志输出间隔秒数（0 关闭）
    # via: 'relay.example.org:15443'            # 前置中继链节点地址（须与 via-password 同时配置）
    # via-password: '<carry-password>'          # 前置中继链共享口令
    # interface-name: eth0                      # 绑定出站物理网卡，避免被本机 TUN 捕获
    # bind-address: '192.0.2.10'                # 绑定出站源 IP
    # routing-mark: 255                         # 出站 SO_MARK 路由标记
    # ext:                                      # 超出 Tsubasa 协议的参数．默认：无
    #   send-earlydata: false                   # 重连时随首包发送数据．默认：false
```

Tsubasa v2 出站（实验特性，只有文件名带 `-noncommercial` 的安装包，或启用 `--features tsubasa` 编译的程序才支持，不可商用）．基于无单包重传的 GF(256) 条带流协议，不支持 `dialer-proxy`．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `tsubasa`．

**`server` / `port` / `servers`**: `string` / `integer` / `字符串列表`

主服务器域名或 IP、端口（`1–65535`）以及可选的备用 `host:port` 列表．服务端通过 `FIELD_PORTS` 下发多端口后，客户端会自动在低丢包端口间择优．

**`password`**: `string`

预共享口令（经 Argon2id 派生会话密钥）．必填，不能为空，也可以改用 `user`．

**`user`**: `string` | `object`

引用顶层 [`users`](/docs/config/users/) 中的用户，使用其 `password`．可选，不能与 `password` 同时使用．

**`transport`**: `string`

外层传输载体，可选值为 `udp`、`faketcp` 和 `auto`，默认为 `udp`．

- `udp`：使用 UDP 数据报，自动设置不分片标记（Don't-Fragment）并根据路由 MTU 收缩包长．
- `faketcp`：使用用户态 FakeTCP 状态机封装数据报．支持 Linux（`SOCK_RAW` + `CAP_NET_RAW`）与 Windows x86_64（需管理员权限及通过 SHA-256 哈希校验的 `WinDivert.dll` / `WinDivert64.sys`）．在其他平台上配置会在校验阶段直接报错．
- `auto`：默认走 UDP（UDP 可用时不开启原始套接字、不加载 WinDivert）；当 UDP 不可达、持续丢包或吞吐受限时，自动建立 FakeTCP 辅路径做 4 周期对比试验并在更优载波上承载流量，UDP 恢复后可自动切回．无特权运行时自动固定为 `udp` 并记录告警．

**`interface-name` / `bind-address` / `routing-mark`**: `string` / `string | 字符串列表` / `integer`

出站绑定网卡、源地址与路由标记．UDP 与 FakeTCP（含 Linux 原始套接字和 Windows WinDivert 出站网卡索引）均严格遵循这些绑定选项，防止流量被本机 TUN 虚拟网卡回环捕获．

**`allow-udp`**: `boolean`

是否支持转发内层 UDP．默认为 `true`．

**`pq`**: `boolean`

是否启用 ML-KEM-768 后量子密钥升级．默认为 `true`．

**`obfs` / `obfs-prefix` / `autotune`**: `boolean` / `string` / `integer`

外层 AES-256-CTR 混淆开关、5 字节前缀模式（`auto`、`none`、`tls`，默认 `auto`）与 UDP 前缀自动择优间隔秒数．不能与 `look: quic` 或 `look: tls` 同时开启．

**`look` / `look-name` / `hello`**: `string` / `string` / `string`

外层浏览器握手伪装：

- `look: quic`：UDP 下模拟 Chrome QUIC Initial / Handshake 握手（含多区间 ACK、完成后确认包与 ShortHeader 清零 spin bit）；在 FakeTCP 路径上自动采用浏览器 TLS 1.3 握手与 ApplicationData 记录封装．
- `look: tls`：浏览器 TLS 1.3 握手与记录层伪装，只能用于 `transport: faketcp`（当无特权策略退回 `udp` 时会自动改写为 `look: quic` 并记录告警）．`transport: auto` 请使用 `look: quic`．
- `look-name`：ClientHello 中的 SNI 域名．可用逗号写多个（如 `a.example.com,b.example.com`）．省略时由内核从内置的常见网站中挑选，同一密码与服务器总是先选同一个；某个域名疑似被网络封锁时会暂时换用下一个．若服务端设置了 `http-target`，这里应填证书覆盖的域名．
- `look: quic` 时握手和连接开头的数据包不超过 1250 字节，与浏览器的 QUIC 连接一致．
- `hello: browser`：可选．首次连接即发送两份独立 X25519 公钥的浏览器原生 ClientHello（默认首次连接采用兼容上游 310/312 的单密钥探测，确认服务端支持 `CAP_TWO_KEYS` 后自动记忆并切换为双密钥）．

**`paths` / `hop`**: `integer` / `integer`

单会话并发路径数（`1..=16`，默认 `1`）与无损会话轮换间隔秒数（默认关闭，开启后按 `hop ± hop/3` 抖动新建会话并平滑迁移已打开的流）．

有流打开而服务器在 UDP 上持续无应答时（端口映射失效、网络切断该连接等），内核会在约 2 秒后自动换用新会话和新源端口，已打开的流继续传输，无需设置 `hop`．

**`calibrate` / `pmtu` / `mtu` / `window` / `policy`**: `boolean` / `boolean` / `integer` / `string` / `string`

连接建立后的路径尺寸窗口探测开关、PMTU 探测开关、最大外层包长（默认 `1320`，IPv6 自动减 20 字节，FakeTCP 自动减 12 字节）、丢包窗口（`'none'`、`'auto'` 或 `'lo-hi'`）与填充切分策略（`auto`、`pad-up`、`split`、`pad-only`）．

**`tail-repair` / `stream-window` / `conn-window` / `send-buffer` / `max-streams` / `max-rate`**: `boolean` / `integer` / `string`

条带尾部冗余开关、窗口与缓冲区大小、并发流上限及发送速率上限（语法同 [Tsubasa 入站](/docs/config/inbounds/tsubasa/)）．

**`idle-timeout` / `keepalive` / `report-interval`**: `integer`

空闲超时秒数（默认 `120`）、保活间隔秒数（`0` 为关闭；省略时普通模式 `20` 秒、`look: quic` `27` 秒、`look: tls` `45` 秒）以及统计日志间隔秒数．

**`via` / `via-password`**: `string`

前置 Tsubasa 中继节点的 `host:port` 与中继口令，对应服务端的 `carry-listen` 和 `carry-password`．

**`ext`**: [`object`](#ext)

超出 Tsubasa 协议的参数．可选．

## `ext`

```yaml
ext:
  send-earlydata: false                   # 重连时随首包发送数据．默认：false
```

超出 Tsubasa 协议的参数，官方 Tsubasa 不支持．两端都要开启，只有一端开启时按普通 Tsubasa 工作．

**`send-earlydata`**: `boolean`

重新连接时是否跳过握手，直接随首包发送数据．默认为 `false`．第一次连接仍是普通握手．之后断线重连时，`transport: udp` 约一次往返即可收到首次响应，`faketcp` 还需要先完成 TCP 握手．

服务端不认识凭据时（例如重启之后），客户端自动改为普通握手并重发数据，不会丢失或重复，只是这一次会更慢．

以下情况仍使用普通握手：通过 `via` 中继，以及 FakeTCP 上的 `look: quic` 或 `look: tls`，因为 TLS 连接必须以 `ClientHello` 开头．

在 `look: quic` 下，这样的连接不含 QUIC 握手，看起来像是一条已有的 QUIC 连接更换了端口．
