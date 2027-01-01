---
title: Tsubasa 入站
sidebar_label: Tsubasa
sidebar_position: 14.082
description: Tsubasa v2 监听端，支持 UDP、Linux FakeTCP 与浏览器 QUIC / TLS 1.3 伪装．
tag: inbounds
---

# Tsubasa 入站

```yaml typical
inbounds:
  - name: local-tsubasa
    type: tsubasa
    listen: '0.0.0.0:443'
    password: '<password>'
    transport: auto
    look: quic
    look-site: 'cover.example.org:443'
```

```yaml full
inbounds:
  - name: local-tsubasa                         # 名称，不能重复．必填
    type: tsubasa                               # 必填（需启用 --features tsubasa 编译）
    listen: '0.0.0.0:443'                       # IP:port 或列表．必填
    # interface-name: eth0                      # 绑定网卡．默认：不绑定
    password: '<password>'                      # 与 users 二选一
    # users:                                    # 多用户凭据列表
    #   - name: alice
    #     password: '<password>'
    #   - user: bob                             # 或引用顶层 users
    # transport: udp                            # udp | faketcp | auto（faketcp/auto 仅限 Linux）．默认：udp
    # ports: '15300-15310'                      # 额外多端口列表或区间（最多 64 个端口）
    # workers: 1                                # Linux SO_REUSEPORT 接收协程数．默认：1
    # allow-udp: true                           # 转发 UDP．默认：true
    # pq: true                                  # ML-KEM-768 后量子密钥升级．默认：true
    # obfs: false                               # 外层 AES-256-CTR 混淆．默认：false
    # obfs-prefix: auto                         # auto | none | tls．默认：auto
    # look: none                                # none | quic | tls．默认：none
    # look-site: 'cover.example.org:443'        # 陌生 UDP/TCP 探测回落转发目标，与 http-target 互斥．默认：客户端请求的公共 SNI:443
    # http-target:                              # 代替 look-site：用自己的证书接待陌生人，反代 HTTP 网站（要求 look 为 quic 或 tls）
    #   dest: '127.0.0.1:8080'                  # HTTP 网站，host:port、本地端口或 Unix 套接字．必填
    #   cert-file: /etc/ssl/cover.crt           # 证书链 PEM，也可用 cert 写内联 PEM 行．必填
    #   key-file: /etc/ssl/cover.key            # 私钥 PEM，也可用 key 写内联 PEM 行．必填
    #   host: www.example.org                   # 改写请求的 Host．默认：访问者的 Host
    #   alpn: [h2, http/1.1]                    # FakeTCP TLS 的 ALPN，只能是 h2 和 http/1.1．默认：[h2, http/1.1]
    # mtu: 1320                                 # 外层载荷上限字节数．默认：1320
    # window: '300-600'                         # 丢包尺寸窗口（lo-hi 或 none）
    # policy: auto                              # auto | pad-up | split | pad-only．默认：auto
    # tail-repair: true                         # 条带尾部前向冗余修复．默认：true
    # stream-window: 8388608                    # 单流接收窗口字节数（0 表示从 conn-window 的四分之一开始，读得快时增到一半）
    # conn-window: 33554432                     # 连接总接收窗口字节数（0 使用默认 32 MiB）
    # send-buffer: 8388608                      # 一个连接内所有流共用的发送缓冲字节数（0 使用默认 8 MiB）
    # max-streams: 1024                         # 最大并发流数（0 使用默认 1024）
    # max-rate: '500Mbps'                       # 流发送总速率上限（如 100M、1Gbps）
    # idle-timeout: 120                         # 流空闲超时秒数．默认：120
    # report-interval: 0                        # 统计日志输出间隔秒数（0 关闭）
    # carry-listen: '0.0.0.0:15443'             # 中继链入口 UDP 监听地址（须与 carry-password 同时配置）
    # carry-password: '<carry-password>'        # 中继链入口共享口令
    # ext:                                      # 超出 Tsubasa 协议的参数．默认：无
    #   send-earlydata: false                   # 发放一次性凭据，接受首包中的数据．默认：false
```

Tsubasa v2 入站（实验特性，只有文件名带 `-noncommercial` 的安装包，或启用 `--features tsubasa` 编译的程序才支持，不可商用）．服务端会自动识别客户端采用的裸包、外层混淆、QUIC 伪装或 FakeTCP TLS 1.3 记录伪装并按相同封装应答．

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME` 和 `proxy.tun.inbound` 引用．

**`type`**: `string`

必填，填写 `tsubasa`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．

**`password` / `users`**: `string` / `对象列表`

共享口令或多用户列表，至少配置其中之一，口令不能为空．`users` 中每一项包含 `password` 与可选的 `name`，或者用 `user` 引用顶层 [`users`](/docs/config/users/)，使用其 `password`．引用顶层用户时不能再设置 `password` 共享口令．

**`transport`**: `string`

外层传输载体，可选值为 `udp`、`faketcp` 和 `auto`，默认为 `udp`．

- `udp`：仅监听 UDP 端口．
- `faketcp`：仅监听 Linux FakeTCP（使用内核监听套接字配合 `SO_ATTACH_FILTER` 与 `TCP_REPAIR` 接管已认证连接，不修改主机防火墙规则）．需要 Linux 以及 `CAP_NET_RAW` 和 `CAP_NET_ADMIN`；在非 Linux 平台上配置会在校验阶段直接报错．
- `auto`：同时在同一端口监听 UDP 和 Linux FakeTCP，供 `transport: auto` 客户端按链路质量无缝切换；若 TCP 端口已被本机其他服务占用则仅通过 UDP 提供服务．权限不足时按 [`config.on-unprivileged`](/docs/config/config/#on-unprivileged) 退回 `udp`（退回 `udp` 时若原配置为 `look: tls`，会自动改写为 `look: quic` 并输出告警）．

**`ports`**: `string`

除 `listen` 主端口外额外监听的端口列表或区间（如 `'15300-15310'` 或 `'15300,15310-15312'`），总端口数不超过 `64`．服务端会通过 `FIELD_PORTS` 将可用端口集合下发给客户端．

**`workers`**: `integer`

Linux 下每个 UDP 端口通过 `SO_REUSEPORT` 并行接收的协程数．可选，默认为 `1`．

**`allow-udp`**: `boolean`

是否允许转发内层 UDP 流量．默认为 `true`．

**`pq`**: `boolean`

是否启用 ML-KEM-768 后量子密钥协商．默认为 `true`（启用 `look: quic` 或 `look: tls` 时始终内联完成 1-RTT 混合后量子握手）．

**`obfs` / `obfs-prefix`**: `boolean` / `string`

外层 AES-256-CTR 混淆开关与 5 字节装饰头模式（`auto`、`none`、`tls`，默认 `auto`：UDP 下无固定头，FakeTCP 下采用 `0x17 0x03 0x03` TLS 记录头）．不能与 `look: quic` 同时开启．

**`look`**: `string`

外层协议伪装模式，可选值为 `none`、`quic` 和 `tls`，默认为 `none`．`look: tls` 要求 `transport` 为 `faketcp` 或 `auto`．

**`look-site`**: `string`

未通过认证的陌生连接转发目标（`host:port`），与 `http-target` 互斥．UDP 下按 3 倍放大上限转发陌生 QUIC 长头与短头探测包（已认证用户刚过期的残留短头包会被直接丢弃，不会外泄给该站点）；FakeTCP 下将未认证的内核 TCP 连接从首字节起无损转交给该站点，不暴露代理身份．若填写域名，其 DNS 解析结果必须是公网全局单播地址（解析到私网、回环或保留地址会被拒绝）；管理员直接填写 IP 字面量（包括 `127.0.0.1:8443` 或 `[::1]:8443` 等本机反代地址）仍然允许．与 `http-target` 都省略时，服务端会自动回落到已认证客户端握手中声明的公共互联网 `SNI:443`（解析结果带有效期缓存，自动拒绝私网、回环及保留地址；陌生 UDP 短头包仅在已有未过期的缓存地址时转发，不会在收包路径触发 DNS 解析）．

**`http-target`**: `object`

代替 `look-site` 接待陌生连接，与 `look-site` 互斥，且要求 `look` 为 `quic` 或 `tls`（`look: none` 时报错）．服务端用自己的证书和私钥向陌生人回应（UDP 上以 HTTP/3 回应，FakeTCP 上以 TLS 的 `h2` 或 `http/1.1` 回应，不以 TLS 开头的连接按明文 HTTP 处理；`transport: auto` 时 UDP 与 TCP 两边都会回应），再把请求反向代理到一个普通 HTTP 网站：

- `dest`：HTTP 网站，填写 `host:port`、本地端口或 Unix 套接字．必填．
- `cert-file` / `cert`：证书链．`cert-file` 是 PEM 文件路径（相对配置文件目录解析），`cert` 是内联 PEM 的行列表．必填，两者只能选择一项．
- `key-file` / `key`：私钥，写法同上．必填，两者只能选择一项．
- `host`：改写每个请求的 `Host`．可选．默认保留访问者的 `Host`（HTTP/2 与 HTTP/3 的 `:authority`）．
- `alpn`：FakeTCP TLS 握手提供的 ALPN，只能是 `h2` 和 `http/1.1`．默认为 `[h2, http/1.1]`．发往 `dest` 的请求始终是 HTTP/1.1．

客户端的 `look-name` 应当填证书覆盖的域名．网站无法连接时，访问者收到 `502`．

**`mtu` / `window` / `policy`**: `integer` / `string` / `string`

外层载荷上限（默认 `1320`，范围 `256..=1472`）、丢包尺寸规避窗口（如 `'300-600'`）与规避策略（`auto`、`pad-up`、`split`、`pad-only`，默认 `auto`）．

**`tail-repair`**: `boolean`

是否在条带末尾主动附带前向纠删冗余包．默认为 `true`．

**`stream-window` / `conn-window` / `send-buffer` / `max-streams`**: `integer`

单流接收窗口（默认从 `conn-window` 的四分之一开始，对读得快的流增到一半；填写后固定不变）、连接总接收窗口（默认 `32 MiB`）、一个连接内所有流共用的发送缓冲（默认 `8 MiB`）与最大并发流数（默认 `1024`）．填 `0` 或省略时使用默认值．

**`max-rate`**: `string`

所有连接共享的流发送总速率上限（按比特每秒解析，如 `'100M'`、`'500Mbps'`、`'1G'`）．可选，省略时不限速．

**`idle-timeout` / `report-interval`**: `integer`

流空闲超时秒数（默认 `120`）与周期性状态统计日志间隔秒数（默认关闭）．

**`carry-listen` / `carry-password`**: `string`

多跳中继链入口的 UDP 监听地址（`IP:port`）及外层中继口令，两者必须同时配置．

**`ext`**: [`object`](#ext)

超出 Tsubasa 协议的参数．可选．

## `ext`

```yaml
ext:
  send-earlydata: false                   # 发放一次性凭据，接受首包中的数据．默认：false
```

超出 Tsubasa 协议的参数，官方 Tsubasa 不支持．两端都要开启，只有一端开启时按普通 Tsubasa 工作．

**`send-earlydata`**: `boolean`

是否接受客户端随首包发送的数据．默认为 `false`．开启后，服务端通过已建立的会话向客户端发放一次性凭据，客户端下次连接时不再握手，第一个包就可以带数据．每份凭据只能建立一个会话，录下的数据包无法重放．凭据只保存在内存中，24 小时内有效，服务端重启后失效．
