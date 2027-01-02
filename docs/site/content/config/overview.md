---
title: 配置概览
sidebar_position: 1
---

# 配置概览

```yaml
version: 3
config: {}
perf: {}
stats: {}
api: {}
users: []
inbounds: []
outbounds: []
groups: []
route: []
qos: {}
dns: {}
sniffer: {}
mitm: {}
capture: {}
proxy: {}
```

配置文件只接受 `.yaml` 和 `.yml` 后缀．相对路径以 YAML 文件所在目录为基准．

字段名写错或不存在时会直接报错，不会被忽略．

**`version`**: `integer`

配置格式的版本号，目前为 `3`．只能写在文件的第一行，前面不能有注释．

没有这一行时视为版本 `1`．文件开头的空行会被忽略．版本较旧时，内核在读取时逐个版本地转换，并使用转换后的配置，不修改原文件．要更新文件本身，运行 `calibox-core convert --in-place config.yaml`．原文件另存为 `config.yaml.v1`，注释会保留（`tun` 写成 `{ }` 形式且需要改动时除外）．版本比内核支持的新时报错．

| 版本 | 改动 |
| --- | --- |
| `2` | `proxy.tun` 中的 `route-mode`、`auto-redirect`、`include-interface`、`exclude-interface`、`exclude-uid`、`exclude-uid-range`、`routing-mark` 和 `auto-redirect-input-mark` 移到 [`proxy.tun.linux`](/docs/config/tun/) |
| `3` | `route` 规则的限速分为上传 `u` 和下载 `d`．原来同时限制两个方向的 `l100MiB2` 转换为 `u100MiB2:d100MiB2`，见 [qos](/docs/config/qos/#规则参数) |

**`config`**: [`object`](/docs/config/config/)

内核运行参数，包括数据目录、日志、进程查询、持久化和在线更新．

**`perf`**: [`object`](/docs/config/perf/)

性能参数，包括预设档位、IP 和域名匹配器、缓存大小、内存分配器与 SIMD．默认为 `profile: client`．

**`stats`**: [`object`](/docs/config/stats/)

流量统计开关，以及 `stat.db` 持久化设置．默认跟随 `api.enable`．

**`api`**: [`object`](/docs/config/api/)

REST/WebSocket 控制器与 `/ui` 静态面板．默认为 `enable: false`．接口列表见 [WebAPI](/docs/other/webapi/)．

**`users`**: [`对象列表`](/docs/config/users/)

全局用户列表，可以用 `traffic-limit` 设置跨入站共享的流量配额．默认为空数组．

**`inbounds`**: [`对象列表`](/docs/config/inbounds/)

入站监听器列表．必填，至少包含 1 项．

**`outbounds`**: [`对象列表`](/docs/config/outbounds/)

出站节点列表．`DIRECT` 与 `REJECT` 始终内置，可以用同名节点覆盖．

**`groups`**: [`对象列表`](/docs/config/group/)

策略组列表，支持 `select`、`url-test`、`fallback`、`load-balance` 与 `dialer` 前置拨号组．默认为空数组．

**`route`**: `字符串列表`

路由规则列表，按顺序匹配．必填，至少包含 1 项．`SLOT` 用于标记动态规则的插入位置，`LUA` 用于调用选路脚本．详见 [route / 路由](/docs/config/route/)．

**`qos`**: [`object`](/docs/config/qos/)

按路由规则分配带宽权重与限速。默认 `enable: false`。

**`dns`**: [`object`](/docs/config/dns/)

Fake-IP DNS 服务，支持 IPv4 和 IPv6，并可设置上游解析器、静态 `hosts` 与 53 端口劫持．默认为 `enable: true`，监听 `127.0.0.1:1053`．

**`sniffer`**: [`object`](/docs/config/sniffer/)

从首包中嗅探 HTTP `Host`、TLS SNI 与 QUIC Initial SNI．默认为 `enable: false`．

**`mitm`**: [`object`](/docs/config/mitm/)

本地 HTTPS 解密，包括根 CA 与 Rewrite 规则．默认为 `enable: false`．

**`capture`**: [`object`](/docs/config/capture/)

抓取 HTTP 和 MITM HTTPS 报文，存入环形缓冲．默认为 `enable: false`．

**`proxy`**: [`object`](/docs/config/tun/)

透明代理 `tun` 与桌面系统代理 `system-proxy`．默认不启用．

## CLI 启动与校验

```sh
calibox-core -c config.yaml                  # 启动
calibox-core --check -c config.yaml          # 仅校验（别名 -t）
calibox-core -d /etc/calibox -c config.yaml  # 指定工作目录
```

全部选项见 [命令行](/docs/other/cli/)．

## 完整配置（全量选项 YAML）

以下内容与 `examples/linux.yaml` 一致，包含全部 15 个顶级块和可选的变体字段．

```yaml
# Calibox Linux 配置示例（校验命令：cargo run --locked -- --check -c examples/linux.yaml）

# stats:                                        # [可选] 流量统计按需开关与持久化（关闭项零热路径开销）
#   persist: false                              # 是否将累计流量持久化到 <data-dir>/stat.db（默认 false）
#   history: false                              # 记录流量发生的时间（默认 false）
#   record-interval: 15s                        # 累计值和历史的写入间隔（1s..=5m）
#   retention: {5m: 2d, 1h: 90d, 1d: forever}   # 每种粒度的历史保留多久
#   users: true                                 # 是否按用户统计流量（默认跟随 api.enable && 存在认证用户；traffic-limit 配额始终生效）
#   connections: true                           # 是否按活跃连接、入站、出站与域名统计流量（默认跟随 api.enable）
#   apps: true                                  # 是否按应用/UID/进程统计流量，会查找每个连接的进程（api.enable 且 find-process: always 时默认为 true）

# perf:                                         # [可选] 性能档位、匹配算法、缓存与 SIMD 加速配置（字段默认为 profile，即跟随所选档位）
#   profile: client                             # 性能预设档位：low-mem | low-compute | client-lite | client（默认）| client-heavy | server-lite | server | server-heavy | max-throughput | dynamic
#   route:                                      # 何时查询或加载规则需要的信息：on-demand（默认，连接匹配到需要的规则时）| always | off
#     find-socket: on-demand                    # UID，套接字标记；find-process 也需要它
#     find-process: on-demand                   # 进程名、路径和 GID（查询其他用户的进程名需 root 或 CAP_SYS_PTRACE）
#     find-protocol: on-demand                  # 从客户端首段数据识别协议，用于 PROTOCOL 和 LUA 规则（需 sniffer.enable）
#     find-server-first-protocol: on-demand     # 同上，用于 SMTP、MySQL 等由服务器先发送数据的端口（约等待 10 毫秒）
#     load-asndata: on-demand                   # ASN 数据库（off 时忽略含 IP-ASN 的规则）
#     load-geoip: on-demand                     # GeoIP 数据（off 时忽略含 DST-GEOIP、SRC-GEOIP 的规则）
#     load-geosite: on-demand                   # GeoSite 数据（off 时忽略含 GEOSITE 的规则）
#     geoip-load-mode: profile                  # GeoIP 数据占用内存的方式：standard | low-mem
#     geosite-load-mode: profile                # GeoSite 数据占用内存的方式：standard | low-mem
#   linux:                                      # 仅对 Linux 和 Android 有效，其他系统忽略
#     tcp-splice: profile                       # 普通 TCP 由内核 splice(2) 直接转发（false 走用户态拷贝）
#     splice-pipe-kb: profile                   # splice 管道大小（KiB，16..=1024）
#     huge-pages: profile                       # 是否对大块查找表启用 MADV_HUGEPAGE 提示
#     allocator-arenas: profile                 # 内存分配器 arena 数（0..=128，0 使用分配器默认；仅 glibc）
#     allocator-trim: profile                   # 是否定期归还未使用的内存（仅 glibc）
#   win:                                        # 仅对 Windows 有效，其他系统忽略
#     precise-timer: profile                    # ADTP 和 HY2 按速率发送时使用 1 毫秒的定时器
#     udp-segmentation: profile                 # adtp-udp 一次系统调用发送多个包（USO）
#     udp-coalescing: profile                   # adtp-udp 一次系统调用接收多个包（URO）
#   ip-matcher: profile                         # IP 规则匹配器：binary-search | dir24-8
#   domain-matcher: profile                     # 域名规则匹配器：compact | fast
#   checksum: profile                           # 校验和实现：auto（检测 CPU）| scalar | simd
#   salamander-xor: profile                     # HY2 Salamander 混淆实现：auto（检测 CPU）| scalar | simd
#   gf256-fec: profile                          # ADTP GF(256) FEC 编解码实现：auto（检测 CPU）| scalar | simd
#   relay-buffer-kb: profile                    # 转发缓冲区大小（KiB，4..=1024）
#   tun-tcp-buffer-kb: profile                  # smoltcp 单 TCP 连接收发缓冲大小（KiB，8..=256）
#   dir24-8-min-ranges: profile                 # 构建 dir24-8 查表的最小 IPv4 CIDR 区间数（1..=65536）
#   route-cache-size: profile                   # 路由决策缓存上限（0..=65536，0 关闭）
#   route-cache-ttl-secs: profile               # 路由决策缓存条目 TTL（秒，5..=3600）
#   dns-answer-cache-size: profile              # 上游 DNS 解析结果缓存上限（0..=65536，0 关闭）
#   dns-message-cache-size: profile             # DNS 完整响应报文缓存上限（0..=65536，0 关闭）
#   stats-batch-kb: profile                     # 每连接本地统计刷新字节阈值（KiB，4..=1024）
#   stats-batch-ops: profile                    # 每连接本地统计刷新操作次数阈值（1..=512）
#   stats-max-buckets: profile                  # 流量统计维度桶上限（64..=65536）
#   sqlite-cache-kb: profile                    # 运行态 SQLite 页缓存上限（KiB，64..=16384）
#   dynamic-scaling: profile                    # 是否启用路由与 DNS 缓存动态缩扩容
#   dynamic-shrink-idle-secs: profile           # 动态缩容触发空闲阈值（秒，15..=3600）
#   dynamic-tick-secs: profile                  # 动态缩容巡检间隔（秒，5..=600）
#   worker-threads: profile                     # Tokio 工作线程数（0..=256，0 按 CPU 核数自动；仅启动期生效）
#   max-blocking-threads: profile               # Tokio 阻塞线程池上限（1..=512；仅启动期生效）
#   thread-stack-kb: profile                    # Tokio 工作线程栈大小（KiB，256..=16384；仅启动期生效）
#   tokio-event-interval: profile               # Tokio 轮询 I/O/定时器间隔 tick（1..=1024；仅启动期生效）
#   tokio-global-queue-interval: profile        # Tokio 检查全局队列间隔 tick（1..=1024；仅启动期生效）
#   tcp-nodelay: profile                        # 是否启用 TCP_NODELAY
#   tcp-listen-backlog: profile                 # TCP 监听 backlog 队列长度（16..=65535）
#   tcp-keepalive-secs: profile                 # TCP keepalive 空闲探测阈值（秒，0..=7200，0 关闭）
#   tcp-recv-buffer-kb: profile                 # TCP SO_RCVBUF 大小（KiB，0 或 4..=16384，0 内核自动调优）
#   tcp-send-buffer-kb: profile                 # TCP SO_SNDBUF 大小（KiB，0 或 4..=16384，0 内核自动调优）
#   udp-recv-buffer-kb: profile                 # UDP SO_RCVBUF 大小（KiB，0 或 16..=32768，0 内核默认）
#   udp-send-buffer-kb: profile                 # UDP SO_SNDBUF 大小（KiB，0 或 16..=32768，0 内核默认）
#   udp-session-idle-secs: profile              # UDP 会话空闲超时回收（秒，5..=3600）
#   udp-channel-capacity: profile               # 单 UDP 会话数据包通道容量（8..=4096）
#   fullcone-max-bindings: profile              # FullCone NAT 端口绑定缓存上限（0..=65536，0 不缓存）
#   dns-max-concurrent: profile                 # 并发 DNS 查询上限（16..=65536）
#   probe-concurrency: profile                  # 出站健康检查/测速并发上限（1..=256）
#   tun-icmp-concurrency: profile               # TUN ICMP echo 并发上限（4..=4096）
#   adtp-conn-window-kb: profile                # ADTP 默认连接级接收窗口（KiB，64..=65536；节点可覆盖）
#   adtp-stream-window-kb: profile              # ADTP 默认单流接收窗口（KiB，16..=65536 且 <= conn-window）
#   adtp-fec-max-window: profile                # ADTP 默认 FEC 分片窗口上限（1..=64）
#   adtp-replay-window: profile                 # ADTP 默认抗重放滑动窗口（包，64..=65536）

config:                                         # 内核全局运行参数
  data-dir: .                                   # Geo 数据、RULE-SET、Lua 脚本与运行态数据库目录（相对本配置文件解析，默认 .）
  mode: rule                                    # 路由模式：rule（默认，按 route 规则）| global（走 GLOBAL 选择组）| direct（全局直连）
  mode-switch-behavior: reset-conn              # 切换 mode 时已有连接的处理：reset-conn（默认，断开重连）| keep-conn（保留原出站）
  log-level: info                               # 日志级别：debug | info（默认）| warning | error | silent（未设置 RUST_LOG 时生效）
  persist:                                      # 保存到 data-dir 中数据库的内容
    test-history: false                         # 节点与策略组测速记录，保存到 history.db（每目标最多 10 条，默认 false）
    runtime-config: false                       # PATCH /configs 修改的运行态参数，保存到 config.db（默认 false）
    route: true                                 # 通过接口添加的路由规则，保存到 route.db（默认 true）
  test-semirtt: false                           # 测速是否剔除建连与握手耗时、仅计单次 HTTP 往返 RTT（默认 false）
  # on-unprivileged: error                      # [可选] 无特权时的统一回落策略：error（默认直接报错）| degrade | 对象块
  # on-unprivileged:
  #   default: error                            # 未指定子项时的默认行为（error | degrade）
  #   privileged-port: "x + 10000"              # 特权端口（< 1024）：error | skip | 公式（支持 x/port、四则运算与三元）| { overrides, formula, on-conflict }
  #   adtp-ftcp: { action: fallback-udp, port: "x + 1000" } # error | fallback-udp | fallback-tcp | disable（可选 port 公式）
  #   tun: disable                              # error | strip-route | disable
  #   tproxy: skip                              # error | skip
  #   socket-bind: ignore                       # error | ignore
  #   icmp: local                               # error | local | blackhole
  #   tcp-cc: kernel-default                    # error | kernel-default
  # updates:                                    # [可选] 在线更新源，按 interval 在后台自动更新
  #   core:                                     # [可选] 内核二进制更新源 [替换 /usr/local/bin 等系统目录二进制需对应写权限或 root]
  #     url: 'https://updates.example.org/calibox-core' # 内核二进制下载 URL（仅允许 HTTPS）
  #     interval: 7d                            # [可选] 该更新源的更新间隔（正整数秒，或带 s/m/h/d/w 单位的时长，如 30m、1d12h；1s..=365d，0 为从不自动更新，默认 24h）
  #   geoip:                                    # [可选] GeoIP 数据库更新源（写入 data-dir，更新后自动重新载入规则）
  #     url: 'https://updates.example.org/GeoIP.dat' # GeoIP.dat 下载 URL
  #     interval: 24h                           # [可选] 该更新源的更新间隔（正整数秒，或带 s/m/h/d/w 单位的时长，如 30m、1d12h；1s..=365d，0 为从不自动更新，默认 24h）
  #   geosite:                                  # [可选] GeoSite 数据库更新源
  #     url: 'https://updates.example.org/GeoSite.dat' # GeoSite.dat 下载 URL
  #     interval: 12h                           # [可选] 该更新源的更新间隔（正整数秒，或带 s/m/h/d/w 单位的时长，如 30m、1d12h；1s..=365d，0 为从不自动更新，默认 24h）
  #   geoapp:                                   # [可选] 应用数据库更新源（供 GEOAPP 规则使用，写入 data-dir/geoapp.dat）
  #     url: 'https://updates.example.org/geoapp.dat'
  #     interval: 7d
  #   asn:                                      # [可选] ASN 数据库更新源（供 IP-ASN 规则使用；未压缩的 .mmdb，写入 data-dir/ASN.mmdb）
  #     url: 'https://updates.example.org/ASN.mmdb' # ASN.mmdb 下载 URL
  #     interval: 7d                            # [可选] 该更新源的更新间隔（正整数秒，或带 s/m/h/d/w 单位的时长，如 30m、1d12h；1s..=365d，0 为从不自动更新，默认 24h）
  #   ui:                                       # [可选] Web 控制面板静态包更新源（解包替换 api.ui 或 <data-dir>/ui）
  #     url: 'https://updates.example.org/ui.zip' # 面板 ZIP 压缩包下载 URL
  #     interval: 30d                           # [可选] 该更新源的更新间隔（正整数秒，或带 s/m/h/d/w 单位的时长，如 30m、1d12h；1s..=365d，0 为从不自动更新，默认 24h）

api:                                            # REST/WebSocket 控制接口与静态面板服务
  enable: true                                  # 是否启用 HTTP/WS 控制 API（默认 false）
  listen: '127.0.0.1:19090'                     # 控制 API 监听地址（默认 127.0.0.1:19090；监听非回环地址必须配置非空 secret） [端口 < 1024 需 root / CAP_NET_BIND_SERVICE]
  secret: 'passstr'                             # Bearer 认证密钥（监听非回环地址时必填）
  ui: ./ui-web                                  # 静态面板目录路径，挂载于 GET /ui/（相对配置文件解析，可选）
  redact-logs: true                             # 是否在日志流与输出中脱敏口令、私钥等凭据（默认 true）

# users:                                        # [可选] 全局用户目录（供入站认证、流量配额与出站凭据复用）
#   - name: alice                               # 唯一用户名标识（公开于 /users，供 IN-USER 规则与 user 引用）
#     id: 7                                     # 可选唯一用户 ID（非负整数或字符串，供 IN-USER-ID 规则与 user: { id: 7 } 引用）
#     traffic-limit: 10GiB                      # 可选收发合计流量硬配额（正整数字节或带 B/KB..PB/KiB..PiB 单位字符串，省略不限额）
#     username: 'alice-basic'                   # 可选 HTTP(S)/SOCKS5/Mixed 用户名（省略时默认取 name）
#     short-password: 'shortpasswd'             # 可选 HTTP(S)/SOCKS5/Mixed 优先使用的短口令（省略时回退使用 password）
#     password: 'passwd'                        # 可选通用口令（用于 HY2、TUIC、AnyTLS、SS、SS2022 或 Basic/SOCKS5 回退；SS2022 填 Base64 密钥）
#     uuid: '<用户 UUID>'                       # 可选用户 UUID（用于 VLESS、TUIC、LFP）
#     short-id: '<REALITY 短标识>'               # 可选 REALITY 专属 short-id（偶数位十六进制，0..=16 字符，须配合 uuid）

inbounds:                                       # 入站监听器列表（至少配置一项）
  - name: local-http                            # 入站唯一名称（供 IN-NAME、proxy.tun.inbound、proxy.system-proxy.inbound 引用）
    type: http                                  # 入站协议类型：http（HTTP/1.1 与 CONNECT 代理）
    listen: '127.0.0.1:17890'                   # 监听 IP 与端口；可写多个端口，如 127.0.0.1:1080/2000-2010，或列表 [端口 < 1024 需 root / CAP_NET_BIND_SERVICE]
    # interface-name: eth0                      # [可选] 绑定监听套接字到指定网卡（SO_BINDTODEVICE，不同网卡可复用同端口） [需 root / CAP_NET_RAW]
    # users:                                    # [可选] 入站客户端认证列表（省略则免认证）
    #   - username: '<用户名>'                   # 内联认证用户名
    #     password: '<口令>'                     # 内联认证口令
    #   # - user: alice                         # [变体] 引用全局 users 用户名（或写 user: { id: 7 }）

  - name: local-socks                           # 入站唯一名称
    type: socks5                                # 入站协议类型：socks5（支持 TCP CONNECT 与 UDP ASSOCIATE）
    listen: '127.0.0.1:17891'                   # 监听 IP 与端口（派生 UDP 套接字沿用同一监听 IP） [端口 < 1024 需 root / CAP_NET_BIND_SERVICE]
    # interface-name: eth0                      # [可选] 绑定监听与派生 UDP 套接字到指定网卡 [需 root / CAP_NET_RAW]
    # fullcone: false                           # [可选] 是否为直连 UDP 会话启用 Fullcone 端点无关 NAT（默认 false）
    # users:                                    # [可选] SOCKS5 认证用户列表（支持内联 username/password 或引用 user）
    #   - { username: '<用户名>', password: '<口令>' } # 内联用户名与口令（各不超过 255 字节）

  - name: local-mixed                           # 入站唯一名称
    type: mixed                                 # 入站协议类型：mixed（单端口自动识别 HTTP、HTTP CONNECT 与 SOCKS5 TCP/UDP）
    listen: '127.0.0.1:17897'                   # 监听 IP 与端口 [端口 < 1024 需 root / CAP_NET_BIND_SERVICE]
    # interface-name: eth0                      # [可选] 绑定监听与派生 UDP 套接字到指定网卡 [需 root / CAP_NET_RAW]
    # fullcone: false                           # [可选] 是否为 SOCKS5 直连 UDP 会话启用 Fullcone 端点无关 NAT（默认 false）
    # users:                                    # [可选] 认证用户列表
    #   - { user: alice }                       # 引用全局 users 用户（也可填内联 username/password）

  # - name: local-tproxy                        # [可选] Linux TPROXY 透明代理入站（需外部配合 ip rule/route 与 nftables tproxy 规则） [需 root / CAP_NET_ADMIN]
  #   type: tproxy                              # 入站协议类型：tproxy（启用 IP_TRANSPARENT / IPV6_TRANSPARENT） [需 root / CAP_NET_ADMIN]
  #   listen: '127.0.0.1:17899'                 # 透明拦截监听地址与端口 [需 root / CAP_NET_ADMIN]
  #   # interface-name: eth0                    # [可选] 绑定 TPROXY 监听套接字到指定网卡 [需 root / CAP_NET_RAW]
  #   allow-tcp: true                           # 是否启用 TCP 透明代理（默认 true，与 allow-udp 至少开启一项）
  #   allow-udp: true                           # 是否启用 UDP 透明代理（默认 true）
  #   max-udp-sessions: 2048                    # 最大并发 UDP 会话数（正整数，默认 2048）
  #   fullcone: false                           # 是否为直连 IP 目标的 UDP 会话启用 Fullcone 端点无关 NAT（默认 false）

  # - name: local-https                         # [可选] HTTPS 代理入站
  #   type: https                               # 入站协议类型：https（TLS 封装的 HTTP/CONNECT 代理）
  #   listen: '127.0.0.1:17892'                 # 监听 IP 与端口 [端口 < 1024 需 root / CAP_NET_BIND_SERVICE]
  #   # interface-name: eth0                    # [可选] 绑定监听套接字到指定网卡 [需 root / CAP_NET_RAW]
  #   # users:                                  # [可选] Basic 认证用户列表
  #   #   - { username: '<用户名>', password: '<口令>' } # 内联用户名与口令
  #   tls:                                      # HTTPS 服务端证书配置（必填）
  #     certs:
  #       - cert-file: ./certs/fullchain.pem    # 服务端 PEM 证书链路径（相对配置文件解析）
  #         key-file: ./certs/key.pem           # 服务端 PEM 私钥路径（相对配置文件解析）

  - name: local-ss                              # 入站唯一名称
    type: ss                                    # 入站协议类型：ss（Shadowsocks AEAD 及 Calibox 弱 CPU 专有高速算法）
    listen: '127.0.0.1:17895'                   # 监听 IP 与端口 [端口 < 1024 需 root / CAP_NET_BIND_SERVICE]
    # interface-name: eth0                      # [可选] 绑定监听套接字到指定网卡 [需 root / CAP_NET_RAW]
    cipher: aes-128-gcm                         # 加密算法：标准 aes-128-gcm | aes-256-gcm | chacha20-ietf-poly1305；Calibox 专有(不兼容标准客户端) none | plain | chacha8-lite | chacha8-ietf-poly1305 | chacha12-ietf-poly1305
    password: 'passwd'                          # 预共享口令（none/plain 可留空；与 user 引用二选一）
    # user: alice                               # [变体] 引用全局 users 中的用户口令（须删除上方 password）
    allow-udp: true                             # 是否同时启用原生 UDP 监听与 UoT（UDP-over-TCP）支持（默认 true）
    # tcp-congestion:                           # [可选] 已接受 TCP 连接拥塞控制（支持 tcp / tcp-plug-obfs / ws-plug-v2ray 含 UoT，仅 Linux/Android，省略保留系统默认；字段同 direct.tcp-congestion，不可与 tcp-plug-sip003 或 adtp-* 同用）
    #   algorithm: bbr                          # 拥塞算法：bbr（默认）| brutal | system
    # transport:                                # [可选] 统一传输层与插件封装（省略时默认 type: tcp）
    #   type: tcp                               # [变体 1] 原生 TCP（默认；allow-udp: true 时同时监听同端口原生 UDP）
    #   config:
    #     tfo: false                            # 是否启用 TCP Fast Open（true / false / auto）（默认 false）
    # transport:                                # [变体 2] 内置 simple-obfs HTTP/TLS 流量混淆传输
    #   type: tcp-plug-obfs                     # 传输类型：tcp-plug-obfs
    #   config:                                 # simple-obfs 服务端参数（支持键值对象或 SIP003 分号字符串）
    #     mode: http                            # 混淆模式：http（默认）| tls
    #     host: cover.example.org               # 伪装 Host / SNI 域名（可选）
    #     uri: /                                # HTTP 混淆请求路径（可选，默认 /）
    # transport:                                # [变体 3] 内置 v2ray-plugin WebSocket / WSS 传输
    #   type: ws-plug-v2ray                     # 传输类型：ws-plug-v2ray
    #   config:                                 # v2ray-plugin 服务端参数（支持键值对象或 SIP003 分号字符串）
    #     mode: websocket                       # 传输模式：固定为 websocket（默认 websocket）
    #     host: ws.example.org                  # 校验的 Host 头域名（可选，空则不限）
    #     path: /ws                             # WebSocket 路径（默认 /）
    #     tls: true                             # 是否在传输层启用服务端 TLS（默认 false）
    #     certificate: ./certs/site.pem         # tls: true 时的服务端 PEM 证书路径或内联 PEM
    #     private-key: ./certs/site.key         # tls: true 时的服务端 PEM 私钥路径或内联 PEM
    # transport:                                # [变体 4] 外部独立进程 SIP003 插件传输
    #   type: tcp-plug-sip003                   # 传输类型：tcp-plug-sip003（不支持 interface-name 与 tcp-congestion）
    #   config:                                 # 外部 SIP003 插件配置
    #     plugin: /usr/local/bin/custom-sip003  # 外部 SIP003 可执行程序名或路径
    #     opts: 'server;mode=custom'            # 传给 SS_PLUGIN_OPTIONS 的分号字符串或键值对象（可选）
    # transport:                                # [变体 5/6/7/8/9] 承载于 ADTP（Adaptive Datagram Transport Protocol）抗丢包多流复用传输层
    #   type: adtp-udp                          # 传输类型五选一：adtp-udp（标准 UDP 封装，仅占用 UDP 端口，无需特权）| adtp-udp-obfs（用 obfs-password 加扰整个报文的 UDP，无需特权）| adtp-udp-quic（外形为 QUIC 的 UDP，必须设置 psks 且 cipher 不为 none，无需特权）| adtp-ftcp（Fake-TCP，仅支持 Linux 和 Windows，方式由 ftcp-mode 选择）[需 root / 管理员或 ftcp-mode 所列权限] | adtp-ftcp-tls（外形为 Chrome TLS 1.3 的 Fake-TCP，服务端仅 Linux raw，必填 psks 且 target 与 http-target 二选一）
    #   config:                                 # ADTP 服务端配置
    #     cipher: none                          # 数据面加密：none（默认，避免双重加密）| auto | auto-fast | chacha20-poly1305 | aes-128-gcm | chacha8-poly1305 | chacha12-poly1305 | chacha8-lite
    #     psks: []                              # 32 字节预共享密钥列表（64 位十六进制或 Base64；cipher != none 时至少填一项，cipher == none 时可选用于握手认证）
    #     # obfs-password: '<口令>'             # [仅 adtp-udp-obfs，必填] 加扰口令，4-4096 字节，两端一致
    #     # target: 'www.example.com:443'       # [仅 adtp-udp-quic / adtp-ftcp-tls，与 http-target 互斥] 向陌生人展示的真实 HTTP/3 或 TLS 1.3 网站，host:port 或本地端口（adtp-ftcp-tls 须与 http-target 二选一）
    #     # http-target:                        # [仅 adtp-udp-quic / adtp-ftcp-tls 服务端，与 target 互斥] 用自己的证书接待陌生人（HTTP/3 或 TLS h2/http1.1），再反代普通 HTTP 网站
    #     #   dest: '127.0.0.1:8080'            # HTTP 网站，host:port、本地端口或 Unix 套接字（必填）
    #     #   cert-file: ./certs/cover.crt      # 证书链 PEM 文件路径（与内联 cert 行数组二选一，必填）
    #     #   key-file: ./certs/cover.key       # 私钥 PEM 文件路径（与内联 key 行数组二选一，必填）
    #     #   host: www.example.com             # [可选] 改写发往 HTTP 网站请求的 Host 头
    #     #   alpn: [h2, http/1.1]              # [可选，仅 adtp-ftcp-tls] TLS ALPN，只能是 h2 和 http/1.1（默认 [h2, http/1.1]）
    #     # ftcp-mode: auto                     # [可选，仅 adtp-ftcp] auto（默认，依次尝试 raw、driver、tun；Windows 仅支持 driver）| raw [Linux 5.12+，需 CAP_NET_RAW + CAP_NET_ADMIN] | driver [Linux 5.10+ 需 CAP_BPF + CAP_NET_ADMIN；Windows 需管理员及同目录 WinDivert 或 ftcp-win.sys] | tun [仅 Linux，需 CAP_NET_ADMIN 和 /dev/net/tun] | 数组，如 [driver, raw]，从前到后尝试
    #     # driver-type: default                # [可选，仅 ftcp-mode 可能选中 driver 时] 驱动类型：default（默认，Linux 用 eBPF，Windows 用 WinDivert 或 ftcp-win.sys）| ebpf（仅 Linux）
    #     # driver-iface: eth0                  # [可选，仅 Linux 且 ftcp-mode 可能选中 driver 时] eBPF TC/XDP 挂载的物理网卡名（省略时按路由表自动探测）[需 root / CAP_BPF + CAP_NET_ADMIN]
    #     # ebpf-object: built-in               # [可选，仅 Linux 且 ftcp-mode 可能选中 driver 时] eBPF 对象：built-in（默认，使用内置编译好的 adtp_mimic.o）或自定义 .o 文件路径 [需 root / CAP_BPF + CAP_NET_ADMIN]
    #     # allow-udp-fallback: false           # [可选，仅 Linux 且只能与 ftcp-mode: driver 一起使用] 允许同一 UDP 端口兼收并直回原生 adtp-udp 报文（默认 false）
    #     max-paths: 8                          # 单连接最多允许的已验证路径数（1..=8，默认 8；设为 1 禁用多套接字/端口跳跃）
    #     # tun-name: adtp0                     # [可选，仅 ftcp-mode 可能选中 tun 时] ADTP 专用 TUN 虚拟网卡名（省略时自动生成如 adtps<port>）[需 root / CAP_NET_ADMIN]
    #     # tun-ip: '100.127.250.1/30'          # [可选，仅 ftcp-mode 可能选中 tun 时] 专用 TUN 点对点网段 CIDR（形如 IP/xx，禁止填 0.0.0.0：/xx 为子网前缀长度，IPv4 为 1..=30，IPv6 为 1..=126，斜杠前主机 IP 如 .1 赋给内核侧 TUN 网卡，同子网相邻主机 IP 如 .2 由 ADTP 用户态 Fake-TCP 栈使用；省略时自动分配无冲突的 100.127.x.1/30）[需 root / CAP_NET_ADMIN]
    #     # tfo: false                          # [可选，仅 adtp-ftcp / adtp-ftcp-tls] TCP Fast Open（true / false / auto），把握手和首包数据放进 SYN，两端都要开启（默认 false）
    #     allow-zero-rtt: true                  # 是否允许客户端 0-RTT 携带首包数据（默认 true）
    #     replay-window-ms: 30000               # 握手防重放时间窗口毫秒数（1..=300000，默认 30000）
    #     replay-cache-capacity: 65536          # 防重放缓存容量条数（>= 16，默认 65536）
    #     mode: fec                             # 默认传输模式：fec（默认，前向纠错）| retransmit（纯重传零 FEC 开销）
    #     dial: 0                               # 修复包多少（-100..=100，默认 0；负值多发、少等待，正值少发；仅 mode: fec 允许非 0；由客户端决定）
    #     startup: normal                       # 发送端启动档位：conservative | normal（默认）| aggressive | insane（客户端控上传、服务端控下载）
    #     # startup-overrides:                  # [可选] 按发送端覆盖单项启动参数（要求 auto/bbr3 且 ml-startup: false；省略沿用 startup 档位，未知字段报错）
    #     #   # --- 通用（2 项，FEC / Retransmit 均可用）---
    #     #   initial-cwnd-kib: 32              # 首批拥塞窗口 KiB（6..=1024）
    #     #   initial-pacing-mib-s: 80          # 初始发送速率 MiB/s（1..=1024）
    #     #   # --- 仅 mode: retransmit（12 项）---
    #     #   # ack-growth-percent: 150         # 每确认 1 字节的窗口增量百分比（1..=800，100 = 1.0x）
    #     #   # warm-cap-kib: 1024              # 发送历史热启动窗口上限 KiB（6..=32768，须 >= 最终初始窗口）
    #     #   # probe-limit-percent: 110        # 冷启动 ACK 间距限速系数百分比（0..=400；0 关闭限速）
    #     #   # retx-warm-percent: 80           # 本端发送历史速率缩放百分比（1..=100）
    #     #   # retx-warm-bdp-percent: 90       # 本端发送历史 BDP 窗口百分比（1..=200）
    #     #   # retx-warm-cap-mb-s: 100         # 本端发送历史速率上限 MB/s（1..=1024）
    #     #   # retx-pacing-gain-percent: 250   # BBR3 STARTUP pacing 增益百分比（100..=800）
    #     #   # retx-cwnd-gain-percent: 220     # BBR3 STARTUP cwnd 增益百分比（100..=800）
    #     #   # retx-progress-percent: 115      # STARTUP 带宽增长判定门槛百分比（101..=200）
    #     #   # retx-stall-rounds: 4            # STARTUP 增长不足退出轮数（1..=32）
    #     #   # retx-flight-limit-percent: 150  # STARTUP 在途量上限百分比（0..=800；0 不额外限制）
    #     #   # retx-early-brake: true          # 提前排队刹车开关（bool）
    #     # fec:                                # [可选] FEC 细粒度参数（mode: fec 时生效）
    #     #   policy: auto                      # 冗余策略：auto（默认，自适应）| fixed | off
    #     #   max-window: 64                    # 最大编码窗口包数（1..=64，默认 64）
    #     #   fixed-redundancy-bps: 2000        # policy: fixed 时的固定冗余基点（0..=10000，默认 2000 = 20%）
    #     # congestion:                         # [变体] 纯重传拥塞控制参数（仅 mode: retransmit 允许配置，fec 模式下配置非默认值会被拒绝）
    #     #   algo: auto                        # 拥塞算法：auto（默认）| bbr3 | copa | brutal-guarded | brutal
    #     #   warm-start: true                  # 是否启用本端发送历史热启动（默认 true）
    #     #   rx-warm-start: true               # 是否启用反向接收历史热启动提示（默认 true）
    #     #   ml-startup: false                 # 是否启用 ML 动态启动选档（默认 false；开启时禁用 startup-overrides）
    #     #   up-bps: 13107200                  # brutal / brutal-guarded 目标发送速率（字节/秒，默认 13107200 约 100 Mbps）
    #     #   guard-delay-ms: 45                # brutal-guarded 排队时延护栏毫秒数（1..=5000，默认 45）
    #     max-rate-bps: 0                       # 本端发送速率上限（字节/秒，0 表示不限制，非零范围 16384..=400000000，默认 0）
    #     mtu:                                  # ADTP 报文 MTU 预算
    #       initial: 1380                       # 初始探测 MTU（>= 1200，默认 1380）
    #       max: 1460                           # 最大允许 MTU（initial..=9000，默认 1460）
    #     # perf:                               # [可选] 单节点按字段覆盖全局 perf 派生的 ADTP 窗口与内存池参数
    #     #   profile: balanced                 # 节点预设档位：low-memory | balanced（默认）| max-throughput
    #     #   gf256-fec: auto                   # GF(256) SIMD 模式：auto（默认）| scalar | simd
    #     #   checksum: auto                    # 校验和 SIMD 模式：auto（默认）| scalar | simd
    #     #   conn-window: 4194304              # 连接级接收窗口字节数（>= 65536，balanced 默认 4194304）
    #     #   stream-window: 1048576            # 单流接收窗口字节数（>= 16384 且 <= conn-window，balanced 默认 1048576）
    #     #   fec-max-window: 32                # FEC 窗口上限（1..=64，balanced 默认 32）
    #     #   replay-window-packets: 2048       # 数据包防重放滑动窗口包数（>= 64，balanced 默认 2048）
    #     max-streams: 256                      # 单连接最大并发复用流数（>= 1，默认 256）
    #     keepalive-interval-sec: 15            # 保活探测间隔秒数（5..=120，默认 15）
    #     idle-timeout-sec: 120                 # 空闲断连超时秒数（>= keepalive-interval-sec，默认 120）
    #     path-cache-capacity: 256              # 按对端 IP 缓存路径历史画像的容量（0 禁用，默认 256）
    #     path-cache-ttl-secs: 1800             # 路径历史画像缓存过期秒数（默认 1800）

  # - name: local-ss2022                        # [可选] Shadowsocks 2022 入站
  #   type: ss2022                              # 入站协议类型：ss2022（SIP022 抗重放 AEAD 及 Calibox 专有高速变体）
  #   listen: '127.0.0.1:17896'                 # 监听 IP 与端口 [端口 < 1024 需 root / CAP_NET_BIND_SERVICE]
  #   # interface-name: eth0                    # [可选] 绑定监听套接字到指定网卡 [需 root / CAP_NET_RAW]
  #   cipher: 2022-blake3-aes-128-gcm           # 算法：标准 2022-blake3-aes-128-gcm(16B) | 2022-blake3-aes-256-gcm(32B) | 2022-blake3-chacha20-poly1305(32B)；Calibox 专有(16B/32B 均可) 2022-blake3-none | 2022-blake3-chacha8-lite | 2022-blake3-chacha8-poly1305 | 2022-blake3-chacha12-poly1305
  #   password: '<Base64 密钥>'                  # 单个 Base64 编码主密钥（也可改用 user: alice 引用全局用户）
  #   allow-udp: true                           # 是否启用原生 UDP 与 UoT（默认 true）
  #   # transport:                              # [可选] 统一传输层（tcp | tcp-plug-obfs | ws-plug-v2ray | tcp-plug-sip003 | adtp-udp | adtp-udp-obfs | adtp-udp-quic | adtp-ftcp，字段同 local-ss）

  # - name: local-hy2                           # [可选] Hysteria 2（QUIC/HTTP3）入站
  #   type: hy2                                 # 入站协议类型：hy2
  #   listen: '127.0.0.1:17893'                 # 主监听 UDP 地址与端口 [端口 < 1024 需 root / CAP_NET_BIND_SERVICE]
  #   # interface-name: eth0                    # [可选] 绑定 UDP 监听套接字到指定网卡 [需 root / CAP_NET_RAW]
  #   users:                                    # 客户端认证口令列表（至少一项）
  #     - auth: 'user_1'                        # 内联客户端认证口令
  #     # - user: alice                         # [变体] 引用全局 users 中的用户 password
  #   allow-udp: true                           # 是否允许 QUIC Datagram 转发 UDP 流量（默认 true）
  #   udp-idle-timeout: 60                      # 入站 UDP 会话空闲超时秒数（2..=600，0 取默认 60）
  #   tls:                                      # 服务端 TLS 证书与可选双向认证配置
  #     # alpn: [h3]                            # [可选] 自定义 ALPN 列表（默认 [h3]）
  #     # client-ca-file: ./certs/client-ca.pem # [可选] 开启客户端证书校验（mTLS）的 CA 文件路径（与 client-ca 互斥）
  #     # client-ca: ['<CA PEM 行>']            # [变体] 内联客户端 CA PEM 各行（与 client-ca-file 互斥）
  #     certs:                                  # 服务端证书列表（支持按 SNI 精确/单层通配符匹配，未命中回退首项）
  #       - cert-file: ./certs/fullchain.pem    # 证书链 PEM 文件路径（与内联 cert 互斥）
  #         key-file: ./certs/key.pem           # 私钥 PEM 文件路径（与内联 key 互斥）
  #         # server-names: [a.example.org, '*.a.example.org'] # [可选] 显式指定匹配的 SNI 域名（省略时自动提取证书 SAN/CN）
  #         # cert: ['<证书 PEM 行>']           # [变体] 内联证书链 PEM 各行（须删除 cert-file）
  #         # key: ['<私钥 PEM 行>']            # [变体] 内联私钥 PEM 各行（须删除 key-file）
  #   security:                                 # 传输伪装与混淆配置（none | obfs | masque 三选一，默认 none）
  #     type: masque                            # 伪装模式：masque（未认证 HTTP/3 请求返回伪装站点响应）
  #     config:                                 # masque 伪装内容配置
  #       type: string                          # 伪装子类型：string（固定文本响应）
  #       status-code: 200                      # HTTP 状态码（200..=599 且不为 233，默认 200）
  #       headers:                              # 自定义响应头映射
  #         content-type: 'text/plain; charset=utf-8' # 响应 Content-Type 头
  #       content: 'Hello from calibox-core'    # 固定响应正文
  #   # security:                               # [变体] 不启用混淆且默认返回 404
  #   #   type: none                            # 无附加混淆
  #   # security:                               # [变体] Salamander UDP 报文混淆（客户端须一致配置）
  #   #   type: obfs                            # 开启 UDP 载荷混淆
  #   #   config:                               # Salamander 参数
  #   #     type: salamander                    # 混淆方式：salamander | header
  #   #     password: '<混淆口令>'              # 4..=4096 字节共享混淆口令
  #   #     header: srtp                        # [可选] 模仿其他协议的包头：srtp | wechat | dtls | utp | wireguard
  #   #     max-packet-size: 1350               # 可选外层最大 UDP 包长（1208..=65507）
  #   # security:                               # [变体] masque 404 空响应或静态目录 / 反向代理伪装
  #   #   type: masque                          # 开启 HTTP/3 伪装
  #   #   config:                               # 伪装源配置（以下 404 / file / proxy 三选一）
  #   #     type: '404'                         # 固定返回 HTTP 404
  #   #   # config: { type: file, dir: ./www }  # [变体] 托管本地静态网页目录（自动识别 index.html）
  #   #   # config:                             # [变体] 反向代理至上游 HTTP/1.1 站点
  #   #   #   type: proxy                       # 反向代理伪装
  #   #   #   url: 'http://127.0.0.1:1444'      # 上游源站地址（支持 http://、https://、unix:/path.sock）
  #   #   #   rewrite-host: false               # 是否将 Host 头改写为上游源站主机名（默认 false）
  #   #   #   x-forwarded: false                # 是否注入 X-Forwarded-For / Proto 头（默认 false）
  #   #   #   disable-cert-verify: false        # HTTPS 上游源站是否跳过证书校验（默认 false）
  #   ext:                                      # [可选] 超出 Hysteria 2 基本协议的参数
  #     send-earlydata: false                   # 是否允许 QUIC 0-RTT 握手（默认 false）
  #     # hop-ports: '20000-20010'              # [可选] 端口跳跃附加监听 UDP 端口集合（最多展开 256 个套接字） [含 < 1024 端口时需 root / CAP_NET_BIND_SERVICE]
  #   quic:                                     # QUIC 传输与拥塞控制参数
  #     congestion: bbr                         # 拥塞算法：bbr（默认）| cubic | reno | brutal | force-brutal
  #     bbr-profile: standard                   # BBR 调优档位（仅 congestion: bbr 有效）：standard（默认）| aggressive | conservative
  #     # congestion: brutal                    # [变体] 恒定速率 Brutal（或 force-brutal 忽略对端下行上限；须删除上方 congestion/bbr-profile，且不可配 cwnd）
  #     # brutal:                               # Brutal 速率参数（仅 congestion: brutal / force-brutal 有效）
  #     #   up: 64 Mbps                         # 本端发送目标带宽（force-brutal 必填；brutal 模式下 up/down 至少填一项）
  #     #   down: 32 Mbps                       # 通告给对端的本端接收带宽上限
  #     #   disable-loss-compensation: false    # 是否关闭丢包速率补偿（默认 false，最多补偿 60% 丢包，即 2.5 倍速率）
  #     init-stream-receive-window: 1048576     # 单流初始接收窗口字节数（0 用默认，非零 >= 16384 且 <= max）
  #     max-stream-receive-window: 1048576      # 单流最大接收窗口字节数（0 用默认，非零 >= 16384）
  #     init-connection-receive-window: 8388608 # 连接初始接收窗口字节数（0 用默认，非零 >= 16384 且 <= max）
  #     max-connection-receive-window: 8388608  # 连接最大接收窗口字节数（0 用默认，非零 >= 16384）
  #     max-idle-timeout: 30                    # 空闲超时秒数（4..=120，0 取默认 30）
  #     keep-alive-period: 10                   # 心跳帧间隔秒数（2..=60，0 关闭）
  #     max-incoming-streams: 128               # 单连接允许对端并发打开的双向流上限（8..=1073741824）
  #     # cwnd: 32                              # [可选] 初始拥塞窗口包数（4..=20000，0 用默认；不可与 brutal/force-brutal 同用）
  #     # udp-mtu: 1350                         # [可选] QUIC UDP 载荷 MTU 上限（1200..=1452，启用 obfs 时上限减 8 字节）
  #     disable-path-mtu-discovery: false       # 是否禁用路径 MTU 探测（默认 false）
  #     disable-gso: false                      # 是否禁用 UDP GSO 批量发包卸载（默认 false）
  #     disable-chrome-parrot: true             # Chrome QUIC 指纹模拟开关（仅客户端支持开启，服务端须保持 true 或省略）

  # - name: local-tuic                          # [可选] TUIC v5（QUIC）入站
  #   type: tuic                                # 入站协议类型：tuic
  #   listen: '127.0.0.1:17898'                 # 监听 UDP 地址与端口（支持端口列表/区间） [端口 < 1024 需 root / CAP_NET_BIND_SERVICE]
  #   # interface-name: eth0                    # [可选] 绑定 UDP 监听套接字到指定网卡 [需 root / CAP_NET_RAW]
  #   users:                                    # 客户端认证用户列表（至少一项，uuid 不可重复）
  #     - uuid: '<用户 UUID>'                   # 用户 UUID（必填）
  #       password: '<口令>'                    # 用户口令（可选，默认空字符串）
  #       # name: alice                         # [可选] 计费/规则用户名标识
  #     # - user: alice                         # [变体] 引用全局 users 中的用户 uuid 与 password
  #   allow-udp: true                           # 是否允许转发 UDP（默认 true，自动适应 native Datagram / quic 单向流 / UoT）
  #   udp-idle-timeout: 60s                     # UDP 会话空闲超时（整数秒或如 30s/1m 时长字符串，默认 60s）
  #   auth-timeout: 3s                          # 客户端完成认证的超时上限（默认 3s）
  #   congestion-control: cubic                 # QUIC 拥塞控制算法：cubic（默认）| bbr | new_reno
  #   zero-rtt-handshake: false                 # 是否允许 QUIC 0-RTT 握手（默认 false）
  #   ext:
  #     send-earlydata: false                   # 接受首包中的数据（默认 false）
  #   heartbeat: 10s                            # TUIC 心跳帧发送间隔（默认 10s）
  #   idle-timeout: 30s                         # QUIC 连接空闲关闭超时（默认 30s）
  #   # keep-alive-period: 10s                  # [可选] QUIC 传输层保活间隔（0 或省略为关闭）
  #   stream-receive-window: 8MiB               # 单流接收窗口（整数字节或带单位字符串，默认 8MiB）
  #   connection-receive-window: 20MiB          # 连接级接收窗口（整数字节或带单位字符串，默认 20MiB）
  #   max-concurrent-streams: 1024              # 单连接允许对端同时打开的最大流数（默认 1024）
  #   # initial-packet-size: 1200               # [可选] 初始 QUIC 包大小（>= 1200）
  #   disable-path-mtu-discovery: false         # 是否关闭路径 MTU 探测（默认 false）
  #   tls:                                      # 服务端 TLS 证书配置（必填，字段同 local-hy2.tls）
  #     alpn: [h3]                              # 可选 ALPN 列表（默认不限制，建议与客户端一致如 [h3]）
  #     # client-ca-file: ./certs/client-ca.pem # [可选] 开启客户端证书校验（mTLS）的 CA 文件（或内联 client-ca）
  #     certs:                                  # 服务端证书列表（至少一项）
  #       - cert-file: ./certs/fullchain.pem    # 证书链 PEM 路径（或内联 cert）
  #         key-file: ./certs/key.pem           # 私钥 PEM 路径（或内联 key）

  # - name: local-anytls                        # [可选] AnyTLS（TCP/TLS 多路复用与长度填充）入站
  #   type: anytls                              # 入站协议类型：anytls
  #   listen: '127.0.0.1:17889'                 # 监听 TCP 地址与端口（支持端口列表/区间） [端口 < 1024 需 root / CAP_NET_BIND_SERVICE]
  #   # interface-name: eth0                    # [可选] 绑定监听套接字到指定网卡 [需 root / CAP_NET_RAW]
  #   users:                                    # 客户端认证用户列表（至少一项，password 不可重复）
  #     - password: '<口令>'                    # 客户端认证口令（必填）
  #       # name: alice                         # [可选] 计费/规则用户名标识
  #     # - user: alice                         # [变体] 引用全局 users 中的用户 password
  #   allow-udp: true                           # 是否允许经 UoT 转发 UDP（默认 true）
  #   tfo: false                                # 是否启用 TCP Fast Open（true / false / auto）（默认 false）
  #   # tcp-congestion:                         # [可选] 已接受 TCP 连接拥塞控制（仅 Linux/Android，字段同 direct.tcp-congestion）
  #   #   algorithm: bbr                        # 拥塞算法：bbr（默认）| brutal | system
  #   # padding-scheme:                         # [可选] 下发给客户端的自定义填充规则行（省略使用协议默认规则）
  #   #   - 'stop=8'
  #   #   - '0=30-30'
  #   #   - '1=100-400'
  #   # fallback: '127.0.0.1:8080'              # [可选] 认证失败时透明转发的回落地址（'host:port' 或 { server, port }，省略直接断开）
  #   # fallback-for-alpn:                      # [可选] 按协商出的 ALPN 选择回落地址（须配置 tls）
  #   #   h2: '127.0.0.1:8081'
  #   tls:                                      # 服务端 TLS 配置（省略时为明文，仅用于前置 TLS 反代之后）
  #     # alpn: [h2, http/1.1]                  # [可选] ALPN 协议列表
  #     # client-ca-file: ./certs/client-ca.pem # [可选] mTLS 客户端根证书文件（或内联 client-ca）
  #     certs:                                  # 服务端证书列表（至少一项）
  #       - cert-file: ./certs/fullchain.pem    # 证书链 PEM 路径（或内联 cert）
  #         key-file: ./certs/key.pem           # 私钥 PEM 路径（或内联 key）

  # - name: local-tsubasa                       # [可选] Tsubasa v2 入站（需编译期启用 --features tsubasa）
  #   type: tsubasa                             # 入站协议类型：tsubasa
  #   listen: '0.0.0.0:443'                     # 监听地址（UDP / Linux FakeTCP）
  #   password: '<共享口令>'                    # 共享口令（或配置 users: [{ name, password }]）
  #   transport: auto                           # 传输层：udp（默认）| faketcp | auto（faketcp/auto 仅限 Linux）[需 CAP_NET_RAW + CAP_NET_ADMIN]
  #   look: quic                                # 伪装模式：none（默认）| quic | tls（服务端自动识别客户端封装）
  #   look-site: 'cover.example.org:443'        # [可选，与 http-target 互斥] 陌生 UDP/TCP 探测流量无损回落目标（省略时采用客户端声明的公共 SNI:443）
  #   # http-target:                            # [可选，代替 look-site，要求 look 为 quic 或 tls] 用自己的证书接待陌生人（UDP 为 HTTP/3，FakeTCP 为 TLS，transport: auto 时两边均回应），反代普通 HTTP 网站
  #   #   dest: '127.0.0.1:8080'                # HTTP 网站，host:port、本地端口或 Unix 套接字（必填）
  #   #   cert-file: ./certs/cover.crt          # 证书链 PEM 文件路径（或内联 cert 行数组，必填）
  #   #   key-file: ./certs/cover.key           # 私钥 PEM 文件路径（或内联 key 行数组，必填）
  #   #   host: cover.example.org               # [可选] 改写请求的 Host 头
  #   #   alpn: [h2, http/1.1]                  # [可选] FakeTCP TLS 的 ALPN（默认 [h2, http/1.1]）
  #   allow-udp: true                           # 是否允许转发 UDP（默认 true）

  # - name: local-wg                            # [可选] WireGuard 入站（用户态运行，不创建网卡）
  #   type: wireguard                           # 入站协议类型：wireguard
  #   listen: '0.0.0.0:51820'                   # 监听地址（UDP）
  #   private-key: '<服务端私钥>'               # 服务端私钥（wg genkey）
  #   mtu: 1420                                 # 隧道 MTU（1280..=9000，默认 1420）
  #   forward-icmp: blackhole                   # ping 处理方式：blackhole（默认）| local | route
  #   fullcone: false                           # 是否启用 Fullcone NAT（默认 false）
  #   peers:                                    # 客户端列表（至少一项）
  #     - public-key: '<客户端公钥>'            # 客户端公钥
  #       allowed-ips: [10.0.0.2/32]            # 客户端的隧道地址，其他源地址会被丢弃
  #       preshared-key: '<Base64 密钥>'        # [可选] 预共享密钥（wg genpsk）
  #       persistent-keepalive: 0               # 保活间隔（秒，默认 0，不发送）

  # - name: local-lfp                           # [可选] LFP 入站（由内核转发 IP 数据包，仅 Linux）[需要 CAP_NET_ADMIN]
  #   type: lfp                                 # 入站协议类型：lfp
  #   listen: '0.0.0.0:443'                     # 监听地址
  #   users:                                    # 用户列表（至少一项）
  #     - uuid: '<用户 UUID>'                   # 用户 UUID（也可写 user: alice 引用全局用户）
  #   pool: [10.213.0.0/16]                     # 隧道使用的内网地址段（默认 [10.213.0.0/16]，可再加一个 IPv6 网段）
  #   allow-private: false                      # 是否允许客户端访问服务端的内网（默认 false）
  #   unsent-buffer: 48KiB                      # 外层套接字中未发送数据的上限（默认 48KiB，范围 4KiB-4MiB）
  #   transport: { type: tcp }                  # 传输层，写法同 VLESS 入站（reality 不支持 flow 和 ext）

  # - name: local-vless                         # [可选] VLESS 入站（支持 DirTLS REALITY、标准 REALITY、TLS、WS、WSS、TCP、ADTP）
  #   type: vless                               # 入站协议类型：vless
  #   listen: '127.0.0.1:17894'                 # 监听地址与端口（adtp-udp / adtp-udp-obfs / adtp-udp-quic 为 UDP，adtp-ftcp 为 Fake-TCP，其余为 TCP） [端口 < 1024 需 root / CAP_NET_BIND_SERVICE]
  #   # interface-name: eth0                    # [可选] 绑定监听套接字到指定网卡 [需 root / CAP_NET_RAW]
  #   decryption: none                          # VLESS 内层解密：none（默认）或 mlkem768x25519plus.native.600s.<服务端私钥...> 后量子加密
  #   allow-udp: true                           # 是否允许 XUDP / VLESS Mux 转发 UDP（默认 true）
  #   users:                                    # 授权用户列表（至少一项）
  #     - uuid: '<用户一 UUID>'                 # 用户 VLESS UUID（也可写 user: alice 引用全局用户）
  #     - uuid: '<用户二 UUID>'                 # 第二个用户 VLESS UUID
  #       transconf-override:                   # [可选] 单用户 Vision 参数覆盖（仅 reality 支持）
  #         flow: xtls-rprx-vision              # 覆盖流控模式（xtls-rprx-vision，或 '' 关闭 Vision）
  #         ext:                                # [可选] 不与主流协议兼容的参数（需要 Vision）
  #           vision-seed:                      # 覆盖该用户的 Vision 填充种子
  #             packets: 1                      # 填充阶段处理包数（1..=64）
  #   transport:                                # 传输层配置（省略时默认裸 tcp）
  #     type: reality                           # 传输类型：reality（ext.dirtls 启用 DirTLS；连接标准 Xray 时删去 ext）
  #     config:                                 # REALITY + Vision 服务端参数
  #       tfo: false                            # 是否启用 TCP Fast Open（true / false / auto）（默认 false）
  #       flow: xtls-rprx-vision                # 流控模式：省略（不使用 Vision，永不直传）| xtls-rprx-vision
  #       server-name: cover.example.org        # 允许的单个借用 SNI 域名（与 server-names 二选一）
  #       # server-names: [cover.example.org, alt.example.org] # [变体] 允许的多个借用 SNI 域名列表（须删除 server-name）
  #       target: 'cover.example.org:443'       # 握手回落与证书模板借用的真实目标地址
  #       private-key: '<X25519 服务端私钥>'    # REALITY X25519 服务端私钥（Base64URL）
  #       # mldsa65-seed: '<ML-DSA-65 种子>'    # [可选] 后量子证书验签 32 字节 Base64URL 种子（不可与 private-key 相同）
  #       short-ids: ['<短标识一>', '']         # 允许的 short-id 列表（偶数位十六进制，0..=16 字符，最多 16 项；与 short-id 二选一）
  #       # short-id: '<单个短标识>'            # [变体] 单个允许的 short-id（须删除 short-ids）
  #       max-time-diff: 60000                  # 客户端时间戳最大允许偏差毫秒数（可选）
  #       ver-limit:                            # [可选] 客户端版本号准入限制（不满足时透明回落 target）
  #         enable: true                        # 是否启用版本检查（默认 true）
  #         min: '1.8.0'                        # 最低允许客户端版本（1..=3 段 0..=255 十进制）
  #         max: '26.3.27'                      # 最高允许客户端版本
  #       xver: 0                               # 回落 target 时的 PROXY protocol 版本：0 关闭（默认）| 1 | 2
  #       fallbacks:                            # [可选] 按 SNI / ALPN / 首包路径分流的自定义回落目标列表
  #         - name: cover.example.org           # 可选匹配 SNI 域名（省略则不限 SNI）
  #           # alpn: h2                        # [可选] 匹配 TLS ALPN 协议名
  #           # path: /                         # [可选] 匹配明文首包路径前缀（须以 / 开头）
  #           dest: '127.0.0.1:8443'            # 回落转发目标地址（host:port 或 unix 路径）
  #           xver: 1                           # 该回落项的 PROXY protocol 版本：0（默认）| 1 | 2
  #           rxcap:                            # [可选] 回落连接客户端上行限速
  #             after: 64 KiB                   # 免限速初始字节阈值
  #             rate: 1 MiB/s                   # 持续限速速率（支持 B..TiB/s 或 bps..Tbps）
  #             burst-rate: 2 MiB/s             # 突发令牌桶速率
  #           txcap:                            # [可选] 回落连接服务端下行限速
  #             after: 64 KiB                   # 免限速初始字节阈值
  #             rate: 16 Mbps                   # 持续限速速率
  #             burst-rate: 32 Mbps             # 突发令牌桶速率
  #       ext:                                  # [可选] 不与主流协议兼容的参数（需要 Vision）
  #         dirtls:
  #           enable: true                      # 是否启用 DirTLS（默认 false）
  #           secret: '<共享拼接密钥>'                # DirTLS 共享密钥（两端相同，关闭 DirTLS 时可保留）
  #         vision-seed:                        # [可选] XTLS Vision 握手期长度与时序填充参数
  #           packets: 2                        # 填充处理的初始数据包数（0..=64）
  #           regular-min: 8                    # 常规包最小随机填充字节数（0..=2048）
  #           regular-max: 16                   # 常规包最大随机填充字节数（regular-min..=2048，默认 256）
  #           long-min: 16                      # 长包最小随机填充字节数（0..=2048）
  #           long-max: 32                      # 长包最大随机填充字节数（long-min..=2048，默认 512）
  #           delay-min-ms: 0                   # 随机延迟下限毫秒（0..=100）
  #           delay-max-ms: 1                   # 随机延迟上限毫秒（delay-min-ms..=100）
  #           interval-ms: 1                    # 分片发送间隔毫秒（0..=100）
  #           scheme: ['0=128-256', '1=256', 'stop=2'] # 按包序号精确指定帧尺寸区间与停止包数（0..=63，尺寸 <= 8192）
  #       # tcp-congestion:                     # [可选] 逐连接 TCP 拥塞控制（两端各自独立；省略时 DirTLS 等同 algorithm: bbr，否则保留系统默认）
  #       #   algorithm: bbr                    # 拥塞算法：bbr（默认）| brutal | system
  #       #   prefer: ebpf                      # 实现优先级：ebpf（默认）| kernel（失败时互为回退，均不可用保留系统默认）
  #       #   bbr-profile: standard             # eBPF BBR 档位：conservative | standard（默认）| aggressive | insane
  #       #   warm-start: true                  # 是否启用按路径发送/接收历史学习热启动（默认 true，仅 eBPF 生效）
  #       #   ecn: auto                         # eBPF BBR 对 ECN 标记的响应：auto（默认，按档位）| off（忽略标记）
  #       #   # brutal-rate: 100 Mbps           # [仅 algorithm: brutal 必填] 目标发送速率（500 Kbps..=1 Tbps）
  #       #   # brutal-cwnd-gain: 2.0           # [仅 algorithm: brutal 可选] 窗口增益（0.5..=8.0，默认 2.0）
  #       #   # bbr-overrides:                  # [可选，仅 algorithm: bbr + eBPF] 逐连接覆盖单项参数，省略沿用所选档位，显式 0 生效；不改共享档位，也不受后续 ctl.py set 影响
  #       #   #   startup-pacing-gain: 3.0      # 倍率（<= 16，按 1/256 舍入，结果须 > 0）
  #       #   #   startup-cwnd-gain: 2.25       # 倍率（<= 16，按 1/256 舍入，结果须 > 0）
  #       #   #   drain-gain: 0.35              # 倍率（<= 16，按 1/256 舍入，结果须 > 0）
  #       #   #   cwnd-gain: 2.0                # 倍率（<= 16，按 1/256 舍入，结果须 > 0）
  #       #   #   probe-up-gain: 1.25           # 倍率（<= 16，按 1/256 舍入，结果须 > 0）
  #       #   #   probe-down-gain: 0.75         # 倍率（<= 16，按 1/256 舍入，结果须 > 0）
  #       #   #   full-bw-thresh: 1.25          # 倍率（<= 16，按 1/256 舍入，结果须 > 0）
  #       #   #   extra-acked-gain: 1.0         # 倍率（<= 16，按 1/256 舍入，允许舍入结果为 0）
  #       #   #   full-bw-cnt: 3                # 连续无显著增长的轮数阈值（1..=255）
  #       #   #   startup-loss-pct: 2           # Startup 提前退出的丢包百分比阈值（0..=100）
  #       #   #   loss-thresh-pct: 2            # 稳态非探测期丢包触发门槛百分比（0..=100）
  #       #   #   min-rtt-win-ms: 10000         # 最小 RTT 过滤窗口毫秒数（1..=3600000）
  #       #   #   probe-rtt-ms: 200             # ProbeRTT 维持毫秒数（0..=60000）
  #       #   #   cwnd-min-target: 4            # 最小拥塞窗口下限包数（1..=65535）
  #       #   #   warm-cwnd-cap: 768            # 发送历史热启动窗口上限包数（0..=4294967295；0 取消档位上限）
  #       #   #   warm-rx-cwnd-cap: 32          # 仅接收历史热启动窗口上限包数（0..=4294967295；0 禁止放大）
  #       #   #   warm-pacing-pct: 100          # 热启动起始 pacing 百分比（0..=1000）
  #       #   #   warm-bdp-pct: 100             # 热启动起始 BDP 窗口百分比（0..=1000）
  #       #   #   warm-rounds: 1                # 热启动维持最大轮数（0..=255）
  #       #   #   downgrade-pct: 75             # 触发历史峰值降档的达标百分比阈值（0..=100）
  #       #   #   ecn-classic-cut-pct: 15       # 经典 ECN 每次拥塞事件的在途量降幅（0..=90，0 关闭）
  #       #   #   ecn-factor-pct: 33            # AccECN 降幅系数（0..=100，0 关闭）
  #       #   #   ecn-thresh-pct: 50            # AccECN 结束探测的标记占比（0..=100，0 关闭）
  #   # transport:                              # [变体] 裸 TCP 传输（非 REALITY 传输均须省略 users[].transconf-override）
  #   #   type: tcp                             # 裸 TCP（适合配合 VLESS 后量子 decryption 使用）
  #   # transport:                              # [变体] 明文 WebSocket 传输
  #   #   type: ws                              # WebSocket 传输
  #   #   config:                               # WS 参数
  #   #     path: /ws                           # WebSocket 路径（须以 / 开头，默认 /）
  #   #     headers: { Host: ws.example.org }   # 校验/附加的 HTTP 头
  #   #     max-early-data: 2048                # 可选 0-RTT Early Data 字节上限（1..=65536）
  #   #     early-data-header-name: Sec-WebSocket-Protocol # 承载 Early Data 的请求头名（默认 Sec-WebSocket-Protocol）
  #   # transport:                              # [变体] 标准服务端 TLS 传输
  #   #   type: tls                             # 标准 TLS 传输
  #   #   config:                               # 服务端 TLS 参数（字段结构同 HY2 tls）
  #   #     alpn: [h2, http/1.1]                # 可选 ALPN 协议列表
  #   #     # client-ca-file: ./certs/client-ca.pem # [可选] mTLS 客户端根证书文件（或用内联 client-ca）
  #   #     certs:                              # 服务端证书列表
  #   #       - cert-file: ./certs/fullchain.pem # 证书 PEM 路径（或内联 cert）
  #   #         key-file: ./certs/key.pem       # 私钥 PEM 路径（或内联 key）
  #   #         # server-names: [vless.example.org] # [可选] 指定匹配的 SNI
  #   # transport:                              # [变体] WebSocket over TLS（WSS）传输
  #   #   type: wss                             # WSS 传输
  #   #   config:                               # WSS 参数
  #   #     path: /wss                          # WebSocket 路径（默认 /）
  #   #     headers: { Host: wss.example.org }  # HTTP 头映射
  #   #     # max-early-data: 2048              # [可选] Early Data 字节上限（1..=65536）
  #   #     # early-data-header-name: Sec-WebSocket-Protocol # [可选] Early Data 头名
  #   #     tls:                                # 服务端 TLS 配置（必填）
  #   #       alpn: [http/1.1]                  # ALPN 列表
  #   #       certs:                            # 服务端证书列表
  #   #         - { cert-file: ./certs/fullchain.pem, key-file: ./certs/key.pem } # 证书与私钥路径
  #   # transport:                              # [变体] XHTTP 传输（与 Xray xhttpSettings 字段对齐，kebab-case）
  #   #   type: xhttp                           # XHTTP 传输
  #   #   config:                               # XHTTP 服务端参数（与 Xray splithttp 字段一一对应）
  #   #     host: xhttp.example.org             # [可选] 校验请求 Host
  #   #     path: /xhttp                        # 路径前缀（默认 /）
  #   #     mode: auto                          # auto（默认，接受全部模式）| packet-up | stream-up | stream-one
  #   #     # headers: { X-Custom: value }      # [可选] 自定义响应头
  #   #     # x-padding-bytes: '100-1000'       # [可选] 填充长度范围（整数、'from-to' 或 { from, to }）
  #   #     # x-padding-obfs-mode: false        # [可选] 是否启用增强填充混淆模式
  #   #     # x-padding-key: x_padding          # [可选] 填充字段键名
  #   #     # x-padding-header: Referer         # [可选] 填充所在 HTTP 头名
  #   #     # x-padding-placement: queryInHeader # [可选] 填充位置（queryInHeader | query | header | cookie）
  #   #     # x-padding-method: repeat-x        # [可选] 填充生成方式
  #   #     # uplink-http-method: POST          # [可选] 上行 HTTP 方法
  #   #     # session-id-placement: path        # [可选] Session ID 携带位置（path | query | header | cookie）
  #   #     # session-id-key: ''                # [可选] Session ID 键名
  #   #     # session-id-table: ''              # [可选] Session ID 字符表
  #   #     # session-id-length: '16-32'        # [可选] Session ID 长度范围
  #   #     # seq-placement: path               # [可选] 序号携带位置（path | query | header | cookie）
  #   #     # seq-key: ''                       # [可选] 序号键名
  #   #     # uplink-data-placement: body       # [可选] 上行数据携带位置（body | header | cookie）
  #   #     # uplink-data-key: ''               # [可选] 上行数据键名
  #   #     # uplink-chunk-size: 0              # [可选] 上行分块大小范围
  #   #     # no-grpc-header: false             # [可选] 是否省略 gRPC 风格响应头
  #   #     # no-sse-header: false              # [可选] 是否省略 SSE 响应头
  #   #     # sc-max-each-post-bytes: 1000000   # [可选] 单次 POST 最大字节数范围
  #   #     # sc-min-posts-interval-ms: 30      # [可选] 连续 POST 最小间隔范围（ms）
  #   #     # sc-max-buffered-posts: 30         # [可选] 服务端乱序缓冲最大 POST 数
  #   #     # sc-stream-up-server-secs: '20-80' # [可选] stream-up 服务端单流时长范围（秒）
  #   #     # server-max-header-bytes: 0        # [可选] 服务端单请求最大头部字节数
  #   #     # h2-params:                        # [可选] HTTP/2 服务端调优参数（时长单位为秒）
  #   #     #   max-concurrent-streams: 250     # 最大并发流数
  #   #     #   max-decoder-header-table-size: 4096 # HPACK 解码动态表大小
  #   #     #   max-encoder-header-table-size: 4096 # HPACK 编码动态表大小
  #   #     #   max-read-frame-size: 16384      # 单帧最大读取字节数
  #   #     #   max-receive-buffer-per-connection: 1048576 # 连接级接收窗口
  #   #     #   max-receive-buffer-per-stream: 262144 # 流级接收窗口
  #   #     #   send-ping-timeout: 15           # 发送 PING 超时（秒）
  #   #     #   ping-timeout: 15                # 等待 PING ACK 超时（秒）
  #   #     #   write-byte-timeout: 0           # 兼容字段（保留解析）
  #   #     #   permit-prohibited-cipher-suites: false # 兼容字段（保留解析）
  #   #     tls:                                # [可选] 服务端 TLS（省略为明文 HTTP/1.1 + h2c，可置于反代之后）
  #   #       alpn: [h2, http/1.1]              # ALPN 列表
  #   #       certs:                            # 服务端证书列表
  #   #         - { cert-file: ./certs/fullchain.pem, key-file: ./certs/key.pem } # 证书与私钥路径
  #   # transport:                              # [变体] VLESS over ADTP 多流抗丢包传输
  #   #   type: adtp-udp                        # 传输类型：adtp-udp | adtp-udp-obfs | adtp-udp-quic | adtp-ftcp [需 root]
  #   #   config:                               # ADTP 服务端配置（完整字段同上方 local-ss 的 ADTP transport.config，含 allow-udp-fallback/congestion/path-cache-*）
  #   #     cipher: none                        # 数据面加密算法（默认 none）
  #   #     mode: fec                           # 传输模式：fec（默认）| retransmit
  #   #     startup: normal                     # 发送端启动档位：conservative | normal（默认）| aggressive | insane
  #   #     # startup-overrides: {}             # [可选] 按发送端覆盖单项启动参数（完整 22 项见入站 local-ss）
  #   #     # congestion:                       # [变体，仅 mode: retransmit] 拥塞与热启动参数（同入站 local-ss）
  #   #     #   algo: auto                      # auto（默认）| bbr3 | copa | brutal-guarded | brutal
  #   #     #   warm-start: true                # 本端发送历史热启动（默认 true）
  #   #     #   rx-warm-start: true             # 反向接收历史热启动提示（默认 true）
  #   #     #   ml-startup: false               # ML 动态启动选档（默认 false；开启时禁用 startup-overrides）

outbounds:                                      # 出站节点列表（DIRECT 与 REJECT 始终内置，可在此显式声明或覆盖参数）
  - name: DIRECT                                # 出站名称（覆盖内置 DIRECT 默认行为，也可新建多个不同网卡的 direct 节点）
    type: direct                                # 出站类型：direct（本地直接拨号）
    # interface-name: eth0                      # [可选] 绑定直连出站网卡（SO_BINDTODEVICE，除 reject 外所有出站均支持） [需 root / CAP_NET_RAW]
    # bind-address: '198.51.100.2'              # [可选] 绑定出站单播源 IP（单字符串或 ['198.51.100.2', '2001:db8::2'] 双栈数组，除 reject 外均支持）
    # routing-mark: 2026                        # [可选] 覆盖该出站套接字的防火墙标记 SO_MARK（1..=2147483647，除 reject 外均支持） [需 root / CAP_NET_ADMIN 或 CAP_NET_RAW]
    # rate-limit: { tx: 20Mbps, rx: 100Mbps }   # [可选] 该出站的总速率上限，上传 tx、下载 rx，至少一个（默认不限制，除 reject 外均支持）
    tfo: false                                  # 是否对直连 TCP 启用 TCP Fast Open（true / false / auto）（默认 false）
    # happy-eyeballs:                           # [可选] 双栈并发拨号参数（默认启用）
    #   enable: true                            # 是否开启 Happy Eyeballs（默认 true，false 则串行拨号）
    #   try-delay-ms: 250                       # 下一候选地址并发尝试延迟毫秒数（10..=5000，默认 250）
    #   # ipver-prefer: ipv6                    # [可选] 优先尝试 ipv4 或 ipv6，省略跟随 dns.prefer
    #   interleave: 1                           # 首轮连续交错的同地址族地址个数（1..=8，默认 1）
    #   max-concurrent-try: 4                   # 单次建连最大并发尝试连接数（1..=16，默认 4）
    # tcp-congestion:                           # [可选] 直连 TCP 拥塞控制，只影响本机 → 目标（上传），省略保留系统默认；字段同 VLESS 的 tcp-congestion
    #   algorithm: bbr                          # 拥塞算法：bbr（默认）| brutal | system
    #   bbr-profile: aggressive                 # eBPF BBR 档位：conservative | standard（默认）| aggressive | insane
    #   warm-start: false                       # 直连目标多，关闭可避免挤占共用的热启动历史表（默认 true）

  # - name: LAB                                 # [可选] 实验性直连出站，改变最初几个数据包以规避 DPI；所有选项默认关闭
  #   type: direct-lab                          # 出站类型：direct-lab（同时支持 direct 的绑定、happy-eyeballs 与 tcp-congestion 字段）
  #   tls-record-clienthello-split:             # 将 TLS ClientHello 拆分为多个 TLS 记录
  #     enable: true                            # 默认 false
  #     position: sni-mid                       # 拆分位置：字节数、名称或列表（默认 sni-mid）
  #   tcp-split: true                           # 将第一条消息分为多个 TCP 段发送（默认 false）
  #   tcp-oob: false                            # 插入 1 字节 TCP 紧急数据（默认 false）

  - name: REJECT                                # 出站名称
    type: reject                                # 出站类型：reject（直接拒绝并丢弃连接，不可配置绑定或拨号参数）

  # - name: upstream-http                       # [可选] HTTP 代理出站（支持下挂通用绑定与链式拨号字段）
  #   type: http                                # 出站类型：http
  #   server: http.example.org                  # 上游服务器域名或 IP
  #   port: 8080                                # 上游服务器端口（1..=65535）
  #   # interface-name: eth0                    # [可选] 直拨该上游时绑定网卡 [需 root / CAP_NET_RAW]
  #   # bind-address: ['198.51.100.2', '2001:db8::2'] # [可选] 直拨该上游时绑定源 IP
  #   # routing-mark: 2026                      # [可选] 直拨该上游时覆盖 SO_MARK [需 root / CAP_NET_ADMIN 或 CAP_NET_RAW]
  #   # dialer-proxy: DIRECT                    # [可选] 链式前置拨号节点名或 dialer 组名（省略则本机直拨上游）
  #   # allowed-dialer-group: [pool]            # [可选] 限定 REST API /dialers 允许动态切换到的 dialer 组名白名单（[] 禁止动态覆盖）
  #   auth:                                     # [可选] Basic 认证凭据（与 user 引用互斥）
  #     username: '<用户名>'                     # Basic 用户名
  #     password: '<口令>'                       # Basic 口令
  #   # user: alice                             # [变体] 引用全局 users 用户凭据（须删除 auth）

  # - name: upstream-https                      # [可选] HTTPS 代理出站
  #   type: https                               # 出站类型：https
  #   server: https.example.org                 # 上游服务器域名或 IP
  #   port: 443                                 # 上游服务器端口
  #   # auth: { username: '<用户名>', password: '<口令>' } # [可选] Basic 认证凭据（或改用 user: alice）
  #   tls:                                      # [可选] 客户端 TLS 参数
  #     server-name: https.example.org          # TLS SNI 校验主机名（省略时默认取 server）
  #     ca-file: ./certs/ca.pem                 # 自定义根证书 PEM 路径（省略时使用内置公共根证书）

  # - name: upstream-socks                      # [可选] SOCKS5 代理出站（支持 TCP 与 UDP）
  #   type: socks5                              # 出站类型：socks5
  #   server: socks.example.org                 # 上游服务器域名或 IP
  #   port: 1080                                # 上游服务器端口
  #   # auth: { username: '<用户名>', password: '<口令>' } # [可选] SOCKS5 用户名与口令（或改用 user: alice）

  # - name: upstream-ss                         # [可选] Shadowsocks 出站
  #   type: ss                                  # 出站类型：ss
  #   server: ss.example.org                    # 上游服务器域名或 IP
  #   port: 8388                                # 上游服务器端口
  #   cipher: chacha20-ietf-poly1305            # 算法：标准 aes-128-gcm | aes-256-gcm | chacha20-ietf-poly1305；Calibox 专有 none | plain | chacha8-lite | chacha8-ietf-poly1305 | chacha12-ietf-poly1305
  #   password: '<口令>'                        # 共享口令（none/plain 可留空；或改用 user: alice）
  #   allow-udp: true                           # 是否启用 UDP 转发（默认 true）
  #   udp-over-tcp: false                       # 是否走 UoT 封装 UDP：false（默认；adtp-* 走原生 ADTP Datagram）| true | 1 | 2 | { enabled: true, version: 2 }
  #   # udp-over-tcp-version: 2                 # [可选] 配合 udp-over-tcp: true 指定协议版本：1 | 2（默认 2）
  #   # tcp-congestion:                         # [可选] 出站 TCP 连接拥塞控制（支持 tcp / tcp-plug-obfs / ws-plug-v2ray 含 UoT，省略保留系统默认；字段同 direct.tcp-congestion，不可与 tcp-plug-sip003 或 adtp-* 同用）
  #   #   algorithm: bbr                        # 拥塞算法：bbr（默认）| brutal | system
  #   # transport:                              # [可选] 统一客户端传输层（省略时默认 type: tcp）
  #   #   type: tcp-plug-obfs                   # [变体] 内置 simple-obfs 客户端混淆传输
  #   #   config: { mode: http, host: cover.example.org, uri: / } # simple-obfs 客户端参数（mode 可选 http | tls）
  #   # transport:                              # [变体] 内置 v2ray-plugin WebSocket / WSS 客户端传输
  #   #   type: ws-plug-v2ray                   # 传输类型：ws-plug-v2ray
  #   #   config:                               # v2ray-plugin 客户端参数
  #   #     mode: websocket                     # 传输模式：固定 websocket（默认 websocket）
  #   #     host: ws.example.org                # HTTP Host 与默认 TLS SNI
  #   #     path: /ws                           # WebSocket 路径（默认 /）
  #   #     tls: true                           # 是否启用 WSS（默认 false）
  #   #     headers: {}                         # 自定义附加 HTTP 请求头映射
  #   #     disable-cert-verify: false          # 是否跳过服务端证书校验（默认 false）
  #   #     mux: false                          # 是否启用插件 mux（内置实现仅支持并默认 false）
  #   # transport:                              # [变体] 外部独立进程 SIP003 客户端插件传输（与 dialer-proxy、bind-address/interface-name、tcp-congestion 互斥）
  #   #   type: tcp-plug-sip003                 # 传输类型：tcp-plug-sip003
  #   #   config: { plugin: /usr/local/bin/custom-sip003, opts: 'client;mode=custom' }
  #   # transport:                              # [变体] 承载于 ADTP 客户端传输层（与 dialer-proxy、tcp-congestion 互斥）
  #   #   type: adtp-udp                        # 传输类型四选一：adtp-udp（标准 UDP）| adtp-udp-obfs（用 obfs-password 加扰整个报文的 UDP，无需特权）| adtp-udp-quic（外形为 QUIC，必须设置 sni、psk 且 cipher 不为 none）| adtp-ftcp（Fake-TCP，仅支持 Linux 和 Windows，方式由 ftcp-mode 选择）[需 root / 管理员或 ftcp-mode 所列权限]
  #   #   config:                               # ADTP 客户端配置
  #   #     cipher: none                        # 数据面加密：none（默认）| auto | auto-fast | chacha20-poly1305 | aes-128-gcm | chacha8-poly1305 | chacha12-poly1305 | chacha8-lite
  #   #     # psk: '<64位hex或Base64>'          # [可选] 32 字节预共享密钥（cipher != none 时必填）
  #   #     # sni: www.example.com              # [仅 adtp-udp-quic，必填] 伪装的 ClientHello 中的服务器名
  #   #     # obfs-password: '<口令>'         # [仅 adtp-udp-obfs，必填] 加扰口令，4-4096 字节，两端一致
  #   #     # server-addr: '192.0.2.20:8443'    # [可选] 直接连接该 IP:port，忽略节点顶层 server 与 port
  #   #     # bind-addr: '0.0.0.0:0'            # [可选] 本地绑定地址与源端口
  #   #     # ftcp-mode: auto                   # [可选，仅 adtp-ftcp] auto（默认，依次尝试 raw、driver、tun；Windows 仅支持 driver）| raw [Linux 5.12+，需 CAP_NET_RAW + CAP_NET_ADMIN] | driver [Linux 5.10+ 需 CAP_BPF + CAP_NET_ADMIN；Windows 需管理员及同目录 WinDivert 或 ftcp-win.sys] | tun [仅 Linux，需 CAP_NET_ADMIN 和 /dev/net/tun] | 数组，如 [driver, raw]，从前到后尝试
  #   #     # driver-type: default              # [可选，仅 ftcp-mode 可能选中 driver 时] 驱动类型：default（默认，Linux 用 eBPF，Windows 用 WinDivert 或 ftcp-win.sys）| ebpf（仅 Linux）
  #   #     # driver-iface: eth0                # [可选，仅 Linux 且 ftcp-mode 可能选中 driver 时] eBPF 挂载的物理网卡名（省略时按路由自动探测）[需 root]
  #   #     # ebpf-object: built-in             # [可选，仅 Linux 且 ftcp-mode 可能选中 driver 时] eBPF 对象：built-in（默认，内置 adtp_mimic.o）或自定义 .o 路径 [需 root]
  #   #     # tun-name: adtp0                   # [可选，仅 ftcp-mode 可能选中 tun 时] ADTP 专用 TUN 网卡名（省略时自动生成）[需 root]
  #   #     # tun-ip: '100.127.250.1/30'        # [可选，仅 ftcp-mode 可能选中 tun 时] 专用 TUN 点对点 CIDR（IP/xx，禁止 0.0.0.0：斜杠前赋给内核 TUN，相邻主机 IP 供用户态 Fake-TCP 栈使用；省略自动分配）[需 root]
  #   #     # tfo: false                          # [可选，仅 adtp-ftcp / adtp-ftcp-tls] TCP Fast Open（true / false / auto），把握手和首包数据放进 SYN，两端都要开启（默认 false）
  #   #     send-earlydata: true                # 是否启用客户端 0-RTT 首包发送（默认 true，adtp-udp-quic 默认 false）
  #   #     mode: fec                           # 传输模式：fec（默认）| retransmit
  #   #     dial: 0                             # 修复包多少（-100..=100，默认 0；负值多发、少等待，正值少发；仅 mode: fec 允许非 0；由客户端决定）
  #   #     startup: normal                     # 发送端启动档位：conservative | normal（默认）| aggressive | insane
  #   #     # startup-overrides:                # [可选] 按发送端覆盖单项启动参数（要求 auto/bbr3 且 ml-startup: false；省略沿用 startup 档位，未知字段报错）
  #   #     #   # --- 通用（2 项，FEC / Retransmit 均可用）---
  #   #     #   initial-cwnd-kib: 32            # 首批拥塞窗口 KiB（6..=1024）
  #   #     #   initial-pacing-mib-s: 80        # 初始发送速率 MiB/s（1..=1024）
  #   #     #   # --- 仅 mode: retransmit（12 项）---
  #   #     #   # ack-growth-percent: 150       # 每确认 1 字节的窗口增量百分比（1..=800，100 = 1.0x）
  #   #     #   # warm-cap-kib: 1024            # 发送历史热启动窗口上限 KiB（6..=32768，须 >= 最终初始窗口）
  #   #     #   # probe-limit-percent: 110      # 冷启动 ACK 间距限速系数百分比（0..=400；0 关闭限速）
  #   #     #   # retx-warm-percent: 80         # 本端发送历史速率缩放百分比（1..=100）
  #   #     #   # retx-warm-bdp-percent: 90     # 本端发送历史 BDP 窗口百分比（1..=200）
  #   #     #   # retx-warm-cap-mb-s: 100       # 本端发送历史速率上限 MB/s（1..=1024）
  #   #     #   # retx-pacing-gain-percent: 250 # BBR3 STARTUP pacing 增益百分比（100..=800）
  #   #     #   # retx-cwnd-gain-percent: 220   # BBR3 STARTUP cwnd 增益百分比（100..=800）
  #   #     #   # retx-progress-percent: 115    # STARTUP 带宽增长判定门槛百分比（101..=200）
  #   #     #   # retx-stall-rounds: 4          # STARTUP 增长不足退出轮数（1..=32）
  #   #     #   # retx-flight-limit-percent: 150 # STARTUP 在途量上限百分比（0..=800；0 不额外限制）
  #   #     #   # retx-early-brake: true        # 提前排队刹车开关（bool）
  #   #     # fec:                              # [可选] FEC 细粒度配置
  #   #     #   policy: auto                    # 冗余策略：auto（默认）| fixed | off
  #   #     #   max-window: 64                  # 最大编码窗口包数（1..=64，默认 64）
  #   #     #   fixed-redundancy-bps: 2000      # 固定冗余基点（0..=10000，默认 2000 = 20%）
  #   #     # congestion:                       # [变体] 纯重传拥塞控制配置（仅 mode: retransmit 允许配置）
  #   #     #   algo: bbr3                      # 拥塞算法：auto（默认）| bbr3 | copa | brutal-guarded | brutal
  #   #     #   warm-start: true                # 是否启用本端发送历史热启动（默认 true）
  #   #     #   rx-warm-start: true             # 是否启用反向接收历史热启动提示（默认 true）
  #   #     #   ml-startup: false               # 是否启用 ML 动态启动选档（默认 false；开启时禁用 startup-overrides）
  #   #     #   up-bps: 13107200                # brutal / brutal-guarded 发送速率（B/s，默认 13107200）
  #   #     #   guard-delay-ms: 45              # brutal-guarded 时延护栏毫秒数（1..=5000，默认 45）
  #   #     max-rate-bps: 0                     # 本端发送速率上限（字节/秒，0 表示不限制，非零范围 16384..=400000000，默认 0）
  #   #     mtu: { initial: 1380, max: 1460 }   # 初始（默认 1380）与最大 MTU（默认 1460，范围 1200..=9000）
  #   #     # perf: { profile: balanced, gf256-fec: auto, checksum: auto, conn-window: 4194304, stream-window: 1048576, fec-max-window: 32, replay-window-packets: 2048 } # [可选] 单节点按字段覆盖全局 perf
  #   #     max-streams: 256                    # 单 ADTP 连接并发流上限（>= 1，默认 256）
  #   #     max-pool-connections: 1             # 客户端底层 ADTP 连接池并发连接数（>= 1，默认 1）
  #   #     sockets: 1                          # 单连接并行本地套接字数（1..=8，支持所有 adtp-* 载体，默认 1）
  #   #     hop-interval-sec: 0                 # 端口跳跃间隔秒数（0 关闭，或 5..=3600，默认 0；支持 udp 与 ftcp）
  #   #     # hop-ports: '8443,20000-20100'     # [可选] 目的端口集合（需 hop-interval-sec >= 5 或 sockets > 1）
  #   #     keepalive-interval-sec: 15          # 保活间隔秒数（5..=120，默认 15）
  #   #     idle-timeout-sec: 120               # 空闲断连超时秒数（>= keepalive-interval-sec，默认 120）
  #   #     handshake-timeout-ms: 5000          # 握手超时毫秒数（>= 100，默认 5000）
  #   #     path-cache-capacity: 256            # 按服务端 IP 缓存路径参数容量（0 禁用，默认 256）
  #   #     path-cache-ttl-secs: 1800           # 路径缓存过期秒数（默认 1800）

  # - name: upstream-ss2022                     # [可选] Shadowsocks 2022 出站
  #   type: ss2022                              # 出站类型：ss2022
  #   server: ss2022.example.org                # 上游服务器域名或 IP
  #   port: 8389                                # 上游服务器端口
  #   cipher: 2022-blake3-aes-256-gcm           # 算法：标准 2022-blake3-aes-128-gcm | 2022-blake3-aes-256-gcm | 2022-blake3-chacha20-poly1305；Calibox 专有 2022-blake3-none | 2022-blake3-chacha8-lite | 2022-blake3-chacha8-poly1305 | 2022-blake3-chacha12-poly1305
  #   password: '<Base64 密钥>'                  # 单个 Base64 主密钥（或改用 user: alice）
  #   allow-udp: true                           # 是否启用 UDP 转发（默认 true）
  #   # udp-over-tcp / transport:               # [可选] UoT 与统一传输层（tcp | tcp-plug-obfs | ws-plug-v2ray | tcp-plug-sip003 | adtp-udp | adtp-udp-obfs | adtp-udp-quic | adtp-ftcp，字段同 upstream-ss）

  # - name: upstream-hy2                        # [可选] Hysteria 2 出站
  #   type: hy2                                 # 出站类型：hy2
  #   server: hy2.example.org                   # 上游服务器域名或 IP
  #   port: 443                                 # 上游主 UDP 端口
  #   password: '<认证口令>'                    # 认证口令（或改用 user: alice 引用全局用户）
  #   tls:                                      # 到服务器的 TLS 设置（可选）
  #     server-name: hy2.example.org            # TLS SNI 主机名（可选，省略时取 server）
  #     # ca-file: ./certs/ca.pem               # [可选] 自定义服务端根证书 PEM 路径（与 disable-cert-verify: true 互斥）
  #     # alpn: [h3]                            # [可选] 自定义 TLS ALPN 列表（默认 [h3]）
  #     # client-cert-file: ./certs/client.pem  # [可选] mTLS 客户端证书文件路径（须与 client-key-file 成对，或用内联 client-cert / client-key）
  #     # client-key-file: ./certs/client.key   # [可选] mTLS 客户端私钥文件路径
  #     # client-cert: ['<客户端证书 PEM 行>']  # [变体] 内联 mTLS 客户端证书 PEM 各行（与 client-cert-file 互斥）
  #     # client-key: ['<客户端私钥 PEM 行>']   # [变体] 内联 mTLS 客户端私钥 PEM 各行（与 client-key-file 互斥）
  #     # ech-config: '<Base64 ECHConfigList>'  # [可选] TLS Encrypted Client Hello 配置（启用后自动停用 Chrome Parrot）
  #     # disable-cert-verify: false            # [可选] 是否跳过服务端证书校验（默认 false，true 与 ca 互斥）
  #     # pin-sha256: '<叶证书 SHA-256 摘要>'   # [可选] 附加校验服务端叶证书 DER 的 SHA-256 十六进制指纹
  #   # security:                               # [可选] UDP 混淆配置（默认 { type: none }）
  #   #   type: obfs                            # 启用 Salamander 混淆
  #   #   config:                               # Salamander 参数
  #   #     type: salamander                    # 混淆方式：salamander | header
  #   #     password: '<混淆口令>'              # 4..=4096 字节共享混淆口令
  #   #     header: srtp                        # [可选] 模仿其他协议的包头：srtp | wechat | dtls | utp | wireguard
  #   #     max-packet-size: 1350               # 可选外层最大 UDP 包长（1208..=65507）
  #   allow-udp: true                           # 是否启用 QUIC Datagram 转发 UDP（默认 true）
  #   ext:                                      # [可选] 超出 Hysteria 2 基本协议的参数
  #     send-earlydata: false                   # 是否启用 QUIC 0-RTT（默认 false；开启后自动关闭 Chrome Parrot）
  #     # hop-ports: '443,20000-20010'          # [可选] 客户端端口跳跃目标端口集合
  #     # hop-interval: 30                      # [可选] 端口跳跃切换间隔秒数（>= 5，默认 30，须配合 hop-ports）
  #   quic:                                     # QUIC 拥塞与窗口调优（完整字段与范围同入站 local-hy2.quic）
  #     congestion: bbr                         # 拥塞算法：bbr（默认）| cubic | reno | brutal | force-brutal
  #     bbr-profile: aggressive                 # BBR 档位：standard（默认）| aggressive | conservative
  #     init-stream-receive-window: 1048576     # 单流初始接收窗口字节数
  #     max-stream-receive-window: 1048576      # 单流最大接收窗口字节数
  #     init-connection-receive-window: 8388608 # 连接初始接收窗口字节数
  #     max-connection-receive-window: 8388608  # 连接最大接收窗口字节数
  #     max-idle-timeout: 30                    # 空闲超时秒数（启用 Chrome Parrot 时握手期通告 30s）
  #     keep-alive-period: 10                   # 心跳间隔秒数
  #     max-incoming-streams: 128               # 最大并发入向双向流数
  #     disable-path-mtu-discovery: false       # 是否禁用 PMTU 探测（默认 false）
  #     disable-gso: false                      # 是否禁用 UDP GSO（默认 false）
  #     disable-chrome-parrot: false            # 是否禁用 Chrome QUIC 握手参数模拟（客户端默认 false 即开启模拟）

  # - name: upstream-tuic                       # [可选] TUIC v5（QUIC）出站（支持通用绑定与 dialer-proxy 字段）
  #   type: tuic                                # 出站类型：tuic
  #   server: tuic.example.org                  # 上游服务器域名或 IP
  #   port: 443                                 # 上游服务器 UDP 端口（1..=65535）
  #   uuid: '<用户 UUID>'                       # 用户 UUID（或改用 user: alice 引用全局用户）
  #   password: '<认证口令>'                    # 用户口令（可选，默认空字符串；与 user 引用互斥）
  #   allow-udp: true                           # 是否启用 UDP 转发（默认 true）
  #   udp-relay-mode: native                    # UDP 转发模式：native（默认，QUIC Datagram）| quic（每包单向流）；与 udp-over-stream: true 互斥
  #   # udp-over-stream: false                  # [变体] 是否通过单条双向流（UoT）转发 UDP（默认 false；设为 true 时须省略 udp-relay-mode）
  #   # udp-over-stream-version: 2              # [可选] 配合 udp-over-stream: true 指定协议版本：1 | 2（默认 2）
  #   congestion-control: cubic                 # QUIC 拥塞控制算法：cubic（默认）| bbr | new_reno
  #   zero-rtt-handshake: false                 # 是否启用 QUIC 0-RTT 握手（默认 false）
  #   ext:
  #     send-earlydata: false                   # 重连时随首包发送数据（默认 false）
  #   heartbeat: 10s                            # TUIC 心跳帧间隔（整数秒或时长字符串，默认 10s）
  #   idle-timeout: 30s                         # QUIC 连接空闲关闭超时（默认 30s）
  #   # keep-alive-period: 10s                  # [可选] QUIC 传输层保活间隔（0 或省略为关闭）
  #   stream-receive-window: 8MiB               # 单流接收窗口（默认 8MiB）
  #   connection-receive-window: 20MiB          # 连接级接收窗口（默认 20MiB）
  #   max-concurrent-streams: 1024              # 单连接允许对端并发打开的最大流数（默认 1024）
  #   # initial-packet-size: 1200               # [可选] 初始 QUIC 包大小（>= 1200）
  #   disable-path-mtu-discovery: false         # 是否关闭路径 MTU 探测（默认 false）
  #   tls:                                      # 到服务器的 TLS 设置（可选）
  #     server-name: tuic.example.org           # TLS SNI 主机名（省略时取 server）
  #     alpn: [h3]                              # 自定义 ALPN 列表（须与服务端一致，省略时不发送 ALPN）
  #     # ca-file: ./certs/ca.pem               # [可选] 自定义根证书 PEM 路径（或内联 ca 数组）
  #     # client-cert-file: ./certs/client.pem  # [可选] mTLS 客户端证书文件（或内联 client-cert）
  #     # client-key-file: ./certs/client.key   # [可选] mTLS 客户端私钥文件（或内联 client-key）
  #     # ech-config: '<Base64 ECHConfigList>'  # [可选] 标准 TLS ECH 配置
  #     # disable-cert-verify: false            # [可选] 是否跳过服务端证书校验（默认 false）
  #     # disable-sni: false                    # [可选] 是否不发送 TLS SNI 扩展（默认 false）
  #     # pin-sha256: '<叶证书 SHA-256 摘要>'   # [可选] 附加校验叶证书 SHA-256 指纹（单个字符串或列表）

  # - name: upstream-anytls                     # [可选] AnyTLS（TCP/TLS 多路复用与长度填充）出站（支持通用绑定与 dialer-proxy 字段）
  #   type: anytls                              # 出站类型：anytls
  #   server: anytls.example.org                # 上游服务器域名或 IP
  #   port: 443                                 # 上游服务器 TCP 端口（1..=65535）
  #   password: '<认证口令>'                    # 认证口令（或改用 user: alice 引用全局用户）
  #   allow-udp: true                           # 是否启用 UDP 转发（默认 true）
  #   idle-session-check-interval: 30s          # 空闲会话巡检间隔（整数秒或时长字符串，默认 30s）
  #   idle-session-timeout: 30s                 # 空闲会话关闭超时（默认 30s）
  #   min-idle-session: 0                       # 巡检时至少保留的空闲会话数（默认 0）
  #   # client-metadata: 'calibox/0.1.0'        # [可选] 握手上报的客户端标识字符串（默认 calibox/<版本>）
  #   disable-reuse: false                      # 是否禁用连接复用、每条请求新建连接（默认 false）
  #   # happy-eyeballs:                         # [可选] 双栈并发拨号参数（字段同 DIRECT.happy-eyeballs，默认启用）
  #   #   enable: true
  #   # tcp-congestion:                         # [可选] 出站 TCP 连接拥塞控制（字段同 DIRECT.tcp-congestion）
  #   #   algorithm: bbr
  #   tls:                                      # 客户端 TLS 参数（可选；AnyTLS 出站始终启用 TLS）
  #     server-name: anytls.example.org         # TLS SNI 主机名（省略时取 server）
  #     # alpn: [h2, http/1.1]                  # [可选] 自定义 ALPN 列表（省略时不发送 ALPN）
  #     # ca-file: ./certs/ca.pem               # [可选] 自定义根证书 PEM 路径（或内联 ca 数组）
  #     # client-cert-file: ./certs/client.pem  # [可选] mTLS 客户端证书文件（或内联 client-cert）
  #     # client-key-file: ./certs/client.key   # [可选] mTLS 客户端私钥文件（或内联 client-key）
  #     # ech-config: '<Base64 ECHConfigList>'  # [可选] 标准 TLS ECH 配置
  #     # disable-cert-verify: false            # [可选] 是否跳过服务端证书校验（默认 false）
  #     # disable-sni: false                    # [可选] 是否不发送 TLS SNI 扩展（默认 false）
  #     # pin-sha256: '<叶证书 SHA-256 摘要>'   # [可选] 附加校验叶证书 SHA-256 指纹（单个字符串或列表）

  # - name: upstream-tsubasa                    # [可选] Tsubasa v2 出站（需编译期启用 --features tsubasa）
  #   type: tsubasa                             # 出站类型：tsubasa
  #   server: edge.example.org                  # 上游服务器域名或 IP
  #   port: 443                                 # 上游服务器端口
  #   password: '<共享口令>'                    # 共享口令
  #   transport: auto                           # 传输层：udp（默认）| faketcp | auto（faketcp 支持 Linux 与 Windows x86_64）
  #   look: quic                                # 伪装模式：none（默认）| quic | tls
  #   look-name: cover.example.org              # [可选] 伪装握手的 SNI 域名（默认取 server）
  #   allow-udp: true                           # 是否允许 UDP（默认 true）

  # - name: upstream-wg                         # [可选] WireGuard 出站（用户态运行，不创建网卡）
  #   type: wireguard                           # 出站类型：wireguard
  #   server: wg.example.org                    # 上游服务器域名或 IP
  #   port: 51820                               # 上游服务器端口
  #   private-key: '<客户端私钥>'               # 客户端私钥（wg genkey）
  #   public-key: '<服务端公钥>'                # 服务端公钥
  #   preshared-key: '<Base64 密钥>'            # [可选] 预共享密钥（wg genpsk）
  #   addresses: [10.0.0.2/32]                  # 隧道地址（IPv4 和 IPv6 各最多一个）
  #   dns: ['tls://1.1.1.1']                    # 通过隧道查询的 DNS，语法同 dns.ns（可选，省略时由 dns.proxy-ns 解析域名）
  #   mtu: 1420                                 # 隧道 MTU（1280..=9000，默认 1420）
  #   persistent-keepalive: 0                   # 保活间隔（秒，默认 0，不发送）
  #   reserved: [0, 0, 0]                       # 报文保留字节（默认全 0，仅在服务商要求时填写）
  #   allow-udp: true                           # 是否允许 UDP（默认 true）

  # - name: upstream-lfp                        # [可选] LFP 出站（传输 IP 数据包，网站测得的 TCP 与 TLS 延迟一致）
  #   type: lfp                                 # 出站类型：lfp
  #   server: lfp.example.org                   # 上游服务器域名或 IP
  #   port: 443                                 # 上游服务器端口
  #   uuid: '<用户 UUID>'                       # 用户 UUID（或改用 user: alice 引用全局用户）
  #   dns: ['tls://1.1.1.1']                    # 通过隧道查询的 DNS，语法同 dns.ns（可选，省略时由 dns.proxy-ns 解析域名）
  #   allow-udp: true                           # 是否允许 UDP（默认 true）
  #   unsent-buffer: 48KiB                      # 外层套接字中未发送数据的上限（默认 48KiB，范围 4KiB-4MiB）
  #   transport: { type: tls }                  # 传输层，写法同 VLESS 出站（reality 不支持 flow 和 ext）

  # - name: tailnet                             # [可选] Tailscale 出站（用户态运行，不创建网卡）
  #   type: tailscale                           # 出站类型：tailscale
  #   auth-key: '<认证密钥>'                    # [可选] 将本设备加入网络的密钥（省略时在日志中输出登录网址）
  #   hostname: calibox                         # 本设备的名称（默认 calibox）
  #   control-url: https://hs.example.org       # Headscale 服务器（默认 https://controlplane.tailscale.com）
  #   state-dir: tailscale/tailnet              # 保存本设备密钥的目录（默认 data-dir/tailscale/<name>）
  #   exit-node: home-server                    # 出口节点：名称、IP 或 auto:any（可选，默认不使用）
  #   accept-routes: true                       # 是否使用其他设备提供的子网路由（默认 true）
  #   ephemeral: false                          # 离线后是否由服务器删除本设备（默认 false）
  #   dns: ['tls://1.1.1.1']                    # 解析 tailnet 以外域名的 DNS，语法同 dns.ns（可选）
  #   ca-file: ca.pem                           # [可选] 私有 Headscale 服务器的附加 CA
  #   allow-udp: true                           # 是否允许 UDP（默认 true）

  # - name: upstream-vless                      # [可选] VLESS 出站
  #   type: vless                               # 出站类型：vless
  #   server: vless.example.org                 # 上游服务器域名或 IP
  #   port: 443                                 # 上游服务器端口
  #   uuid: '<用户 UUID>'                       # VLESS 用户 UUID（或改用 user: alice 引用全局用户）
  #   encryption: none                          # VLESS 内层加密：none（默认）或 mlkem768x25519plus.native.0rtt.<服务端公钥...> 后量子加密
  #   xudp-reuse-mode: source                   # XUDP 隧道复用策略：source（默认，按源复用）| multi-session（多会话 Mux 池化）
  #   # xudp-max-sessions: 16                   # [可选] multi-session 模式单连接最大并发 UDP 会话数（1..=65535，默认 16）
  #   allow-udp: true                           # 是否启用 XUDP 转发 UDP（默认 true）
  #   transport:                                # 传输层配置（省略时默认裸 tcp）
  #     type: reality                           # 传输类型：reality（ext.dirtls 启用 DirTLS；连接标准 Xray 时删去 ext）
  #     config:                                 # REALITY + Vision 客户端参数
  #       tfo: false                            # 是否启用 TCP Fast Open（true / false / auto）（默认 false）
  #       flow: xtls-rprx-vision-udp443         # 流控模式：省略（不使用 Vision，永不直传）| xtls-rprx-vision-udp443（放行 UDP/443）| xtls-rprx-vision（拦截 UDP/443）
  #       server-name: cover.example.org        # 伪装借用的目标 SNI 域名
  #       public-key: '<X25519 服务端公钥>'     # REALITY 服务端 X25519 公钥（Base64URL）
  #       # mldsa65-verify: '<ML-DSA-65 公钥>'  # [可选] 1952 字节 Base64URL 后量子服务端证书验签公钥
  #       short-id: '<短标识>'                  # REALITY short-id（偶数位十六进制，0..=16 字符）
  #       x25519mlkem768: true                  # 是否在 ClientHello 优先提供 X25519MLKEM768 混合后量子密钥交换（默认 true）
  #       # client-fingerprint: chrome          # [可选] TLS 指纹模拟浏览器（目前仅支持并默认 chrome）
  #       # client-ver: '26.3.27'               # [可选] 写入 REALITY SessionId 供服务端 ver-limit 校验的客户端版本号
  #       ext:                                  # [可选] 不与主流协议兼容的参数（需要 Vision）
  #         dirtls:
  #           enable: true                      # 是否启用 DirTLS（默认 false）
  #           secret: '<共享拼接密钥>'                # DirTLS 共享密钥（两端相同，关闭 DirTLS 时可保留）
  #           max-ech: 240                      # [可选] 拼接后 ECH 载荷的最大字节数（144..=16000，默认 240）
  #           ech-overflow: reality-chrome      # [可选] 超过时的处理：reality-chrome（默认）| side-channel | ignore
  #         vision-seed:                        # [可选] 客户端侧 Vision 填充种子（字段与范围同入站 vision-seed）
  #           packets: 2                        # 填充初始数据包数
  #           regular-min: 8                    # 常规包最小填充字节
  #           regular-max: 16                   # 常规包最大填充字节
  #           long-min: 16                      # 长包最小填充字节
  #           long-max: 32                      # 长包最大填充字节
  #           delay-min-ms: 0                   # 随机延迟下限毫秒
  #           delay-max-ms: 1                   # 随机延迟上限毫秒
  #           interval-ms: 1                    # 分片间隔毫秒
  #           scheme: ['0=128-256', 'stop=2']   # 帧尺寸与停止包方案
  #       # tcp-congestion:                     # [可选] 出站逐连接 TCP 拥塞控制（两端各自独立；省略时 DirTLS 等同 algorithm: bbr，否则保留系统默认）
  #       #   algorithm: bbr                    # 拥塞算法：bbr（默认）| brutal | system
  #       #   prefer: ebpf                      # 实现优先级：ebpf（默认）| kernel（失败时互为回退，均不可用保留系统默认）
  #       #   bbr-profile: standard             # eBPF BBR 档位：conservative | standard（默认）| aggressive | insane
  #       #   warm-start: true                  # 是否启用按路径发送/接收历史学习热启动（默认 true，仅 eBPF 生效）
  #       #   ecn: auto                         # eBPF BBR 对 ECN 标记的响应：auto（默认，按档位）| off（忽略标记）
  #       #   # brutal-rate: 100 Mbps           # [仅 algorithm: brutal 必填] 目标发送速率（500 Kbps..=1 Tbps）
  #       #   # brutal-cwnd-gain: 2.0           # [仅 algorithm: brutal 可选] 窗口增益（0.5..=8.0，默认 2.0）
  #       #   # bbr-overrides:                  # [可选，仅 algorithm: bbr + eBPF] 逐连接覆盖单项参数，省略沿用所选档位，显式 0 生效；不改共享档位，也不受后续 ctl.py set 影响
  #       #   #   startup-pacing-gain: 3.0      # 倍率（<= 16，按 1/256 舍入，结果须 > 0）
  #       #   #   startup-cwnd-gain: 2.25       # 倍率（<= 16，按 1/256 舍入，结果须 > 0）
  #       #   #   drain-gain: 0.35              # 倍率（<= 16，按 1/256 舍入，结果须 > 0）
  #       #   #   cwnd-gain: 2.0                # 倍率（<= 16，按 1/256 舍入，结果须 > 0）
  #       #   #   probe-up-gain: 1.25           # 倍率（<= 16，按 1/256 舍入，结果须 > 0）
  #       #   #   probe-down-gain: 0.75         # 倍率（<= 16，按 1/256 舍入，结果须 > 0）
  #       #   #   full-bw-thresh: 1.25          # 倍率（<= 16，按 1/256 舍入，结果须 > 0）
  #       #   #   extra-acked-gain: 1.0         # 倍率（<= 16，按 1/256 舍入，允许舍入结果为 0）
  #       #   #   full-bw-cnt: 3                # 连续无显著增长的轮数阈值（1..=255）
  #       #   #   startup-loss-pct: 2           # Startup 提前退出的丢包百分比阈值（0..=100）
  #       #   #   loss-thresh-pct: 2            # 稳态非探测期丢包触发门槛百分比（0..=100）
  #       #   #   min-rtt-win-ms: 10000         # 最小 RTT 过滤窗口毫秒数（1..=3600000）
  #       #   #   probe-rtt-ms: 200             # ProbeRTT 维持毫秒数（0..=60000）
  #       #   #   cwnd-min-target: 4            # 最小拥塞窗口下限包数（1..=65535）
  #       #   #   warm-cwnd-cap: 768            # 发送历史热启动窗口上限包数（0..=4294967295；0 取消档位上限）
  #       #   #   warm-rx-cwnd-cap: 32          # 仅接收历史热启动窗口上限包数（0..=4294967295；0 禁止放大）
  #       #   #   warm-pacing-pct: 100          # 热启动起始 pacing 百分比（0..=1000）
  #       #   #   warm-bdp-pct: 100             # 热启动起始 BDP 窗口百分比（0..=1000）
  #       #   #   warm-rounds: 1                # 热启动维持最大轮数（0..=255）
  #       #   #   downgrade-pct: 75             # 触发历史峰值降档的达标百分比阈值（0..=100）
  #       #   #   ecn-classic-cut-pct: 15       # 经典 ECN 每次拥塞事件的在途量降幅（0..=90，0 关闭）
  #       #   #   ecn-factor-pct: 33            # AccECN 降幅系数（0..=100，0 关闭）
  #       #   #   ecn-thresh-pct: 50            # AccECN 结束探测的标记占比（0..=100，0 关闭）
  #   # transport:                              # [变体] 裸 TCP 传输（省略 transport 时等同此项）
  #   #   type: tcp                             # 裸 TCP
  #   # transport:                              # [变体] 明文 WebSocket 传输
  #   #   type: ws                              # WebSocket 传输
  #   #   config:                               # WS 客户端参数
  #   #     path: /ws                           # 请求路径（默认 /）
  #   #     headers: { Host: ws.example.org }   # 自定义握手请求头
  #   #     max-early-data: 2048                # 可选 0-RTT Early Data 字节上限（1..=65536）
  #   #     early-data-header-name: Sec-WebSocket-Protocol # Early Data 请求头名
  #   # transport:                              # [变体] 标准客户端 TLS 传输
  #   #   type: tls                             # 标准 TLS 传输
  #   #   config:                               # 客户端 TLS 参数
  #   #     server-name: vless.example.org      # SNI 主机名（省略取 server）
  #   #     ca-file: ./certs/ca.pem             # 可选自定义 CA 文件路径（或用内联 ca 数组；与 disable-cert-verify 互斥）
  #   #     # ca: ['<CA PEM 行>']               # [变体] 内联根证书 PEM 各行
  #   #     alpn: [h2, http/1.1]                # 可选 ALPN 列表
  #   #     # ech-config: '<Base64 ECH>'        # [可选] 标准 TLS ECHConfigList
  #   #     # client-cert-file: ./certs/client.pem # [可选] mTLS 客户端证书文件（或内联 client-cert）
  #   #     # client-key-file: ./certs/client.key  # [可选] mTLS 客户端私钥文件（或内联 client-key）
  #   #     # disable-cert-verify: false        # [可选] 是否跳过证书校验（默认 false）
  #   # transport:                              # [变体] WebSocket over TLS（WSS）传输
  #   #   type: wss                             # WSS 传输
  #   #   config:                               # WSS 客户端参数
  #   #     path: /wss                          # WebSocket 路径
  #   #     headers: { Host: wss.example.org }  # 自定义请求头
  #   #     max-early-data: 2048                # 可选 Early Data 字节上限（1..=65536）
  #   #     early-data-header-name: Sec-WebSocket-Protocol # Early Data 请求头名
  #   #     tls:                                # 客户端 TLS 参数（支持上方 transport.type: tls 的全部字段）
  #   #       server-name: wss.example.org      # SNI 主机名
  #   #       ca-file: ./certs/ca.pem           # 可选自定义 CA 文件路径
  #   # transport:                              # [变体] XHTTP 传输（与 Xray xhttpSettings 字段对齐，kebab-case）
  #   #   type: xhttp                           # XHTTP 传输
  #   #   config:                               # XHTTP 客户端参数（支持上方服务端同名的 headers/x-padding-*/session-id-*/seq-*/uplink-*/sc-* 字段）
  #   #     host: xhttp.example.org             # 请求 Host（省略时取 tls.server-name 或 server）
  #   #     path: /xhttp                        # 路径前缀（默认 /）
  #   #     mode: auto                          # auto（默认，等同 packet-up）| packet-up | stream-up | stream-one
  #   #     # x-padding-bytes: '100-1000'       # [可选] 填充长度范围
  #   #     # xmux:                             # [可选] 连接复用策略（所有范围字段支持整数、'from-to' 或 { from, to }）
  #   #     #   max-concurrency: '16-32'        # 单连接最大并发请求数
  #   #     #   max-connections: 0              # 最大底层连接数（0 表示按 max-concurrency 决定）
  #   #     #   c-max-reuse-times: 0            # 单连接最大复用次数
  #   #     #   h-max-request-times: '600-900'  # 单 HTTP/2 连接最大请求次数
  #   #     #   h-max-reusable-secs: '1800-3000' # 单 HTTP/2 连接最大复用时长（秒）
  #   #     #   h-keep-alive-period: 0          # H2 PING 保活周期（秒；0 与 Chrome 相同，负数禁用）
  #   #     # download-settings: { server: down.example.org, port: 443, config: { path: /xhttp, tls: { server-name: down.example.org } } } # [可选] 上下行分离
  #   #     tls:                                # [可选] 客户端 TLS（省略为明文 HTTP/1.1；alpn 仅 http/1.1 时用 HTTP/1.1，否则 HTTP/2）
  #   #       server-name: xhttp.example.org    # SNI 主机名
  #   # transport:                              # [变体] VLESS over ADTP 客户端传输层（与 dialer-proxy 互斥）
  #   #   type: adtp-udp                        # 传输类型：adtp-udp | adtp-udp-obfs | adtp-udp-quic | adtp-ftcp [需 root]
  #   #   config:                               # ADTP 客户端参数（完整字段同上方 upstream-ss 的 ADTP transport.config，含 startup/startup-overrides/congestion）
  #   #     cipher: none                        # 数据面加密算法（默认 none）
  #   #     mode: fec                           # 传输模式：fec（默认）| retransmit
  #   #     startup: normal                     # 发送端启动档位：conservative | normal（默认）| aggressive | insane
  #   #     # startup-overrides: {}             # [可选] 按发送端覆盖单项启动参数（完整 22 项见上方 upstream-ss）
  #   #     # congestion:                       # [变体，仅 mode: retransmit] 拥塞与热启动参数（同上方 upstream-ss）
  #   #     #   algo: auto                      # auto（默认）| bbr3 | copa | brutal-guarded | brutal
  #   #     #   warm-start: true                # 本端发送历史热启动（默认 true）
  #   #     #   rx-warm-start: true             # 反向接收历史热启动提示（默认 true）
  #   #     #   ml-startup: false               # ML 动态启动选档（默认 false；开启时禁用 startup-overrides）

dns:                                            # 内置 Fake-IP DNS 服务与上游解析器
  listen: '127.0.0.1:11053'                     # DNS TCP/UDP 监听地址（默认 127.0.0.1:1053） [端口 < 1024 需 root / CAP_NET_BIND_SERVICE]
  enable: true                                  # 是否启动内置 DNS 监听与 Fake-IP 分配（默认 true；false 时不监听端口且走系统解析）
  ipv6: true                                    # 是否响应 AAAA 查询并解析 IPv6 上游（默认 true；false 时忽略 ipv6-range 与 prefer）
  mode: fake-ip                                 # DNS 工作模式：fake-ip（默认）| redir-host（客户端得到真实 IP）
  prefer: default                               # 直连域名解析地址排序偏好：default（默认）| ipv4 | ipv6
  hijack-dns: true                              # 是否在入站转发路径上透明劫持任意目标 IP 的 TCP/UDP 53 流量交由内置 DNS 处理（默认 true）
  # interface-name: eth0                        # [可选] 绑定所有上游 DNS 查询套接字到指定物理网卡 [需 root / CAP_NET_RAW]
  # fake-ip-filter: ['localhost', '*.home.arpa', '+.lan', 'GEOSITE,private'] # [可选] 免除 Fake-IP 分配并返回真实 IP 的域名模式（* 匹配单级，+. 匹配根域及所有子域），或不带目标的域名规则
  # base-ns:                                    # [可选] 用于解析域名格式上游 DNS 服务器的引导 DNS（仅允许 IP、local 或 system；默认取 ns 中的这类条目）
  #   - '223.5.5.5'                             # UDP 引导 DNS IP（默认端口 53）
  # ns:                                         # [可选] 直连与 fake-ip-filter 域名使用的上游 DNS（支持 local/system、IP[:port]、udp://、tcp://、tls://、https://、http://、quic://、ts://<Tailscale 出站名>、lab://；TLS 类支持 ?sni=&ca-file=&disable-cert-verify=）
  #   - local                                   # 调用系统解析器（仅支持 A/AAAA）
  # dns-route: follow-route                     # [可选] ns 查询经由的出站：follow-route（默认，与该域名的 route 结果相同）| 带目标的域名规则列表
  # proxy-ns:                                   # [可选] 代理控制面或规则需要远程/防污染解析时的上游 DNS 列表（默认为 ns）
  #   - 'tls://dns.alidns.com:853'              # DoT 上游示例（若用域名，由 base-ns 解析）
  # update-ns:                                  # [可选] 在线更新（config.updates）专用上游 DNS 列表（默认为 ns）
  #   - 'https://dns.alidns.com/dns-query'      # DoH 上游示例
  # proxy-relookup: false                       # [可选] 应用使用真实 IP 连接时，向代理发送域名并由其重新解析，而不是发送 IP（默认 false）
  # ns-concurrency-policy: race                 # [可选] 各 ns 列表的查询方式：race（默认，并发查询，采用最先有效应答）| fallback（按顺序查询）
  # ns-fallback-timeout: 2000                   # [可选] fallback 切换到下一个服务器前的等待时间（毫秒，100..=5000，默认 2000）
  # dns-filter:                                 # [可选] 应答中的地址命中任一规则即视为无效（写法同 route，不带目标）
  #   - 'AND,((DOMAIN-SUFFIX,example.com),(DST-GEOIP,CN))'
  #   - 'DST-IP-CIDR,0.0.0.0/8,REFUSED'             # 末尾可选响应码，默认 NXDOMAIN
  fake-ip:                                      # Fake-IP 地址池配置
    ipv4-range: [198.18.0.0/15]                 # IPv4 Fake-IP 网段列表（默认 [198.18.0.0/15]，不可重叠）
    ipv6-range: ['2001:2::/64']                 # IPv6 Fake-IP 网段列表（默认 ['2001:2::/64']，禁止 IPv4-mapped 网段）
    mode: random                                # 地址分配顺序：random（默认，随机抽样）| sequential（顺序递增）
  cache:                                        # Fake-IP 租约缓存与持久化配置
    algorithm: reject                           # 池满淘汰策略：reject（默认，拒绝新分配）| fifo | lru | lfu
    ttl: 60                                     # 返回给客户端的 DNS 应答 TTL 秒数（> 0，默认 60）
    retention: 86400                            # 域名与 Fake-IP 映射保留秒数（>= ttl，默认 86400）
    auto-sliding: true                          # 命中连接反查时是否自动滑动续期 retention（默认 true）
    capacity: 65536                             # 最大活跃域名租约条数（> 0，默认 65536）
    # database: ./fake-ip.sqlite                # [可选] Fake-IP 租约 SQLite 持久化文件路径（相对配置文件解析，省略则使用纯内存库）
  # lab:                                        # [可选] 向 ns 中 lab:// 服务器发送的查询的写法（实验性）
  #   strategy: split-labels-pointer            # 默认 split-labels-pointer；全部写法见 dns 文档
  hosts:                                        # 静态 Hosts 映射表配置
    enable: false                               # 是否启用 Hosts 解析（默认 false；开启后优先查 entries 再查系统 hosts）
    use-system: false                           # 是否加载系统 /etc/hosts（默认 false）
    use-config: true                            # 是否启用下方 entries 自定义静态条目（默认 true）
    entries:                                    # 自定义域名到单 IP 或多 IP 列表映射（不可落入活跃 fake-ip 网段）
      demo.test: [127.0.0.1, '::1']             # 单域名映射双栈 IP 列表示例
      single.test: 127.0.0.1                    # 单域名映射单个 IP 示例

# sniffer:                                      # [可选] 流量协议嗅探与域名还原配置
#   enable: false                               # 是否启用流量嗅探（默认 false）
#   parse-pure-ip: true                         # 是否对无域名元数据的纯 IP 连接执行嗅探（默认 true）
#   force-dns-mapping: true                     # 是否对 Fake-IP 映射连接执行嗅探校准（默认 true）
#   override-dest: true                         # 嗅探出域名后是否默认覆盖连接目标主机名（默认 true）
#   timeout: 100                                # 首包嗅探等待超时毫秒数（1..=10000，默认 100）
#   sniff:                                      # 启用的协议与端口范围（省略且 enable: true 时默认启用以下三类常用端口）
#     http:                                     # HTTP 明文 Host 嗅探配置
#       ports: [80, '8080-8880']                # 嗅探的端口与闭区间列表
#       override-dest: false                    # 可选单独覆盖该协议的目标覆写开关
#     tls:                                      # TLS ClientHello SNI 嗅探配置
#       ports: [443, 8443]                      # 嗅探的端口列表
#       override-dest: true                     # 是否用 SNI 覆写连接目标
#     quic:                                     # QUIC Initial 包 SNI 嗅探配置
#       ports: [443, 8443]                      # 嗅探的 UDP 端口列表
#       override-dest: true                     # 是否用 QUIC SNI 覆写连接目标
#   force-domain: ['+.v2ex.com']                # 即使已有域名也强制重新嗅探的域名模式列表
#   skip-domain: ['*.push.apple.com']           # 命中后跳过目标覆写的域名模式列表
#   skip-src-address: [192.168.0.3/32]          # 跳过嗅探的客户端源 IP/CIDR 列表
#   skip-dst-address: [192.168.0.4/32]          # 跳过嗅探的目标 IP/CIDR 列表

# mitm:                                         # [可选] 本地 HTTPS MITM 解密与 HTTP(S) 重写引擎（默认关闭，零开销）
#   enable: false                               # 是否启用 MITM 解密与重写（默认 false）
#   persist: true                               # 将通过接口添加的主机和规则保存到 mitm.db（默认 true）
#   # ca-cert: ./mitm-ca.crt                    # [可选] 自定义根证书路径（须与 ca-key 成对；省略时自动在 data-dir 生成 mitm-ca.crt/key）
#   # ca-key: ./mitm-ca.key                     # [可选] 自定义根证书私钥路径
#   # cert-db: ./mitm-certs.db                  # [可选] 保存自动生成的 CA 及其私钥的数据库路径（默认 <data-dir>/cert.db）
#   hosts: ['api.example.com', '*.debug.example.org'] # 需要执行 TLS MITM 解密的主机名列表（支持精确名、*.子域、*后缀、*、IP）
#   excluded-hosts: ['pin.debug.example.org']   # 豁免 MITM 解密的主机列表（优先级高于 hosts）
#   disable-cert-verify: false                  # MITM 连接上游源站时是否跳过证书校验（默认 false）
#   max-body-size: 4194304                      # 单次请求/响应体改写最大缓冲字节数（1..=67108864，默认 4 MiB，超出流式透传）
#   # rewrites:                                 # [可选] 结构化重写规则列表（可与 rewrite-rules 同时使用）
#   #   - name: add-debug-header                # 可选规则名称
#   #     kind: request-header                  # 重写类别：url | request-header | response-header | request-body | response-body
#   #     pattern: '^https?://api\.example\.com/' # 匹配 URL 的正则表达式
#   #     action: replace                       # 动作：url 支持 302/307/reject/reject-200/reject-img/reject-dict/reject-array；header 支持 add/replace/del；body 支持 replace
#   #     target: 'X-Debug'                     # 目标请求/响应头名、重定向目标 URL 或 Body 搜索正则（视 kind/action 可选）
#   #     value: 'Calibox'                      # 写入的新字段值或替换文本（视 kind/action 可选）
#   rewrite-rules:                              # Surge / Loon / Quantumult X 兼容单行重写规则列表
#     - '^https?://ads\.example\.com/.* - reject-dict' # URL 拦截返回空 JSON 示例
#     - '^https?://old\.example\.com/(.*) https://new.example.com/$1 302' # URL 302 重定向示例
#     - 'http-request ^https?://api\.example\.com/ header-add X-Debug Calibox' # 请求头注入示例
#     - 'http-response ^https?://api\.example\.com/ "vip":false "vip":true' # 响应体替换示例
#   # module-files: ['./modules/adblock.sgmodule'] # [可选] 加载外部 .sgmodule / .conf 模块文件路径列表

# capture:                                      # [可选] 抓包配置，记录所有连接（也可经 PATCH /capture/status 热开关）
#   enable: false                               # 是否默认开启报文抓包（默认 false）
#   persist: true                               # 将抓包记录保存到 capture.db（默认 true）
#   max-entries: 2000                            # 内存/抓包库最多保留的会话条数（1..=10000，默认 2000）
#   max-body-size: 65536                        # 单条请求或响应体记录截断字节上限（0..=4194304，默认 64 KiB）
#   max-connection-size: 1048576                # 每个连接最多保存的内容字节数（0 不保存内容，默认 1 MiB）
#   max-size: 536870912                         # 所有内容占用的磁盘字节数（默认 512 MiB）

groups:                                         # 策略组列表（支持嵌套引用，禁止循环依赖）
  - name: default                               # 策略组名称（供 route 规则或其他策略组引用）
    type: select                                # 策略组类型：select | url-test | fallback | load-balance | dialer
    switch-behavior: reset-conn                 # 切换节点时的连接处理策略：reset-conn（默认，断开旧连接）| keep-conn（保留旧连接）| trans-conn（尝试平滑迁移）
    # hide-and-seek: false                      # [可选] 是否在面板中隐藏（非 dialer 组默认 false，设为 true 时 /proxies 返回 hidden: true）
    # icon: 'https://example.org/icon.png'      # [可选] 面板显示的图标 URL（仅非 dialer 组支持）
    proxies: [DIRECT, REJECT]                   # 候选出站或子策略组列表（非空）
  # - name: auto                                # [可选] 自动测速选择组（定期测速并选中延迟最低的可用成员）
  #   type: url-test
  #   url: https://www.gstatic.com/generate_204 # 探针 URL（默认 https://www.gstatic.com/generate_204）
  #   interval: 300                             # 测速间隔（秒或时长字符串如 5m，默认 300）
  #   timeout: 5000                             # 探针超时毫秒（1..=60000，默认 5000）
  #   tolerance: 50                             # 容差毫秒（默认 0）
  #   lazy-tester: true                         # 仅在有流量经过时测速（默认 false）
  #   expected-status: 204                      # 期望 HTTP 状态码或范围（如 200-299/302）
  #   max-failed-times: 5                       # 连续拨号失败阈值（默认 5）
  #   proxies: [DIRECT]
  # - name: fb                                  # [可选] 故障转移回落组（按顺序选第一个可用成员）
  #   type: fallback
  #   url: https://www.gstatic.com/generate_204
  #   interval: 300
  #   proxies: [DIRECT]
  # - name: lb                                  # [可选] 负载均衡组
  #   type: load-balance
  #   strategy: round-robin                     # round-robin | consistent-hashing | sticky-sessions（默认 round-robin）
  #   # hash-key: in-user                       # 可选：in-user（仅 consistent-hashing 或 sticky-sessions 可用）
  #   url: https://www.gstatic.com/generate_204
  #   interval: 300
  #   proxies: [DIRECT]
  # - name: pool                                # [可选] 前置拨号器组（供出站 dialer-proxy 与 /dialers 接口切换链路）
  #   type: dialer                              # 策略组类型：dialer（名称禁止为 GLOBAL）
  #   hide-and-seek: true                       # 是否在常规 /proxies 面板隐藏（dialer 组默认 true；false 则公开并参与 select.db 持久化）
  #   switch-behavior: reset-conn               # 切换前置拨号节点时的连接处理策略：reset-conn（默认）| keep-conn | trans-conn
  #   proxies: [upstream-socks, DIRECT]         # 候选前置出站节点列表

# qos:                                          # [可选] 按路由规则分配带宽权重并限速（默认关闭；关闭时数据收发路径零开销）
#   enable: true                                # 总开关（默认 false）
#   up: 50Mbps                                  # 上行总带宽：auto（默认，自动探测）或速率，如 50Mbps / 6MiB
#   down: auto                                  # 下行总带宽，格式同 up
#   default-weight: 100                         # 未写 p 的规则与其他流量的权重（1..=10000，默认 100）
#                                               # 规则写法：'DOMAIN,api.example.org,default,p100:u20MiB:d100MiB2'（权重 100，上传限速 20 MiB/s，下载限速 100 MiB/s、2 秒令牌桶）

route:                                          # 路由规则列表（从上到下首次命中生效，至少一项）
  # - 'SLOT,default'                            # [可选] 动态路由规则（route.db）显式插入锚点（默认槽位 default 位于最前，bottom 位于最后一条 MATCH 前，可自定义 ^[A-Za-z0-9_.-]{1,64}$）
  # - 'LUA,route.lua,default'                   # [可选] 调用 <data-dir>/route.lua 脚本选路（脚本返回形如 function(f) return f.network == 'tcp' end 的函数，无需进程信息）
  # - 'LUA,route.lua,uid,default'               # [变体] Lua 脚本选路并注入本地连接 f.uid
  # - 'LUA,route.lua,process,default'           # [变体] Lua 脚本选路并注入 f.uid、f.process_name 与 f.process_path [hidepid 下跨 UID 需 root]
  - 'AND,((DOMAIN,localhost),(NETWORK,TCP)),default' # 复合逻辑与规则示例：匹配 localhost 的 TCP 流量走 default 组
  - 'DST-IP-CIDR,127.0.0.0/8,DIRECT,no-resolve'     # 回环 IPv4 网段直连（no-resolve 跳过对域名目标主动触发 DNS 解析）
  # - 'DOMAIN,api.example.org,default'          # [可选] 精确域名匹配
  # - 'DOMAIN-SUFFIX,example.org,default'       # [可选] 域名后缀匹配（同时覆盖根域与各级子域）
  # - 'DOMAIN-KEYWORD,tracker,REJECT'           # [可选] 域名关键字子串匹配
  # - 'DOMAIN-REGEX,^cdn[0-9]+\.example\.net$,default' # [可选] 域名大小写不敏感正则匹配（建议单引号包裹保留反斜杠）
  # - 'DOMAIN-WILDCARD,*.cdn-?.example.org,default' # [可选] 域名通配匹配（* 任意文本，? 一个字符）
  # - 'DST-IP-CIDR6,2001:db8::/32,default,no-resolve' # [可选] 目标 IPv6 CIDR 匹配
  # - 'SRC-IP-CIDR,192.0.2.0/24,default'        # [可选] 客户端源 IPv4 CIDR 匹配
  # - 'SRC-IP-CIDR6,fd00::/8,default'           # [可选] 客户端源 IPv6 CIDR 匹配
  # - 'IP-SUFFIX,::aaaa:bbbb:cccc:dddd/64,default' # [可选] 目标 IP 末尾若干位匹配
  # - 'SRC-IP-SUFFIX,::aaaa:bbbb:cccc:dddd/64,default' # [可选] 客户端源 IP 末尾若干位匹配
  # - 'IP-VERSION,v6,default,no-resolve'        # [可选] 目标 IP 版本匹配：v4 | v6
  # - 'IP-ASN,13335/15169,default,no-resolve'   # [可选] 自治系统号匹配（data-dir 中需要 ASN.mmdb）
  # - 'SRC-IP-ASN,13335,default'                # [可选] 客户端源 IP 的自治系统号匹配（data-dir 中需要 ASN.mmdb）
  # - 'UID,1000/2000-2005,default'              # [可选] 本地套接字所属 UID 匹配（支持单值、闭区间与 / 分隔列表）
  # - 'GID,1000/2000-2005,default'              # [可选] 本机进程用户组匹配 [hidepid 下跨 UID 需 root]
  # - 'PROCESS-NAME,curl,default'               # [可选] 本地进程名精确匹配 [hidepid 下跨 UID 需 root]
  # - 'PROCESS-PATH,/usr/bin/firefox,default'   # [可选] 本地进程可执行文件绝对路径匹配 [hidepid 下跨 UID 需 root]
  # - 'PROCESS-NAME-REGEX,^(firefox|chromium)$,default' # [可选] 本地进程名正则匹配 [hidepid 下跨 UID 需 root]
  # - 'PROCESS-PATH-REGEX,^/opt/tools/.*$,default' # [可选] 本地进程路径正则匹配 [hidepid 下跨 UID 需 root]
  # - 'GEOAPP,telegram,default'               # [可选] 应用或分类匹配（data-dir 中需要 geoapp.dat；支持 @attr 与 ! 取反）
  # - 'IN-NAME,local-http/local-socks,default'  # [可选] 入站名称匹配（/ 分隔多个入站名）
  # - 'IN-PORT,1080/2000-2010,default'          # [可选] 入站端口匹配
  # - 'IN-INTERFACE,br-lan/eth0,default'        # [可选] 连接进入的网卡匹配
  # - 'DSCP,46/8-10,default'                    # [可选] DSCP 匹配（0-63）
  # - 'FWMARK,0x10/100-110,default'             # [可选] 防火墙标记匹配 [本机套接字的标记需 CAP_NET_ADMIN]
  # - 'PROTOCOL,ssh/stun,default'               # [可选] 嗅探协议匹配：tls | http | quic | ssh | dns | stun | dtls | bittorrent | rdp | smb | mqtt | postgres | wireguard | ntp（需 sniffer.enable）
  # - 'IN-USER,alice/bob,default'               # [可选] 入站认证用户名匹配（全局 users[].name 或内联 username）
  # - 'IN-USER-ID,7/beta,default'               # [可选] 入站全局用户 users[].id 匹配
  # - 'IN-MARK,work/games,default'              # [可选] HTTP 代理请求头 X-Calibox-Mark 匹配（区分大小写）
  # - 'NETWORK,UDP,default'                     # [可选] 传输层协议匹配：TCP | UDP | ICMP
  # - 'SRC-PORT,50000-51000,default'            # [可选] 客户端源端口匹配（支持单值、闭区间与 / 列表）
  # - 'DST-PORT,80/443/8000-8100,default'       # [可选] 目标端口匹配
  # - 'OR,((DOMAIN,one.test),(DOMAIN,two.test)),default' # [可选] 复合逻辑或规则（任意子条件成立即命中）
  # - 'NOT,((NETWORK,TCP)),default'             # [可选] 逻辑非规则（仅允许单个子条件）
  # - 'DST-GEOIP,LAN,DIRECT,no-resolve'             # [可选] 目标 IP 地理/内网分组匹配（LAN 内置，国家码需 GeoIP.dat 或 MMDB，前缀 ! 取反）
  # - 'SRC-GEOIP,LAN,default'                   # [可选] 客户端源 IP 地理/内网分组匹配
  # - 'GEOSITE,category-games@cn,default'       # [可选] GeoSite 域名集匹配（需 GeoSite.dat，支持 @属性 与 @!排除属性，前缀 ! 整体取反）
  # - 'RULE-SET,lists/media.yaml,default,no-resolve' # [可选] 外部规则集文件匹配（相对 data-dir，文件支持 payload: [...]、YAML 数组或纯文本行，禁止嵌套 RULE-SET）
  # - 'SUB-RULE,(IN-USER,alice),rules/alice.yaml' # [可选] 条件命中时匹配文件中的完整规则（相对 data-dir）；全部未命中则继续向下
  - 'MATCH,default'                             # 兜底全匹配规则（置于末尾；省略且未命中任何规则时连接将被拒绝）

# proxy:                                        # [可选] 平台透明接管与桌面系统代理集成
#   tun:                                        # [可选] 虚拟网卡 TUN 透明接管配置
#     inbound: local-socks                      # 记账与规则 IN-NAME 归属的入站名（须引用 inbounds 中已存在的入站）
#     device: calibox0                          # 创建或复用的 Linux TUN 网卡名（1..=15 字符） [创建/配置网卡需 root / CAP_NET_ADMIN；若改用 file-descriptor 则无需 root]
#     # file-descriptor: 3                      # [变体] 继承外部预先打开的非阻塞 TUN 文件描述符（无需 root，不可同时开启 auto-route / auto-redirect）
#     stack: mixed                              # 用户态/内核态协议栈：smoltcp（默认）| mixed（内核 TCP + 用户态 UDP）| system（全内核 TCP 栈）
#     mtu: 1420                                 # TUN 接口 MTU（默认 1500；仅 IPv4 最小 576，含 IPv6 最小 1280）
#     addresses: [172.19.0.1/30, 'fdfe:dcba:9876::1/126'] # TUN 接口 CIDR 地址列表（mixed/system 或 auto-route 开启时必填非回环地址） [无 file-descriptor 时写入网卡地址需 root / CAP_NET_ADMIN]
#     forward-icmp: blackhole                   # ping 处理方式：blackhole（默认，丢弃）| local（内核直接应答）| route（按 route 选择出站）
#     max-tcp-sessions: 8192                    # 最大并发 TUN TCP 会话数（默认 8192，0 表示不限）
#     max-udp-sessions: 2048                    # 最大并发 TUN UDP 会话数（默认 2048，0 表示不限）
#     fullcone: false                           # 是否为 TUN 直连 IP 目标的 UDP 会话启用 Fullcone 端点无关 NAT（默认 false）
#     auto-route: true                          # 是否通过 Netlink 自动接管策略路由与 systemd-resolved DNS（默认 false） [需 root / CAP_NET_ADMIN]
#     strict-route: false                       # 是否启用严格防泄漏路由（阻断未配置地址族流量，依赖 auto-route，默认 false） [需 root / CAP_NET_ADMIN]
#     auto-route-lan: false                     # 是否将本机局域网子网也导入 TUN（默认 false；开启前必须在 route-exclude-address 或 linux.exclude-interface 排除物理网关，依赖 auto-route/auto-redirect） [Linux / macOS / Windows]
#     linux:                                    # 仅对 Linux 和 Android 有效，其他系统忽略
#       route-mode: black                       # 可选 white、contra-tun 或 all-tun，均依赖 auto-route，仅 Linux（默认 black）
#       auto-redirect: false                    # 是否通过 Netlink nf_tables 启用内核级 TCP 重定向、UDP/ICMP 打标导流与 DNS DNAT（默认 false） [需 root / CAP_NET_ADMIN]
#       include-interface: []                   # 未开启 allow-lan 时允许 auto-redirect prerouting 透明转发的网桥列表（如 ['docker0', 'virbr0']，依赖 auto-redirect） [需 root / CAP_NET_ADMIN]
#       exclude-interface: []                   # 从策略路由与重定向中豁免的入站网卡列表（如 ['ap0']，依赖 auto-route/auto-redirect） [需 root / CAP_NET_ADMIN]
#       exclude-uid: []                         # 从策略路由与重定向中豁免的本机 UID 列表（如 [1000]，依赖 auto-route/auto-redirect） [需 root / CAP_NET_ADMIN]
#       exclude-uid-range: []                   # 从策略路由与重定向中豁免的 UID 闭区间列表（格式 '1000-1010' 或 '1000:1010'，依赖 auto-route/auto-redirect） [需 root / CAP_NET_ADMIN]
#       routing-mark: 2026                      # 自动路由开启时注入所有出站套接字的防回环标记 SO_MARK（1..=2147483647） [需 root / CAP_NET_ADMIN 或 CAP_NET_RAW]
#       auto-redirect-input-mark: 0x2023        # auto-redirect UDP/ICMP 防火墙打标导流标记（默认 0x2023，1..=2147483647，不可与 routing-mark 相同） [需 root / CAP_NET_ADMIN]
#     route-exclude-address: [172.31.0.0/16, 'fd31::/64'] # 从自动路由/重定向中豁免的目标 CIDR 网段列表（依赖 auto-route 或 auto-redirect） [需 root / CAP_NET_ADMIN]
#   system-proxy:                               # [可选] 桌面环境（GNOME gsettings / macOS networksetup / Windows WinINET）系统代理自动设置
#     inbound: local-mixed                      # 引用的本地代理入站名（仅支持 http、socks5 或 mixed 类型入站）
```
