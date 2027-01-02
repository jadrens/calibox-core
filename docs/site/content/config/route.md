---
title: route / 路由
sidebar_position: 9
---

# route / 路由

```yaml typical
route:
  - 'DST-GEOIP,LAN,DIRECT,no-resolve'     # 局域网直连
  - 'DOMAIN-KEYWORD,tracker,REJECT'       # 拦截
  - 'DOMAIN-SUFFIX,example.org,default'   # 走 default 组
  - 'GEOSITE,cn,DIRECT'                   # 国内域名直连．需要 geosite.dat
  - 'DST-GEOIP,CN,DIRECT'                 # 国内 IP 直连．需要 geoip.dat
  - 'MATCH,default'                       # 其余所有连接，放在最后
```

```yaml full
route:
  - 'SLOT,default'                                           # 运行时添加的规则插入此处
  - 'NETWORK,UDP,default'                                    # TCP | UDP | ICMP
  - 'DST-PORT,80/443/8000-8100,default'                      # 端口与端口段，用 / 分隔
  - 'SRC-PORT,50000-51000,default'                           # 客户端端口．使用后不再缓存路由结果
  - 'IN-PORT,1080/2000-2010,default'                         # 入站端口
  - 'IN-NAME,local-http/local-socks,default'                 # 入站名称
  - 'IN-USER,alice/bob,default'                              # 已认证用户的名称
  - 'IN-USER-ID,7/beta,default'                              # 已认证用户的 users[].id
  - 'IN-MARK,work/games,default'                            # HTTP 代理请求头 X-Calibox-Mark 的值
  - 'IN-INTERFACE,br-lan/eth0,default'                       # 连接进入的网卡
  - 'DSCP,46/8-10,default'                                   # 0-63，取首个数据包
  - 'DOMAIN,api.example.org,default,p100:u20MiB:d100MiB2'           # 完整域名．末尾可选：带宽权重与限速
  - 'DOMAIN-SUFFIX,example.org,default'                      # 域名及其子域名
  - 'DOMAIN-KEYWORD,tracker,REJECT'                          # 域名中包含的文本
  - 'DOMAIN-WILDCARD,*.cdn-?.example.org,default'            # * 为任意文本，? 为一个字符
  - 'DOMAIN-REGEX,^cdn[0-9]+\.example\.org$,default'         # 正则表达式，忽略大小写
  - 'GEOSITE,category-games@cn,DIRECT'                       # geosite.dat 中的列表．@cn：仅含带此属性的条目
  - 'SRC-IP-CIDR,192.0.2.0/24,default'                       # 来源 IPv4 网段
  - 'SRC-IP-CIDR6,2001:db8:1::/48,default'                   # 来源 IPv6 网段
  - 'SRC-IP-SUFFIX,::aaaa:bbbb:cccc:dddd/64,default'         # 来源 IP 的末尾若干位
  - 'SRC-IP-ASN,64496,default'                               # 来源 IP 的自治系统．需要 ASN.mmdb
  - 'SRC-GEOIP,LAN,default'                                  # 来源 IP 的国家或分组
  - 'DST-IP-CIDR,127.0.0.0/8,DIRECT,no-resolve'              # no-resolve：不为此规则解析域名
  - 'DST-IP-CIDR6,2001:db8::/32,default,no-resolve'          # 目标 IPv6 网段
  - 'IP-SUFFIX,::aaaa:bbbb:cccc:dddd/64,default,no-resolve'  # 目标 IP 的末尾若干位
  - 'IP-VERSION,v6,default,no-resolve'                       # v4 | v6
  - 'IP-ASN,64496/64500,default,no-resolve'                  # 目标 IP 的自治系统．需要 ASN.mmdb
  - 'DST-GEOIP,LAN,DIRECT,no-resolve'                        # LAN 或国家代码，如 CN．! 取反
  - 'UID,1000/2000-2005,default'                             # 本机程序所属用户
  - 'FWMARK,0x10/100-110,default'                            # 防火墙标记，十进制或十六进制
  - 'GID,1000/2000-2005,default'                             # 本机程序所属用户组
  - 'PROCESS-NAME,curl,default'                              # 进程名，Android 上为包名
  - 'PROCESS-NAME-REGEX,^(curl|wget)$,default'               # 正则表达式，忽略大小写
  - 'PROCESS-PATH,/usr/bin/firefox,default'                  # 程序的完整路径
  - 'PROCESS-PATH-REGEX,^/opt/tools/.*$,default'             # 正则表达式，忽略大小写
  - 'GEOAPP,telegram@android,default'                      # geoapp.dat 中的应用．按进程名或包名识别
  - 'AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'              # 所有条件都命中
  - 'OR,((DOMAIN,one.test),(DOMAIN,two.test)),default'       # 至少一个条件命中
  - 'NOT,((NETWORK,TCP)),default'                            # 条件未命中
  - 'RULE-SET,lists/media.yaml,default,no-resolve'           # 条件文件，全部使用此目标
  - 'SUB-RULE,(IN-USER,alice),rules/alice.yaml'              # 完整规则文件，条件命中时使用
  - 'PROTOCOL,ssh/stun,DIRECT'                               # tls | http | quic | bittorrent 等．需要 sniffer
  - 'LUA,choose.lua,process,default'                         # 脚本．uid 或 process 提供更多字段，可省略
  - 'MATCH,default'                                          # 其余所有连接．放在最后
```

`route` 是必填的非空数组．规则按声明顺序匹配，采用首条命中的规则．全部未命中时拒绝连接．示例列出了全部规则类型，实际使用时只需写入需要的几条．

`RULE-SET`、`SUB-RULE` 文件和脚本在启动时读取．GeoIP、GeoSite 和 ASN 数据默认在连接首次用到时载入，可通过 [`perf.route`](/docs/config/perf/#perf-route) 修改．

## 规则语法

规则的一般格式为 `TYPE,PAYLOAD,TARGET[,options]`．`MATCH` 没有 payload．逻辑规则的子条件和 `RULE-SET` 文件中的规则不写 `TARGET`．

| 类型 | 示例 | 说明 |
| --- | --- | --- |
| `DOMAIN` | `DOMAIN,api.example.org,proxy` | 精确匹配（忽略大小写与末尾根点） |
| `DOMAIN-SUFFIX` | `DOMAIN-SUFFIX,example.org,proxy` | 根域与各级子域 |
| `DOMAIN-KEYWORD` | `DOMAIN-KEYWORD,tracker,REJECT` | 子串匹配 |
| `DOMAIN-REGEX` | `DOMAIN-REGEX,^cdn[0-9]+\.example\.org$,proxy` | Rust `regex`（忽略大小写，不支持环视和反向引用） |
| `DOMAIN-WILDCARD` | `DOMAIN-WILDCARD,*.cdn-?.example.org,proxy` | `*` 匹配任意文本（可含点，可为空）；`?` 匹配一个字符 |
| `DST-IP-CIDR` / `DST-IP-CIDR6` | `DST-IP-CIDR,198.51.100.0/24,DIRECT,no-resolve` | 目标 CIDR；可选 `,no-resolve` |
| `SRC-IP-CIDR` / `SRC-IP-CIDR6` | `SRC-IP-CIDR,203.0.113.0/24,DIRECT` | 源 IP CIDR |
| `IP-SUFFIX` / `SRC-IP-SUFFIX` | `IP-SUFFIX,::aaaa:bbbb:cccc:dddd/64,proxy` | 匹配 IP 的末尾若干位，如 IPv6 前缀会变化的设备；可选 `,no-resolve` |
| `IP-VERSION` | `IP-VERSION,v6,proxy,no-resolve` | 目标为 `v4` 或 `v6` |
| `IP-ASN` / `SRC-IP-ASN` | `IP-ASN,13335/15169,proxy,no-resolve` | 自治系统号；需要 [ASN 数据库](#asn-shu-ju-ku) |
| `DST-GEOIP` | `DST-GEOIP,CN,DIRECT,no-resolve` | 内置 `LAN`；其余查 `geoip.dat` / MMDB；`!` 取反 |
| `SRC-GEOIP` | `SRC-GEOIP,LAN,DIRECT` | 源 IP 分组 |
| `GEOSITE` | `GEOSITE,category-games@cn,proxy` | `geosite.dat`；支持 `@attr`/`@!attr` 与 `!` 取反 |
| `DST-PORT` / `SRC-PORT` | `DST-PORT,80/443/8000-8100,proxy` | 单端口、闭区间、`/` 分隔 |
| `IN-PORT` | `IN-PORT,1080/2000-2010,proxy` | 入站端口．一个入站可以监听[多个端口](/docs/config/inbounds/#duo-ge-duan-kou) |
| `IN-INTERFACE` | `IN-INTERFACE,br-lan/eth0,proxy` | 连接进入的网卡．见[连接来源](#lian-jie-lai-yuan) |
| `DSCP` | `DSCP,46/8-10,proxy` | 首个数据包的 DSCP，`0–63` |
| `FWMARK` | `FWMARK,0x10/100-110,proxy` | 防火墙标记，十进制或 `0x` 十六进制 |
| `PROTOCOL` | `PROTOCOL,ssh/stun,DIRECT` | [14 种名称](#xie-yi-shi-bie)中的一个或多个，例如 `tls`、`quic`、`bittorrent` |
| `NETWORK` | `NETWORK,UDP,proxy` | `TCP` / `UDP` / `ICMP` |
| `IN-NAME` | `IN-NAME,local-http/local-socks,proxy` | 入站名，`/` 分隔 |
| `IN-USER` / `IN-USER-ID` | `IN-USER,alice/bob,vip` | 认证用户名 / 全局 `users[].id` |
| `IN-MARK` | `IN-MARK,work/games,proxy` | 程序在 HTTP 代理请求中写入的标记．见[请求标记](#qing-qiu-biao-ji) |
| `UID` | `UID,1000/2000-2005,proxy` | 套接字 UID |
| `GID` | `GID,1000/2000-2005,proxy` | 本机进程的用户组 |
| `PROCESS-NAME` / `PROCESS-PATH` | `PROCESS-NAME,curl,proxy` | 进程名（Android 为包名）/ 绝对路径 |
| `PROCESS-NAME-REGEX` / `PROCESS-PATH-REGEX` | `PROCESS-NAME-REGEX,^(curl\|wget)$,proxy` | 正则匹配，忽略大小写 |
| `GEOAPP` | `GEOAPP,telegram,proxy` | `geoapp.dat` 中的应用或分类；支持 `@attr`/`@!attr` 与 `!` 取反．见[应用数据库](#ying-yong-shu-ju-ku) |
| `AND` / `OR` | `AND,((NETWORK,TCP),(DST-PORT,443)),proxy` | 可嵌套，最大深度 `63` |
| `NOT` | `NOT,((NETWORK,TCP)),proxy` | 只能有 `1` 个子条件 |
| `RULE-SET` | `RULE-SET,lists/media.yaml,proxy,no-resolve` | 相对 `data-dir`；不能嵌套 `RULE-SET` |
| `SUB-RULE` | `SUB-RULE,(IN-USER,alice),rules/alice.yaml` | 条件命中时，继续匹配文件中的规则．见[子规则](#zi-gui-ze) |
| `LUA` | `LUA,choose.lua[,uid\|process],TARGET` | 本地 LuaJIT 脚本选路 |
| `SLOT` | `SLOT,default` | `route.db` 动态规则插入锚点（`^[A-Za-z0-9_.-]{1,64}$`） |
| `MATCH` | `MATCH,DIRECT` | 顶层兜底规则 |

目标是域名时（包括由 Fake-IP 还原的域名），`DST-GEOIP`、`DST-IP-CIDR` 等目标 IP 规则会先解析该域名，每个连接最多解析一次．解析失败，或规则带有 `no-resolve` 且尚无真实 IP 时，规则不会命中．

`DST-GEOIP` 和 `SRC-GEOIP` 先在 `data-dir` 的 `geoip.dat` 中查找分组，找不到时使用以下文件中第一个存在的：`Country.mmdb`、`GeoLite2-Country.mmdb`、`GeoIP2-Country.mmdb`、`geoip.mmdb`．

`PROCESS-PATH` 和 `PROCESS-PATH-REGEX` 在 Android 上可以写入配置，但不会命中．

任意顶层规则可在 `TARGET` 后附加带宽权重与限速，例如 `DOMAIN,api.example.org,proxy,p100:u20MiB:d100MiB2`，见 [qos / 带宽调度](/docs/config/qos/)。

## 何时检查规则

每个连接只检查一次规则，而不是每个数据包都检查．之后的数据包都使用同一出站．

![TCP 连接与 UDP 会话的开始和结束](/diagrams/route-sessions.svg)

| | TCP 连接 | UDP 会话 |
| --- | --- | --- |
| 识别依据 | `源 IP` `源端口` `目标 IP` `目标端口` | `源 IP` `源端口` `目标 IP` `目标端口` |
| 开始 | `SYN` | 第一个使用新组合的数据包 |
| 结束 | 双方发送 `FIN`，或任意一方发送 `RST` | 双向都没有数据包的时间达到 [`udp-session-idle-secs`](/docs/config/perf/#udp-session-idle-secs) |

应用从同一端口向三台服务器发送 UDP 时，会有三个会话．每个会话单独检查规则，可以使用不同的出站．使用 `DIRECT` 时，它们通常仍共用一个对外端口（FullCone NAT）．

[`forward-icmp`](/docs/config/tun/#forward-icmp) 为 `route` 时，每个 ping 单独检查一次规则．ping 没有端口和进程，相关规则不会命中．

如果选中的出站[无法传输](/docs/config/outbounds/#ke-chuan-shu-de-liu-liang)该流量，连接会失败并写入日志，不会改用其他出站．规则只匹配一种 `NETWORK`，却直接指向无法传输它的节点时，配置无法加载．

### UDP 端口复用

UDP 没有表示会话开始或结束的信号，因此以下两种情况无法区分：

- 应用关闭端口后，另一个应用在会话过期前用同一端口访问同一目标．其数据包会进入旧会话，并沿用旧会话的出站．
- 两个套接字通过 `SO_REUSEPORT` 共用端口，并访问同一目标．它们属于同一会话．在 Linux 上，有多个套接字符合时进程视为未知，因此 `PROCESS-*`、`UID` 和 `GID` 规则不会命中．

目标不同时不会混淆．在 `hy2` 中，客户端还会发送会话 ID，因此端口相同的两个应用也能区分．

### 不经过 `route` 的流量

- 绕过 TUN 的流量，例如 `route-exclude-address`、`linux.exclude-uid`，以及默认情况下的局域网流量．
- 由内核直接应答的 DNS 查询，参见 [`hijack-dns`](/docs/config/dns/)．内核自身向 `ns` 发出的查询由 [`dns-route`](/docs/config/dns/#dns-route) 决定出站．
- 内核自身的连接，例如到代理服务器的连接．

通过 API 修改规则后，已有连接保持原来的出站．在组中选择其他出站时，已有连接的处理方式由 [`switch-behavior`](/docs/config/group/) 决定．

## 顺序与速度

第一条命中的规则决定结果．只有当连接匹配到需要某项信息的规则时，才会查询该信息，因此应将不需要查询的规则放在前面：

| 规则 | 查询 | 过程 |
| --- | --- | --- |
| 域名、端口、入站、只含域名的 `RULE-SET`、带 `no-resolve` 的目标 IP | `none` | 只比较已知信息 |
| 域名，由嗅探器得到，且 [`override-dest`](/docs/config/sniffer/) 为 `false` | `sniff` | 读取首段数据，已读取过则不再读取 |
| `UID`、`FWMARK` | `find-socket` | 查找本机套接字 |
| `GID` | `find-socket`，不使用 eBPF 时还需要 `find-process` | 查找套接字，必要时再查找其进程 |
| `PROCESS-*` | `find-socket`、`find-process` | 查找套接字，然后查找其进程 |
| `GEOSITE` | `none`，需先 `load-geosite` | 第一个连接会加载数据 |
| `DST-GEOIP`、`SRC-GEOIP` | `none`，需先 `load-geoip` | 第一个连接会加载数据 |
| `IP-ASN`、`SRC-IP-ASN` | `none`，需先 `load-asndata` | 第一个连接会加载数据 |
| `PROTOCOL`，客户端先发送数据，即所有[支持的协议](#xie-yi-shi-bie) | `sniff`、`find-protocol` | 读取客户端本来就会发送的首段数据 |
| `PROTOCOL`，[服务器先发送数据](#shui-xian-fa-song-shu-ju) | `sniff`、`find-protocol`，在[常用端口](/docs/config/perf/#perf-route)上为 `find-server-first-protocol` | 等待客户端并不会发送的数据，然后不命中 |
| `LUA` | 与 `PROTOCOL` 相同．带 `uid` 时还需要 `find-socket`，带 `process` 时还需要 `find-process` | 运行脚本 |
| 不带 `no-resolve` 的目标 IP | DNS | 目标为域名时查询其 IP |

`none` 表示不查询．`sniff` 表示由[嗅探器](/docs/config/sniffer/#xie-yi-shi-bie-fang-shi)读取客户端的首段数据，需要启用 `sniffer.enable`．其他名称是 [`perf.route`](/docs/config/perf/#perf-route) 中的选项，可以修改各项查询的时机．

`PROTOCOL` 规则是否等待取决于连接，而不是规则中的协议：`PROTOCOL,tls` 在 SMTP 连接上也会等待，因为 calibox 无法预知客户端不会发送数据．设置 `find-server-first-protocol: off` 后，在通常由服务器先发送数据的端口上不再等待，`PROTOCOL` 规则在这些端口上也不会命中．例外是规则中的协议都不会出现在 TCP 中，例如 `PROTOCOL,quic`：TCP 连接会直接跳过它，不读取任何数据．

逻辑规则内部的顺序没有影响：`AND,((PROCESS-NAME,curl),(DST-PORT,443))` 只在端口为 443 时查询进程．大量的 `DOMAIN`、`DOMAIN-SUFFIX` 或 `PROCESS-*` 规则与单条规则速度相近．

### 套接字与进程查找

在 Linux 上，使用 eBPF 时两种查找都更快．Windows 的一次查找会直接得到进程：

| | Linux，不使用 eBPF | Linux，使用 eBPF | Windows |
| --- | --- | --- | --- |
| `find-socket` | 通过 netlink 询问系统内核，得到 UID 和标记 | 读取 eBPF 程序在套接字打开时的记录，得到 UID、GID 和标记 | 在系统的连接表中搜索，得到进程 ID |
| `find-process` | 在 `/proc` 中搜索打开该套接字的进程，得到名称、路径和 GID | 记录中已有进程．名称和路径只从 `/proc` 读取一次，之后直接使用 | 由进程 ID 得到名称和路径 |
| 两者合计耗时 | 约 `10`–`16` 毫秒 | 约 `2`–`4` 微秒 | 约 `0.1` 毫秒，有 `1000` 个 TCP 连接时约 `1` 毫秒 |

需要查找时，calibox 会自动加载 eBPF 程序．以下情况使用较慢的方式：

- 系统内核或权限不满足[要求](/docs/config/perf/#ebpf-jin-cheng-cha-zhao)；
- 套接字在程序加载之前已经打开；
- calibox 运行在有独立 PID 命名空间的容器中．

Android 改为询问系统，不使用 eBPF．Windows 的套接字没有 UID、GID 和标记，因此 `UID`、`GID` 和 `FWMARK` 规则永远不会命中；查找其他用户的进程需要管理员权限．macOS 通过 `libproc` 查询 `UID`、`GID`、`PROCESS-NAME` 和 `PROCESS-PATH`（普通用户可查自身进程，root 可查所有进程）；套接字没有防火墙标记，`FWMARK` 规则不会命中．

### 缓存

- `RULE-SET`、`SUB-RULE` 文件和 `LUA` 脚本只在启动时读取并编译一次．使用同一文件的规则共用一份．
- [`route-cache-size`](/docs/config/perf/#yu-she-dang-wei-dui-bi) 不为 `0` 时会缓存选路结果，包括由 `RULE-SET` 和 `SUB-RULE` 文件得出的结果．命中缓存时不再检查任何规则．此缓存不包含 DNS 结果．
- 调用过 `LUA` 脚本的结果不会缓存，因为脚本每次的结果可能不同．在它之前的规则照常缓存，因此应将 `LUA` 规则放在最后．
- 只要有 `SRC-PORT` 规则，所有连接都不使用缓存，因为几乎每个连接的端口都不同．

## 子规则

```yaml
route:
  - 'SUB-RULE,(IN-USER,alice),rules/alice.yaml'
  - 'SUB-RULE,(AND,((NETWORK,UDP),(IN-PORT,1081))),rules/games'
  - 'MATCH,default'
```

```yaml
# <data-dir>/rules/alice.yaml
payload:
  - 'DOMAIN-SUFFIX,example.org,proxy'
  - 'DST-GEOIP,CN,DIRECT'
```

文件的查找方式和格式与 `RULE-SET` 相同，但其中的规则是完整规则，每条都有目标．全部未命中时，从 `SUB-RULE` 的下一条规则继续匹配．在文件末尾写 `MATCH` 可以避免继续．

文件中可以再使用 `SUB-RULE`，但不能使用 `SLOT`．

## 连接来源

`IN-INTERFACE` 支持 Linux、Android 和 Windows；`DSCP` 和 `FWMARK` 支持 Linux 和 Android．未知的值不匹配任何规则．Windows 上普通入站按连接到达的本地地址查找所属网卡别名（如 `Ethernet`、`WLAN`、`以太网`）．

| 入站 | `IN-INTERFACE` | `DSCP` | `FWMARK` |
| --- | --- | --- | --- |
| `http`、`https`、`socks5`、`mixed`，以及 `ss`、`vless` 的 TCP | 支持 | 支持 | 见下文 |
| `tproxy` | 支持 | 支持 | UDP 支持（Linux 5.19 及以上），TCP 见下文 |
| TUN | TUN 设备名；启用 `linux.auto-redirect` 时为实际网卡 | 支持 | 见下文 |
| `wireguard` | 不支持 | 支持，取隧道内数据包的值 | 不支持 |
| `hy2`、`ss` 的 UDP、ADTP 传输 | 不支持 | 不支持 | 不支持 |

- 对于 TCP，只有设置了 `sysctl net.ipv4.tcp_fwmark_accept=1`，内核才会传递数据包的标记．
- 对于本机程序，`FWMARK` 也匹配其套接字的 `SO_MARK`，需要 `CAP_NET_ADMIN`．
- `GID` 和本机套接字的 `FWMARK` 与 `UID`、`PROCESS-*` 一样需要查询本机套接字，由 [`perf.route`](/docs/config/perf/#perf-route) 控制．

## 协议识别

`PROTOCOL` 需要启用 [`sniffer.enable`](/docs/config/sniffer/)，否则永远不会命中．

- 连接匹配到此类规则或 `LUA` 规则时，会检查其首批数据，不限端口，且只检查规则中写出的协议．可以通过 [`perf.route.find-protocol`](/docs/config/perf/#perf-route) 修改识别时机．`sniffer.sniff` 只限制在哪些端口读取域名．`skip-src-address` 和 `skip-dst-address` 仍然生效．
- TCP 可识别 `tls`、`ssh`、`http`、`rdp`、`smb`、`mqtt` 和 `postgres`，UDP 可识别 `quic`、`dtls`、`wireguard` 和 `ntp`，两者都可识别 `bittorrent`、`stun` 和 `dns`．参见[协议识别方式](/docs/config/sniffer/#xie-yi-shi-bie-fang-shi)．由服务器先发送数据的协议无法识别，例如 FTP 和 SMTP．
- 由内核直接应答的 DNS 查询（`dns.hijack-dns`）不会进入 `route`．

### 谁先发送数据

在连接服务器之前，calibox 只能读取客户端发送的数据．如果客户端在等待服务器，就没有数据可读．`PROTOCOL` 支持的所有协议中，客户端都不会等待：

| 先发送的一方 | 协议 | 匹配到 `PROTOCOL` 或 `LUA` 规则时 |
| --- | --- | --- |
| 客户端 | `tls`、`http`、`bittorrent`、`rdp`、`smb`、`mqtt`、`postgres`、`quic`、`stun`、`dtls`、`wireguard`、`dns`、`ntp` | 可以识别，无需等待 |
| 双方 | `ssh` | 可以识别，无需等待．服务器往往先发送版本行，但常见客户端不等待它就会发送自己的版本行 |

如果由服务器先发送数据，则无法识别任何协议．在[此类连接的常用端口](/docs/config/perf/#perf-route)上等待约 `10` 毫秒，在其他端口上等待 `sniffer.timeout`（默认 `100` 毫秒）．要避免等待，可以用前面的规则决定这些连接，例如 `DST-PORT,21/25/3306,DIRECT`．

## 请求标记

程序可以在发给 HTTP 代理的请求中加入请求头 `X-Calibox-Mark`，由 `IN-MARK` 规则选路．这样，同一程序的不同连接可以使用不同的出站：

```bash
curl -x http://127.0.0.1:17890 --proxy-header 'X-Calibox-Mark: work' https://example.org
```

```yaml
route:
  - 'IN-MARK,work,office'
```

- 适用于 `http`、`https` 和 `mixed` 入站的 HTTP 代理请求，包括 `CONNECT`．SOCKS5 没有请求头，不能使用标记．
- 标记是一个名字，区分大小写，最长 `128` 字节，不能包含 `/` 和 `,`．标记无效或重复时返回 `400`．
- 内核会删除这个请求头，目标服务器看不到．
- 普通 HTTP 请求需要逐个写入．`https://` 网站的请求头在加密内容中，标记应写在 `CONNECT` 请求中，例如 curl 的 `--proxy-header`．
- 任何能使用该入站的程序都能写入任意标记，所以不要用它限制权限．需要限制时使用 `IN-USER`．

## ASN 数据库

`IP-ASN` 从 `data-dir` 读取 `ASN.mmdb`、`GeoLite2-ASN.mmdb` 或 `GeoIP2-ASN.mmdb`，支持 MaxMind 和 IPinfo 的格式．只有使用此类规则时才需要该文件，此时缺少文件，内核会自动下载 `ASN.mmdb`．来源和定时更新在 [`config.updates.asn`](/docs/config/config/#config-updates) 中设置．何时加载由 [`perf.route.load-asndata`](/docs/config/perf/#perf-route) 决定．

## 应用数据库

```yaml
route:
  - 'GEOAPP,telegram,proxy'               # 一个应用，包含所有系统的版本
  - 'GEOAPP,category-games,DIRECT'        # 一类应用
  - 'GEOAPP,!category-browser,DIRECT'     # 除浏览器以外的程序
```

`GEOAPP` 从 `data-dir` 读取 `geoapp.dat`，缺少文件时内核会自动下载．应用列表和名称见 [jadrens/geoapp](https://github.com/jadrens/geoapp)．来源和定时更新在 [`config.updates.geoapp`](/docs/config/config/#config-updates) 中设置．

数据库只按名称识别应用，一条命中即可：

| 名称 | 系统 |
| --- | --- |
| 进程名，忽略大小写和 `.exe` | Windows、Linux、macOS |
| 应用名，如 `Telegram.app`，包括应用内的辅助程序 | macOS |
| 包名，包括应用的其他进程 | Android |

- 程序改名后无法识别．
- 找不到连接所属的程序时，规则不会命中，取反时也一样．

## LUA 选路脚本

```yaml
route:
  - 'LUA,choose.lua,process,DIRECT'
```

```lua
-- data/choose.lua
return function(f)
  if f.host == 'api.example.org' then return 'DIRECT' end
  if f.process_name == 'curl' and f.network == 'tcp' then return true end
  return nil
end
```

规则有三种写法：`LUA,script.lua,TARGET`、`LUA,script.lua,uid,TARGET` 和 `LUA,script.lua,process,TARGET`．脚本路径相对于 `data-dir`，规范化后不能超出 `data-dir`．

- 输入表 `f` 包含 `host`、`ip`、`port`、`source_ip`、`source_port`、`inbound`、`user`、`user_id` 和 `network`，以及 `uid`、`gid`、`process_name`、`process_path`、`in_port`、`in_interface`、`in_mark`、`dscp`、`fwmark` 和 `protocol`（未知时为 `nil`）．
- 返回 `true` 时命中本行的 `TARGET`．返回非空 `string` 时，按出站名或组名解析．返回 `false` 或 `nil` 时跳过本行．
- 脚本在沙箱中运行，实现见 `crates/route/src/lua.rs`．沙箱移除了 `io`、`os` 和 `require`，并强制执行 `jit.off()`．
- 单次执行最多 200,000 条指令，每 1000 条检查一次．内存上限为 8 MiB．
