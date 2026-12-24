---
title: route / 路由
sidebar_position: 9
---

# route / 路由

```yaml
route:
  - 'SLOT,default'
  - 'LUA,choose.lua,process,DIRECT'
  - 'AND,((DOMAIN,localhost),(NETWORK,TCP)),default'
  - 'DST-IP-CIDR,127.0.0.0/8,DIRECT,no-resolve'
  - 'DST-GEOIP,LAN,DIRECT,no-resolve'
  - 'GEOSITE,cn,DIRECT'
  - 'RULE-SET,lists/media.yaml,default,no-resolve'
  - 'MATCH,default'
```

`route` 是必填的非空数组．规则按声明顺序匹配，采用首条命中的规则．全部未命中时拒绝连接．本地 Geo 数据与 `RULE-SET` 在编译规则时载入，匹配过程不读取磁盘．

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
| `GEOSITE` | `GEOSITE,video@cn@!ads,proxy` | `geosite.dat`；支持 `@attr`/`@!attr` 与 `!` 取反 |
| `DST-PORT` / `SRC-PORT` | `DST-PORT,80/443/8000-8100,proxy` | 单端口、闭区间、`/` 分隔 |
| `IN-PORT` | `IN-PORT,1080/2000-2010,proxy` | 入站端口．一个入站可以监听[多个端口](/docs/config/inbounds/#duo-ge-duan-kou) |
| `IN-INTERFACE` | `IN-INTERFACE,br-lan/eth0,proxy` | 连接进入的网卡．见[连接来源](#lian-jie-lai-yuan) |
| `DSCP` | `DSCP,46/8-10,proxy` | 首个数据包的 DSCP，`0–63` |
| `FWMARK` | `FWMARK,0x10/100-110,proxy` | 防火墙标记，十进制或 `0x` 十六进制 |
| `PROTOCOL` | `PROTOCOL,ssh/stun,DIRECT` | `tls`、`dtls`、`quic`、`http`、`ssh`、`dns` 或 `stun`．见[协议识别](#xie-yi-shi-bie) |
| `NETWORK` | `NETWORK,UDP,proxy` | `TCP` / `UDP` / `ICMP` |
| `IN-NAME` | `IN-NAME,local-http/local-socks,proxy` | 入站名，`/` 分隔 |
| `IN-USER` / `IN-USER-ID` | `IN-USER,alice/bob,vip` | 认证用户名 / 全局 `users[].id` |
| `UID` | `UID,1000/2000-2005,proxy` | 套接字 UID（TUN 原始 ICMP 没有 UID） |
| `GID` | `GID,1000/2000-2005,proxy` | 本机进程的用户组 |
| `PROCESS-NAME` / `PROCESS-PATH` | `PROCESS-NAME,curl,proxy` | 进程名（Android 为包名）/ 绝对路径 |
| `PROCESS-NAME-REGEX` / `PROCESS-PATH-REGEX` | `PROCESS-NAME-REGEX,^(curl\|wget)$,proxy` | 正则匹配，忽略大小写 |
| `AND` / `OR` | `AND,((NETWORK,TCP),(DST-PORT,443)),proxy` | 可嵌套，最大深度 `63` |
| `NOT` | `NOT,((NETWORK,TCP)),proxy` | 只能有 `1` 个子条件 |
| `RULE-SET` | `RULE-SET,lists/media.yaml,proxy,no-resolve` | 相对 `data-dir`；不能嵌套 `RULE-SET` |
| `SUB-RULE` | `SUB-RULE,(IN-USER,alice),rules/alice.yaml` | 条件命中时，继续匹配文件中的规则．见[子规则](#zi-gui-ze) |
| `LUA` | `LUA,choose.lua[,uid\|process],TARGET` | 本地 LuaJIT 脚本选路 |
| `SLOT` | `SLOT,default` | `route.db` 动态规则插入锚点（`^[A-Za-z0-9_.-]{1,64}$`） |
| `MATCH` | `MATCH,DIRECT` | 顶层兜底规则 |

还原 Fake-IP 后如果没有真实 IP，`DST-GEOIP` 和 `DST-IP-CIDR` 不会命中，也不会触发额外的 DNS 解析．

`DST-GEOIP` 依次查找 `geoip.dat`、`Country.mmdb`、`GeoLite2-Country.mmdb`、`GeoIP2-Country.mmdb` 和 `geoip.mmdb`．

`PROCESS-PATH` 和 `PROCESS-PATH-REGEX` 在 Android 上可以写入配置，但不会命中．

任意顶层规则可在 `TARGET` 后附加带宽权重与限速，例如 `DOMAIN,api.example.org,proxy,p100:l100MiB2`，见 [qos / 带宽调度](/docs/config/qos/)。

## 顺序与速度

第一条命中的规则决定结果．只有当连接匹配到需要某项信息的规则时，才会查询该信息，因此应将不需要查询的规则放在前面：

| 规则 | 查询 |
| --- | --- |
| 域名、端口、入站、只含域名的 `RULE-SET`、带 `no-resolve` 的目标 IP | 无 |
| `UID`、`FWMARK` | 本机套接字 |
| `PROCESS-*`、`GID` | 本机套接字，然后是其进程 |
| `GEOSITE`、`DST-GEOIP`、`IP-ASN` | 无，但第一个连接会加载数据 |
| `PROTOCOL`、`LUA` | 客户端的首批数据（启用 `sniffer.enable` 时） |
| 不带 `no-resolve` 的目标 IP | DNS（目标为域名时） |

逻辑规则内部的顺序没有影响：`AND,((PROCESS-NAME,curl),(DST-PORT,443))` 只在端口为 443 时查询进程．大量的 `DOMAIN`、`DOMAIN-SUFFIX` 或 `PROCESS-*` 规则与单条规则速度相近．

[`perf.route`](/docs/config/perf/#perf-route) 列出了每种规则需要查询或加载的信息，并可以修改．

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

`IN-INTERFACE`、`DSCP` 和 `FWMARK` 支持 Linux 和 Android．未知的值不匹配任何规则．

| 入站 | `IN-INTERFACE` | `DSCP` | `FWMARK` |
| --- | --- | --- | --- |
| `http`、`https`、`socks5`、`mixed`，以及 `ss`、`vless` 的 TCP | 支持 | 支持 | 见下文 |
| `tproxy` | 支持 | 支持 | UDP 支持（Linux 5.19 及以上），TCP 见下文 |
| TUN | TUN 设备名；启用 `enable-auto-redirect` 时为实际网卡 | 支持 | 见下文 |
| `wireguard` | 不支持 | 支持，取隧道内数据包的值 | 不支持 |
| `hy2`、`ss` 的 UDP、ADTP 传输 | 不支持 | 不支持 | 不支持 |

- 对于 TCP，只有设置了 `sysctl net.ipv4.tcp_fwmark_accept=1`，内核才会传递数据包的标记．
- 对于本机程序，`FWMARK` 也匹配其套接字的 `SO_MARK`，需要 `CAP_NET_ADMIN`．
- `GID` 和本机套接字的 `FWMARK` 与 `UID`、`PROCESS-*` 一样需要查询本机套接字，由 [`perf.route`](/docs/config/perf/#perf-route) 控制．

## 协议识别

`PROTOCOL` 需要启用 [`sniffer.enable`](/docs/config/sniffer/)，否则永远不会命中．

- 连接匹配到此类规则或 `LUA` 规则时，会检查其首批数据，不限端口．可以通过 [`perf.sniff`](/docs/config/perf/#perf-sniff) 修改．`sniffer.sniff` 只限制在哪些端口读取域名．`skip-src-address` 和 `skip-dst-address` 仍然生效．
- TCP 可识别 `tls`、`http`、`ssh` 和 `dns`，UDP 可识别 `quic`、`dtls` 和 `dns`，两者都可识别 `stun`．
- 由服务端先发送数据的连接匹配到此类规则时需要等待．在此类协议的[常用端口](/docs/config/sniffer/#mo-ren-xie-yi-yu-zhi-xing-shun-xu)上约等待 `10` 毫秒，在其他端口上等待 `sniffer.timeout`（默认 `100` 毫秒）．SSH 客户端通常先发送数据，不需要等待．要避免等待，可以用前面的规则决定这些连接，例如 `DST-PORT,25/3306,DIRECT`．
- 由内核直接应答的 DNS 查询（`dns.enable-dns-hijack`）不会进入 `route`．

## ASN 数据库

`IP-ASN` 从 `data-dir` 读取 `ASN.mmdb`、`GeoLite2-ASN.mmdb` 或 `GeoIP2-ASN.mmdb`，支持 MaxMind 和 IPinfo 的格式．只有使用此类规则时才需要该文件，此时缺少文件会导致配置报错．可以通过 [`config.updates.asn`](/docs/config/config/#config-updates) 更新，但启动内核时文件必须已经存在．何时加载由 [`perf.route.load-asndata`](/docs/config/perf/#perf-route) 决定．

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

- 输入表 `f` 包含 `host`、`ip`、`port`、`source_ip`、`source_port`、`inbound`、`user`、`user_id` 和 `network`，以及 `uid`、`gid`、`process_name`、`process_path`、`in_port`、`in_interface`、`dscp`、`fwmark` 和 `protocol`（未知时为 `nil`）．
- 返回 `true` 时命中本行的 `TARGET`．返回非空 `string` 时，按出站名或组名解析．返回 `false` 或 `nil` 时跳过本行．
- 脚本在沙箱中运行，实现见 `crates/route/src/lua.rs`．沙箱移除了 `io`、`os` 和 `require`，并强制执行 `jit.off()`．
- 单次执行最多 200,000 条指令，每 1000 条检查一次．内存上限为 8 MiB．
