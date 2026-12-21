---
title: 路由与策略组
sidebar_position: 4
---

# 路由与策略组

`route` 是必填的非空规则列表，按声明顺序**自上而下取首条命中**；若全部规则均未命中，连接被拒绝。规则编译时加载本地 Geo 与 `RULE-SET` 文件，热路径匹配时不访问网络或文件系统。

## `route` 规则类型语法表

每条规则为字符串：常规形式 `TYPE,PAYLOAD,TARGET[,options]`；`MATCH` 无 payload；逻辑子条件与 `RULE-SET` 文件内条目省略 `TARGET`。规则类型名忽略大小写，空行与 `#` 注释跳过。

| 规则类型 | 语法与示例 | 匹配说明 |
| --- | --- | --- |
| `DOMAIN` | `DOMAIN,api.example.org,proxy` | 精确域名匹配（忽略 ASCII 大小写与末尾根点） |
| `DOMAIN-SUFFIX` | `DOMAIN-SUFFIX,example.org,proxy` | 后缀匹配（同时覆盖根域与任意层子域） |
| `DOMAIN-KEYWORD` | `DOMAIN-KEYWORD,tracker,REJECT` | 域名关键字子串匹配 |
| `DOMAIN-REGEX` | `DOMAIN-REGEX,^cdn[0-9]+\.example\.org$,proxy` | Rust `regex` 语法，默认忽略大小写，不支持环视与反向引用；量词逗号 `{1,3}` 兼容 |
| `IP-CIDR` / `IP-CIDR6` | `IP-CIDR,198.51.100.0/24,DIRECT,no-resolve` | 目标 IPv4/IPv6 CIDR；可选 `,src` 改匹配源 IP，`,no-resolve` 保留兼容（内核本就不触发额外 DNS） |
| `SRC-IP-CIDR` / `SRC-IP-CIDR6` | `SRC-IP-CIDR,203.0.113.0/24,DIRECT` | 客户端源 IP CIDR |
| `GEOIP` | `GEOIP,CN,DIRECT,no-resolve` | 目标 IP 分组（内置 `LAN`，国家码读取 `geoip.dat` 或 MMDB）；前缀 `!` 取反；可选 `,src` / `,no-resolve` |
| `SRC-GEOIP` | `SRC-GEOIP,LAN,DIRECT` | 客户端源 IP 分组 |
| `GEOSITE` | `GEOSITE,video@cn@!ads,proxy` | GeoSite 域名集（`geosite.dat`）；支持多属性 `@attr` / `@!attr`，前缀 `!` 整体取反 |
| `DST-PORT` | `DST-PORT,80/443/8000-8100,proxy` | 目标端口，支持单值、闭区间与 `/` 分隔 |
| `SRC-PORT` | `SRC-PORT,50000-51000,DIRECT` | 客户端源端口，格式同 `DST-PORT` |
| `NETWORK` | `NETWORK,UDP,proxy` | 传输层协议：`TCP` / `UDP` / `ICMP`（`ICMP` 需 `proxy.tun.forward-icmp: proxy`） |
| `IN-NAME` | `IN-NAME,local-http/local-socks,proxy` | 逻辑入站名精确匹配，`/` 分隔多值 |
| `IN-USER` | `IN-USER,alice/bob,vip` | 入站认证用户名精确匹配（`users[].name` 或内联 `username`），`/` 分隔 |
| `IN-USER-ID` | `IN-USER-ID,7/beta,vip` | 入站全局用户 `users[].id` 精确匹配，`/` 分隔 |
| `UID` | `UID,1000/2000-2005,proxy` | 内核套接字 `u32` UID（Android 为含多用户编号的完整 UID），`/` 分隔闭区间；原始 TUN ICMP 无 UID |
| `PROCESS-NAME` | `PROCESS-NAME,curl,proxy` | 进程名精确匹配（Android `VpnService` 下为应用包名，独立 CLI 支持 `:worker` 后缀） |
| `PROCESS-PATH` | `PROCESS-PATH,/usr/bin/curl,proxy` | 可执行文件绝对路径精确匹配 |
| `PROCESS-NAME-REGEX` | `PROCESS-NAME-REGEX,^(curl|wget)$,proxy` | 进程名正则（忽略大小写） |
| `PROCESS-PATH-REGEX` | `PROCESS-PATH-REGEX,^/opt/tools/.*$,proxy` | 进程路径正则（忽略大小写） |
| `AND` | `AND,((NETWORK,TCP),(DST-PORT,443)),proxy` | 逻辑与，可嵌套（最大深度 63），支持 `,no-resolve` |
| `OR` | `OR,((DOMAIN,a.example.org),(DOMAIN,b.example.org)),proxy` | 逻辑或，可嵌套，支持 `,no-resolve` |
| `NOT` | `NOT,((NETWORK,TCP)),proxy` | 逻辑非，**仅接受 1 个子条件**，支持 `,no-resolve` |
| `RULE-SET` | `RULE-SET,lists/media.yaml,proxy,no-resolve` | 本地规则集文件（相对 `data-dir`，自动尝试 `.yaml`/`.yml`/`.list`/`.txt`），支持 `payload:` / YAML 列表 / 逐行文本，**禁止嵌套 `RULE-SET`** |
| `LUA` | `LUA,choose.lua[,uid\|process],TARGET` | 本地 LuaJIT 可编程选路脚本，详见下文 |
| `SLOT` | `SLOT,default` | 动态路由规则（`route.db`）插入锚点；`default` 默认位于最前，`bottom` 位于最后一条 `MATCH` 前，自定义槽位名须匹配 `^[A-Za-z0-9_.-]{1,64}$` 且不可重复 |
| `MATCH` | `MATCH,DIRECT` | 仅可作为顶层兜底规则，全匹配 |

关键匹配行为：

- **Fake-IP 还原后**：目标若仅有还原域名而无真实 IP（如未同时获得嗅探 IP），`GEOIP`、`IP-CIDR` / `IP-CIDR6` 不会命中，也**不会**触发额外 DNS 解析。
- **GeoIP 数据查找顺序**：`GEOIP,LAN` 内置匹配私网、回环、链路本地、组播与未指定地址；其余分组优先读取 `<data-dir>/geoip.dat`，缺失时依次查找 `Country.mmdb`、`GeoLite2-Country.mmdb`、`GeoIP2-Country.mmdb`、`geoip.mmdb`（支持 MaxMind `country.iso_code`、sing-geoip 字符串、Meta-geoip0 字符串或数组）。
- **进程查询优化**：路由器汇总整张表与 `RULE-SET` 的最低查询需求；仅含 `UID` 时跳过 `/proc/<pid>/fd` 与 `exe` 目录扫描。信息缺失时对应基础条件为假（注意 `NOT` 仍会对其取反）。

## `groups` 策略组与拨号组

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| --- | --- | --- | --- | --- |
| `name` | `string` | 必填 | 非空且全局唯一；`dialer` 组禁止名为 `GLOBAL` | 组名称（不可与出站名、`DIRECT`、`REJECT` 冲突） |
| `type` | `string` | 必填 | `select` / `dialer` | 组类型 |
| `proxies` | `string[]` | 必填 | 非空列表 | 候选出站或子组；`dialer` 组内**禁止嵌套其他组** |
| `enable-hidden` | `bool` | `true`（仅 `dialer`） | 可选布尔 | 仅用于 `dialer` 组；设为 `false` 时同时作为可见选择组公开并参与 `select.db` 持久化 |

### `select` 选择组

- 默认选用 `proxies` 首项，允许引用其他 `select` 组（校验所有边，拒绝缺失引用与环路）。
- 切换仅影响新建 TCP 连接与 UDP 会话，实时写入 `<data-dir>/select.db`（WAL 模式；首次自动迁移旧 `selections.json`）；写入失败保留旧选择。
- `mode: global` 使用 `GLOBAL` 组；若未显式声明同名组/节点，系统自动按顺序加入可见组、全部出站、`DIRECT` 与 `REJECT`。

### `dialer` 拨号组

- 仅供出站的 `dialer-proxy` 与 `/dialers` 接口使用，默认隐藏（排除出 `/proxies`、`/group`、普通路由目标与自动 `GLOBAL`）。
- 设 `enable-hidden: false` 后可在 `/proxies/{组名}` 统一变更所有跟随该组的出站上游。

## `dialer-proxy` 与 `allowed-dialer-group` 链式规则

| 字段（仅出站） | 类型 | 默认值 | 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `dialer-proxy` | `string` | 无（直拨） | 出站名、`dialer` 组名或 `DIRECT`；禁显式 `null` | 前置拨号跳；省略时直接走物理套接字（即使 `DIRECT` 被同名覆盖也不会循环） |
| `allowed-dialer-group` | `string[]` | 省略（授权全部 `dialer` 组） | 禁显式 `null`；`[]` 禁止 API 覆盖 | 限定 REST API `PUT /dialers/{name}` 可切换到的组及其成员 |

硬性校验与运行时行为：

- **16 跳上限与无环校验**：启动校验展开默认拨号组及**全部成员**，拒绝未知引用、环路与超过 **16 个出站**（`MAX_DEPTH = 16`）的链路。
- **拒绝 `null`**：显式 `dialer-proxy: null` 或 `allowed-dialer-group: null` 会在解析阶段报错，防止意外放宽授权或退回直拨。
- **API 覆盖**：`GET /dialers/{name}` 查询；`PUT /dialers/{name}` 传 `{"name":"<成员或组>"}` 覆盖；`DELETE /dialers/{name}` 恢复配置默认值。覆盖状态持久化到 `<data-dir>/select.db`，重载时若违背授权或形成环路则忽略并回退配置默认值。只有授权组显式包含 `DIRECT` 时，API 才能直接将出站切到 `DIRECT`。
- **受限节点**：入站、`type: direct`、`type: reject` 及出站 `transport.type: adtp-*` 自身不可配置 `dialer-proxy`（但下游节点可通过 `dialer-proxy` 指向 ADTP 节点）。

### 链式协议兼容矩阵

| 目标出站协议 | 底层承载要求 | 链式限制 |
| --- | --- | --- |
| `http` / `https` | 上游支持 TCP | 仅 TCP |
| `socks5` | TCP 控制通道；UDP 需上游支持 UDP | 缺 UDP 时 UDP 建连报错 |
| `vless`（含 XUDP） | 上游支持 TCP | 无额外限制 |
| `ss` / `ss2022`（UoT） | 上游支持 TCP | 不支持外部 `tcp-plug-sip003` 客户端 |
| `ss` / `ss2022`（原生 UDP） | 上游支持 UDP | 缺 UDP 时报错 |
| `hy2` | 上游支持 UDP（QUIC） | 不支持 `ports` 跳端口 |
| `adtp-udp` / `adtp-ftcp-*` | 不可作为下游设 `dialer-proxy` | 可作为前置跳承载其他出站 |

## 多网卡与源 IP 绑定

| 字段 | 入站 | 出站 | 类型/约束 | 说明 |
| --- | --- | --- | --- | --- |
| `interface-name` | 支持 | 支持（除 `reject`） | `1..=15` 字节（Unix `IFNAMSIZ - 1`），无 `/` 与 `\0` | 绑定套接字到指定网卡（Linux/Android `SO_BINDTODEVICE`、macOS `IP_BOUND_IF`/`IPV6_BOUND_IF`、Windows `IP_UNICAST_IF`/`IPV6_UNICAST_IF`） |
| `bind-address` | 禁止 | 支持（除 `reject`） | 单播 IP 字符串或 1–2 个不同地址族 `[ipv4, ipv6]` | 绑定出站源 IP；拒绝端口、域名、`0.0.0.0`/`::`、组播、IPv4 映射 IPv6 |
| `routing-mark` | 禁止 | 支持（除 `reject`） | `1..=2147483647`（Linux `SO_MARK`） | 覆盖进程级 `proxy.tun.routing-mark` |

边界与平台要点：

- 入站绑定监听 IP 直接写在 `listen` 上；不同 `interface-name` 的入站可复用同一通配监听端口。
- 仅配置单栈 `bind-address`（如仅 IPv4）时，出站直拨与 `direct` 解析自动过滤目标地址族；目标无同族地址时直接返回 `AddrNotAvailable`，绝不回退未绑定源 IP 的另一地址族。
- Linux 下绑定源 IP 的出站 TCP 套接字自动启用 `IP_BIND_ADDRESS_NO_PORT`。
- `hy2` 端口跳跃轮换套接字时继承同一绑定；`proxy.tun.enable-endpoint-independent-nat` 按 `(客户端源, 地址族, 绑定参数)` 隔离共享 UDP 套接字。
- 外部独立进程 `tcp-plug-sip003` 不支持 `interface-name` 与 `bind-address`。

## LuaJIT 可编程选路脚本

规则语法：

- `LUA,script.lua,TARGET`：仅传递常规流字段。
- `LUA,script.lua,uid,TARGET`：额外查询并传入 `uid`。
- `LUA,script.lua,process,TARGET`：额外查询并传入 `uid`、`process_name`、`process_path`。

脚本路径相对 `config.data-dir` 解析，**规范化路径必须位于 `data-dir` 内**（越界路径如 `../secret.lua` 直接报错）。脚本须返回函数 `function(f) ... end`。

### 输入表 `f` 字段

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `host` | `string` | Fake-IP 还原后的域名或 IP 字面量 |
| `ip` | `string` / `nil` | 可用的目标 IP |
| `port` | `number` | 目标端口 |
| `source_ip` | `string` | 规范化客户端源 IP |
| `source_port` | `number` | 客户端源端口 |
| `inbound` | `string` | 入站名称 |
| `user` | `string` / `nil` | 已认证用户名 |
| `user_id` | `string` / `nil` | 已认证用户 ID |
| `network` | `string` | `'tcp'` / `'udp'` / `'icmp'` |
| `uid` | `number` / `nil` | 套接字 UID（需规则或全局表请求 `uid`/`process`） |
| `process_name` | `string` / `nil` | 进程名或包名（需请求 `process`） |
| `process_path` | `string` / `nil` | 可执行文件路径（需请求 `process`） |

### 返回值与沙箱限制

- `true`：命中本行 `TARGET`。
- 非空 `string`：按出站名或策略组动态解析（运行时校验，不存在则拒绝请求）。
- `false` 或 `nil`：未命中，继续评估下一条规则。
- 其他返回值或运行时错误：拒绝本次连接。
- **沙箱与预算**（来自 `crates/route/src/lua.rs`）：
  - 每个路由器共用 1 个 LuaJIT VM，按规范路径缓存闭包（闭包状态可跨请求保留，调用串行加锁）。
  - 仅暴露基础安全函数（`assert`、`error`、`ipairs`、`next`、`pairs`、`select`、`tonumber`、`tostring`、`type`、`unpack`）、拷贝后的 `bit`/`math`/`string`/`table` 与只读 `jit_version`；移除 `io`、`os`、`require`。
  - 强制关闭 JIT 编译（`jit.off()`），以每 1000 条指令检查一次钩子，单次加载/调用指令预算为 **200,000 条**，VM 内存上限为 **8 MiB**；死循环或超限将被中止。

## 完整示例

```yaml
outbounds:
  - name: wan1-direct
    type: direct
    interface-name: eth0
    bind-address: ['198.51.100.2', '2001:db8::2']
  - name: wan2-direct
    type: direct
    interface-name: pppoe0
    bind-address: '203.0.113.8'
  - name: hop-a
    type: socks5
    server: 198.51.100.10
    port: 1080
    allowed-dialer-group: []
  - name: edge
    type: socks5
    server: edge.example.org
    port: 1080
    dialer-proxy: pool
    allowed-dialer-group: [pool]

groups:
  - name: default
    type: select
    proxies: [edge, DIRECT, REJECT]
  - name: pool
    type: dialer
    enable-hidden: true
    proxies: [hop-a, wan1-direct, wan2-direct]

route:
  - 'SLOT,default'
  - 'LUA,choose.lua,process,DIRECT'
  - 'AND,((DOMAIN,localhost),(NETWORK,TCP)),DIRECT'
  - 'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve'
  - 'GEOIP,LAN,DIRECT,no-resolve'
  - 'GEOSITE,cn,DIRECT'
  - 'RULE-SET,lists/media.yaml,default,no-resolve'
  - 'MATCH,default'
```

`data/choose.lua` 示例：

```lua
return function(f)
  if f.host == 'api.example.org' then return 'DIRECT' end
  if f.process_name == 'curl' and f.network == 'tcp' then return true end
  return nil
end
```
