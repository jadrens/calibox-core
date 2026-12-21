---
title: groups 与 route
sidebar_position: 6
---

# groups 与 route

`route` 为必填非空列表，按顺序首条命中生效；全部未命中则拒绝。规则编译时加载本地 Geo 与 `RULE-SET`，热路径匹配零 I/O。

## `route` 规则语法

格式：`TYPE,PAYLOAD,TARGET[,options]`（`MATCH` 无 payload；逻辑子条件与 `RULE-SET` 内部省略 `TARGET`）。

| 类型 | 示例 | 说明 |
| --- | --- | --- |
| `DOMAIN` | `DOMAIN,api.example.org,proxy` | 精确匹配（忽略大小写与末尾根点） |
| `DOMAIN-SUFFIX` | `DOMAIN-SUFFIX,example.org,proxy` | 根域与各级子域 |
| `DOMAIN-KEYWORD` | `DOMAIN-KEYWORD,tracker,REJECT` | 子串匹配 |
| `DOMAIN-REGEX` | `DOMAIN-REGEX,^cdn[0-9]+\.example\.org$,proxy` | Rust `regex`（忽略大小写，无环视/反向引用） |
| `IP-CIDR` / `IP-CIDR6` | `IP-CIDR,198.51.100.0/24,DIRECT,no-resolve` | 目标 CIDR；可选 `,src`、`,no-resolve` |
| `SRC-IP-CIDR` / `SRC-IP-CIDR6` | `SRC-IP-CIDR,203.0.113.0/24,DIRECT` | 源 IP CIDR |
| `GEOIP` | `GEOIP,CN,DIRECT,no-resolve` | 内置 `LAN`；其余查 `geoip.dat` / MMDB；`!` 取反 |
| `SRC-GEOIP` | `SRC-GEOIP,LAN,DIRECT` | 源 IP 分组 |
| `GEOSITE` | `GEOSITE,video@cn@!ads,proxy` | `geosite.dat`；支持 `@attr`/`@!attr` 与 `!` 取反 |
| `DST-PORT` / `SRC-PORT` | `DST-PORT,80/443/8000-8100,proxy` | 单端口、闭区间、`/` 分隔 |
| `NETWORK` | `NETWORK,UDP,proxy` | `TCP` / `UDP` / `ICMP` |
| `IN-NAME` | `IN-NAME,local-http/local-socks,proxy` | 入站名，`/` 分隔 |
| `IN-USER` / `IN-USER-ID` | `IN-USER,alice/bob,vip` | 认证用户名 / 全局 `users[].id` |
| `UID` | `UID,1000/2000-2005,proxy` | 套接字 UID（TUN 原始 ICMP 无 UID） |
| `PROCESS-NAME` / `PROCESS-PATH` | `PROCESS-NAME,curl,proxy` | 进程名（Android 为包名）/ 绝对路径 |
| `PROCESS-NAME-REGEX` / `PROCESS-PATH-REGEX` | `PROCESS-NAME-REGEX,^(curl\|wget)$,proxy` | 忽略大小写正则 |
| `AND` / `OR` | `AND,((NETWORK,TCP),(DST-PORT,443)),proxy` | 可嵌套，最大深度 `63` |
| `NOT` | `NOT,((NETWORK,TCP)),proxy` | 仅限 `1` 个子条件 |
| `RULE-SET` | `RULE-SET,lists/media.yaml,proxy,no-resolve` | 相对 `data-dir`；禁嵌套 `RULE-SET` |
| `LUA` | `LUA,choose.lua[,uid\|process],TARGET` | 本地 LuaJIT 脚本选路 |
| `SLOT` | `SLOT,default` | `route.db` 动态规则插入锚点（`^[A-Za-z0-9_.-]{1,64}$`） |
| `MATCH` | `MATCH,DIRECT` | 顶层兜底规则 |

注：Fake-IP 还原后若无真实 IP，`GEOIP` / `IP-CIDR` 不会命中且不触发额外 DNS 解析。`GEOIP` 查找顺序：`geoip.dat` → `Country.mmdb` → `GeoLite2-Country.mmdb` → `GeoIP2-Country.mmdb` → `geoip.mmdb`。

## `groups` 策略组

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `name` | `string` | 必填 | 唯一名称；`dialer` 组禁名为 `GLOBAL` |
| `type` | `string` | 必填 | `select` / `dialer` |
| `proxies` | `string[]` | 必填 | 非空；`dialer` 组禁嵌套其他组 |
| `enable-hidden` | `bool` | `true`（仅 `dialer`） | `false` 时在 `/proxies` 公开并写入 `select.db` |

- `select`：默认选首项，支持嵌套（校验无环），切换写入 `<data-dir>/select.db`。`mode: global` 使用 `GLOBAL` 组。
- `dialer`：仅供 `dialer-proxy` 与 `/dialers` 使用。

## `dialer-proxy` 与 `allowed-dialer-group`

| 字段（仅出站） | 默认 | 约束 |
| --- | --- | --- |
| `dialer-proxy` | 直拨 | 出站名、`dialer` 组名或 `DIRECT`；禁 `null` |
| `allowed-dialer-group` | 全部 `dialer` 组 | `PUT /dialers/{name}` 授权白名单；`[]` 禁覆盖；禁 `null` |

- 展开全部成员校验无环，最大链路长度 **`16`**。
- `direct`、`reject` 与 `adtp-*` 出站本身禁设 `dialer-proxy`（但可作为前置跳被指向）。
- `http`/`https` 仅支持 TCP；`socks5` UDP 与原生 `ss`/`ss2022` UDP 要求前置跳支持 UDP；`hy2` 链式下不支持 `ports` 跳端口；`tcp-plug-sip003` 不支持链式。

## LuaJIT 沙盒

- 规则：`LUA,script.lua,TARGET` | `LUA,script.lua,uid,TARGET` | `LUA,script.lua,process,TARGET`。
- 路径相对 `data-dir`，规范化后**禁止越出 `data-dir`**。
- 脚本返回 `function(f) ... end`，`f` 含 `host`、`ip`、`port`、`source_ip`、`source_port`、`inbound`、`user`、`user_id`、`network` 及按需 `uid`、`process_name`、`process_path`。
- 返回值：`true` 命中本行 `TARGET`；非空 `string` 按出站/组名解析；`false`/`nil` 跳过。
- 沙箱（`crates/route/src/lua.rs`）：移除 `io`/`os`/`require`，强制 `jit.off()`，单次预算 **200,000 条指令**（每 1000 条检查钩子），内存上限 **8 MiB**。

## 示例

```yaml
groups:
  - name: default
    type: select
    proxies: [edge, DIRECT, REJECT]
  - name: pool
    type: dialer
    enable-hidden: true
    proxies: [hop-a, DIRECT]

route:
  - 'SLOT,default'
  - 'LUA,choose.lua,process,DIRECT'
  - 'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve'
  - 'GEOIP,LAN,DIRECT,no-resolve'
  - 'GEOSITE,cn,DIRECT'
  - 'RULE-SET,lists/media.yaml,default,no-resolve'
  - 'MATCH,default'
```

```lua
-- data/choose.lua
return function(f)
  if f.host == 'api.example.org' then return 'DIRECT' end
  if f.process_name == 'curl' and f.network == 'tcp' then return true end
  return nil
end
```
