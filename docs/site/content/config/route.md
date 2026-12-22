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
  - 'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve'
  - 'GEOIP,LAN,DIRECT,no-resolve'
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
| `IP-CIDR` / `IP-CIDR6` | `IP-CIDR,198.51.100.0/24,DIRECT,no-resolve` | 目标 CIDR；可选 `,src` 和 `,no-resolve` |
| `SRC-IP-CIDR` / `SRC-IP-CIDR6` | `SRC-IP-CIDR,203.0.113.0/24,DIRECT` | 源 IP CIDR |
| `GEOIP` | `GEOIP,CN,DIRECT,no-resolve` | 内置 `LAN`；其余查 `geoip.dat` / MMDB；`!` 取反 |
| `SRC-GEOIP` | `SRC-GEOIP,LAN,DIRECT` | 源 IP 分组 |
| `GEOSITE` | `GEOSITE,video@cn@!ads,proxy` | `geosite.dat`；支持 `@attr`/`@!attr` 与 `!` 取反 |
| `DST-PORT` / `SRC-PORT` | `DST-PORT,80/443/8000-8100,proxy` | 单端口、闭区间、`/` 分隔 |
| `NETWORK` | `NETWORK,UDP,proxy` | `TCP` / `UDP` / `ICMP` |
| `IN-NAME` | `IN-NAME,local-http/local-socks,proxy` | 入站名，`/` 分隔 |
| `IN-USER` / `IN-USER-ID` | `IN-USER,alice/bob,vip` | 认证用户名 / 全局 `users[].id` |
| `UID` | `UID,1000/2000-2005,proxy` | 套接字 UID（TUN 原始 ICMP 没有 UID） |
| `PROCESS-NAME` / `PROCESS-PATH` | `PROCESS-NAME,curl,proxy` | 进程名（Android 为包名）/ 绝对路径 |
| `PROCESS-NAME-REGEX` / `PROCESS-PATH-REGEX` | `PROCESS-NAME-REGEX,^(curl\|wget)$,proxy` | 正则匹配，忽略大小写 |
| `AND` / `OR` | `AND,((NETWORK,TCP),(DST-PORT,443)),proxy` | 可嵌套，最大深度 `63` |
| `NOT` | `NOT,((NETWORK,TCP)),proxy` | 只能有 `1` 个子条件 |
| `RULE-SET` | `RULE-SET,lists/media.yaml,proxy,no-resolve` | 相对 `data-dir`；不能嵌套 `RULE-SET` |
| `LUA` | `LUA,choose.lua[,uid\|process],TARGET` | 本地 LuaJIT 脚本选路 |
| `SLOT` | `SLOT,default` | `route.db` 动态规则插入锚点（`^[A-Za-z0-9_.-]{1,64}$`） |
| `MATCH` | `MATCH,DIRECT` | 顶层兜底规则 |

还原 Fake-IP 后如果没有真实 IP，`GEOIP` 和 `IP-CIDR` 不会命中，也不会触发额外的 DNS 解析．

`GEOIP` 依次查找 `geoip.dat`、`Country.mmdb`、`GeoLite2-Country.mmdb`、`GeoIP2-Country.mmdb` 和 `geoip.mmdb`．

任意顶层规则可在 `TARGET` 后附加带宽权重与限速，例如 `DOMAIN,api.example.org,proxy,p100:l100MiB2`，见 [qos / 带宽调度](/docs/config/qos/)。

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

- 输入表 `f` 包含 `host`、`ip`、`port`、`source_ip`、`source_port`、`inbound`、`user`、`user_id` 和 `network`，并按需包含 `uid`、`process_name` 和 `process_path`．
- 返回 `true` 时命中本行的 `TARGET`．返回非空 `string` 时，按出站名或组名解析．返回 `false` 或 `nil` 时跳过本行．
- 脚本在沙箱中运行，实现见 `crates/route/src/lua.rs`．沙箱移除了 `io`、`os` 和 `require`，并强制执行 `jit.off()`．
- 单次执行最多 200,000 条指令，每 1000 条检查一次．内存上限为 8 MiB．
