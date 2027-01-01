---
title: Lua 分流
sidebar_position: 8
description: 用脚本决定出口，附可以直接使用的例子．
---

# Lua 分流

普通规则写不出来的条件，可以用 Lua 脚本判断．先看[分流](/docs/guide/routing/)：能用普通规则写的就不要用脚本，普通规则更快，结果也会缓存．

## 第一个脚本

脚本放在 `data-dir` 中，返回一个函数．每个新连接调用一次：

```lua
-- <data-dir>/choose.lua
return function(f)
  if f.host == 'api.example.org' then
    return 'DIRECT'        -- 使用这个出站或组
  end
  if f.port == 22 then
    return true            -- 使用规则行中写的目标
  end
  return nil               -- 不处理，继续检查下一条规则
end
```

```yaml
route:
  - 'DST-GEOIP,LAN,DIRECT,no-resolve'
  - 'GEOSITE,cn,DIRECT'
  - 'LUA,choose.lua,proxy'          # 脚本返回 true 时使用 proxy
  - 'MATCH,proxy'
```

把 `LUA` 放在普通规则之后，这样大多数连接不需要运行脚本．

| 返回值 | 结果 |
| --- | --- |
| `true` | 使用规则行中的目标 |
| 字符串 | 使用该名称的出站或组，`DIRECT` 和 `REJECT` 也可以 |
| `false`、`nil` | 跳过，继续检查下一条规则 |

## 可以使用的信息

| 字段 | 内容 |
| --- | --- |
| `host`、`ip`、`port` | 目标．只知道域名时 `ip` 为 `nil` |
| `source_ip`、`source_port` | 来源 |
| `network` | `tcp`、`udp` 或 `icmp` |
| `inbound`、`in_port`、`in_interface` | 从哪里进入 |
| `user`、`user_id` | 已认证的用户 |
| `in_mark` | HTTP 代理请求中的[标记](/docs/config/route/#qing-qiu-biao-ji) |
| `protocol` | 识别出的协议，如 `tls`．需要开启 [`sniffer`](/docs/config/sniffer/) |
| `uid`、`gid` | 本机程序的用户．规则写成 `LUA,choose.lua,uid,proxy` |
| `process_name`、`process_path` | 本机的程序．规则写成 `LUA,choose.lua,process,proxy` |
| `dscp`、`fwmark` | 数据包的标记 |

不知道的字段为 `nil`，使用前先判断，否则脚本会出错．

## 例子

### 用表代替很多条规则

```lua
local exits = {
  ['example.com'] = 'us',
  ['example.net'] = 'jp',
  ['example.org'] = 'DIRECT',
}

return function(f)
  local host = f.host
  -- 依次检查 a.b.example.com、b.example.com、example.com
  while host do
    if exits[host] then return exits[host] end
    host = host:match('^[^.]+%.(.+)$')
  end
end
```

### 同一个网站固定使用同一个出口

根据域名计算出口，相同的域名总是得到相同的结果，重启后也不变：

```lua
local exits = { 'us', 'jp', 'sg' }

return function(f)
  local key = f.host or f.ip
  if not key then return nil end
  local hash = 5381
  for i = 1, #key do
    hash = (hash * 33 + key:byte(i)) % 4294967296
  end
  return exits[hash % #exits + 1]
end
```

组的 `load-balance` 也可以做到类似的效果，还会跳过不可用的节点．只有需要自己决定计算方法时才用脚本．

### 按设备选择

游戏机的 UDP 走低延迟的节点，其他设备访问大端口的 UDP 时直连：

```lua
return function(f)
  if f.network ~= 'udp' then return nil end
  if f.source_ip == '192.168.1.50' then return 'game' end
  if f.port >= 10000 then return 'DIRECT' end
end
```

### 限制用户能使用的端口

```lua
local allowed = { [80] = true, [443] = true }

return function(f)
  if f.user == 'guest' and not allowed[f.port] then
    return 'REJECT'
  end
end
```

## 限制

- 可以使用 `string`、`table`、`math` 和 `bit`．没有文件、网络和时间，因此不能按时间分流，也不能在脚本中打印日志．
- 一次最多执行 20 万条指令，内存最多 8 MiB．超出或出错时该连接失败，因此先在不重要的环境中测试．
- 脚本在函数之外的变量会一直保留到下次重载，可以用来计数．
- 修改脚本后要重新加载配置：`sudo systemctl reload calibox-core`．
- 结果不会缓存，脚本依次运行．连接很多时，把简单的条件写成普通规则．

全部说明见 [LUA 选路脚本](/docs/config/route/#lua-xuan-lu-jiao-ben)．
