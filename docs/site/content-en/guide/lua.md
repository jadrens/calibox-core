---
title: Routing with Lua
sidebar_position: 8
description: Choose the exit with a script, with examples that are ready to use.
---

# Routing with Lua

A Lua script can decide what ordinary rules cannot express. Read [Routing](/docs/guide/routing/) first, and use ordinary rules where they are enough. They are faster, and their results are cached.

## The first script

A script is a file in `data-dir` that returns a function. It is called once for every new connection:

```lua
-- <data-dir>/choose.lua
return function(f)
  if f.host == 'api.example.org' then
    return 'DIRECT'        -- use this outbound or group
  end
  if f.port == 22 then
    return true            -- use the target in the rule
  end
  return nil               -- go on with the next rule
end
```

```yaml
route:
  - 'DST-GEOIP,LAN,DIRECT,no-resolve'
  - 'GEOSITE,cn,DIRECT'
  - 'LUA,choose.lua,proxy'          # proxy is used when the script returns true
  - 'MATCH,proxy'
```

Put `LUA` after the ordinary rules, so that most connections do not run the script.

| Return value | Result |
| --- | --- |
| `true` | Uses the target in the rule |
| A string | Uses the outbound or group with this name, also `DIRECT` and `REJECT` |
| `false`, `nil` | Goes on with the next rule |

## What the script knows

| Field | Content |
| --- | --- |
| `host`, `ip`, `port` | The target. `ip` is `nil` if only the domain is known |
| `source_ip`, `source_port` | The source |
| `network` | `tcp`, `udp` or `icmp` |
| `inbound`, `in_port`, `in_interface` | Where it came in |
| `user`, `user_id` | The user who logged in |
| `in_mark` | The [mark](/docs/config/route/#request-marks) of a request to the HTTP proxy |
| `protocol` | The detected protocol, such as `tls`. Needs the [`sniffer`](/docs/config/sniffer/) |
| `uid`, `gid` | The user of a local program. Write the rule as `LUA,choose.lua,uid,proxy` |
| `process_name`, `process_path` | The local program. Write the rule as `LUA,choose.lua,process,proxy` |
| `dscp`, `fwmark` | Marks of the packet |

Unknown fields are `nil`. Check them before use, or the script fails.

## Examples

### A table instead of many rules

```lua
local exits = {
  ['example.com'] = 'us',
  ['example.net'] = 'jp',
  ['example.org'] = 'DIRECT',
}

return function(f)
  local host = f.host
  -- tries a.b.example.com, b.example.com and example.com
  while host do
    if exits[host] then return exits[host] end
    host = host:match('^[^.]+%.(.+)$')
  end
end
```

### The same exit for the same website

The exit is computed from the domain. The same domain always gets the same one, even after a restart:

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

A `load-balance` group does something similar and also skips outbounds that are down. Use a script only if you want to define the calculation yourself.

### By device

UDP from the game console uses a fast outbound. For other devices, UDP to high ports is direct:

```lua
return function(f)
  if f.network ~= 'udp' then return nil end
  if f.source_ip == '192.168.1.50' then return 'game' end
  if f.port >= 10000 then return 'DIRECT' end
end
```

### Limit the ports of a user

```lua
local allowed = { [80] = true, [443] = true }

return function(f)
  if f.user == 'guest' and not allowed[f.port] then
    return 'REJECT'
  end
end
```

## Limits

- `string`, `table`, `math` and `bit` are available. There are no files, network or time, so a script cannot route by the time of day or write to the log.
- One call may run 200,000 instructions and use 8 MiB of memory. If it exceeds them or fails, the connection fails. Test it where that does no harm.
- Variables outside the function are kept until the next reload, so a script can count.
- Reload the config after changing a script: `sudo systemctl reload calibox-core`.
- Results are not cached, and scripts run one at a time. With many connections, use ordinary rules for the simple conditions.

See [LUA scripts](/docs/config/route/#lua-script) for the full description.
