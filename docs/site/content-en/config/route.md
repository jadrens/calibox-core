---
title: route
sidebar_position: 9
---

# route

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

A list of routing rules, checked from top to bottom. The first match decides the outbound, and traffic that matches no rule is rejected. The list is required and must not be empty. Geo data and `RULE-SET` files are compiled when the configuration loads, so matching does no file I/O.

## Rule Syntax

The format is `TYPE,PAYLOAD,TARGET[,options]`. `MATCH` has no payload. Sub-rules of logical rules and rules in `RULE-SET` files have no `TARGET`.

| Type | Example | Notes |
| --- | --- | --- |
| `DOMAIN` | `DOMAIN,api.example.org,proxy` | Exact match, case-insensitive |
| `DOMAIN-SUFFIX` | `DOMAIN-SUFFIX,example.org,proxy` | The domain and its subdomains |
| `DOMAIN-KEYWORD` | `DOMAIN-KEYWORD,tracker,REJECT` | Substring match |
| `DOMAIN-REGEX` | `DOMAIN-REGEX,^cdn[0-9]+\.example\.org$,proxy` | Rust `regex`, without lookaround or backreferences |
| `IP-CIDR` / `IP-CIDR6` | `IP-CIDR,198.51.100.0/24,DIRECT,no-resolve` | Destination CIDR; accepts `,src` and `,no-resolve` |
| `SRC-IP-CIDR` / `SRC-IP-CIDR6` | `SRC-IP-CIDR,203.0.113.0/24,DIRECT` | Source CIDR |
| `GEOIP` | `GEOIP,CN,DIRECT,no-resolve` | `geoip.dat` or MMDB; `LAN` is built in; `!` negates |
| `SRC-GEOIP` | `SRC-GEOIP,LAN,DIRECT` | GeoIP group of the source IP |
| `GEOSITE` | `GEOSITE,video@cn@!ads,proxy` | `geosite.dat`; supports `@attr`, `@!attr` and `!` |
| `DST-PORT` / `SRC-PORT` | `DST-PORT,80/443/8000-8100,proxy` | Ports and ranges, separated by `/` |
| `NETWORK` | `NETWORK,UDP,proxy` | `TCP` / `UDP` / `ICMP` |
| `IN-NAME` | `IN-NAME,local-http/local-socks,proxy` | List of inbound names |
| `IN-USER` / `IN-USER-ID` | `IN-USER,alice/bob,vip` | Authenticated username / global `users[].id` |
| `UID` | `UID,1000/2000-2005,proxy` | Socket UID; not available for raw TUN ICMP |
| `PROCESS-NAME` / `PROCESS-PATH` | `PROCESS-NAME,curl,proxy` | Process name (package name on Android) / path |
| `PROCESS-NAME-REGEX` / `PROCESS-PATH-REGEX` | `PROCESS-NAME-REGEX,^(curl\|wget)$,proxy` | Case-insensitive regex |
| `AND` / `OR` | `AND,((NETWORK,TCP),(DST-PORT,443)),proxy` | Can be nested up to depth `63` |
| `NOT` | `NOT,((NETWORK,TCP)),proxy` | Accepts one sub-condition |
| `RULE-SET` | `RULE-SET,lists/media.yaml,proxy,no-resolve` | Relative to `data-dir`; cannot be nested |
| `LUA` | `LUA,choose.lua[,uid\|process],TARGET` | Sandboxed LuaJIT script |
| `SLOT` | `SLOT,default` | Position for dynamic rules from `route.db` (`^[A-Za-z0-9_.-]{1,64}$`) |
| `MATCH` | `MATCH,DIRECT` | Matches everything; top level only |

Any top-level rule can carry a bandwidth weight and a rate limit after `TARGET`, e.g. `DOMAIN,api.example.org,proxy,p100:l100MiB2`. See [qos](/docs/config/qos/).

## LUA Script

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

Script paths are relative to `data-dir` and cannot point outside it. The input table `f` contains `host`, `ip`, `port`, `source_ip`, `source_port`, `inbound`, `user`, `user_id` and `network`. The fields `uid`, `process_name` and `process_path` are optional.

Scripts run in a sandbox, implemented in `crates/route/src/lua.rs`:

- `io`/`os`/`require` are removed, and JIT compilation is turned off with `jit.off()`.
- A script can execute at most 200,000 instructions. The count is checked every 1000 instructions.
- A script can use at most 8 MiB of memory.
