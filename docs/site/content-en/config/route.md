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

Required non-empty list evaluated top-to-bottom on first match; unmatched flows are rejected. Geo data and `RULE-SET` files are compiled at load time with zero hot-path I/O.

## Rule Syntax

Format: `TYPE,PAYLOAD,TARGET[,options]` (`MATCH` omits payload; logical sub-rules and `RULE-SET` files omit `TARGET`).

| Type | Example | Notes |
| --- | --- | --- |
| `DOMAIN` | `DOMAIN,api.example.org,proxy` | Exact match (case-insensitive) |
| `DOMAIN-SUFFIX` | `DOMAIN-SUFFIX,example.org,proxy` | Apex domain and subdomains |
| `DOMAIN-KEYWORD` | `DOMAIN-KEYWORD,tracker,REJECT` | Substring match |
| `DOMAIN-REGEX` | `DOMAIN-REGEX,^cdn[0-9]+\.example\.org$,proxy` | Rust `regex` (no lookaround/backrefs) |
| `IP-CIDR` / `IP-CIDR6` | `IP-CIDR,198.51.100.0/24,DIRECT,no-resolve` | Target CIDR; optional `,src`, `,no-resolve` |
| `SRC-IP-CIDR` / `SRC-IP-CIDR6` | `SRC-IP-CIDR,203.0.113.0/24,DIRECT` | Source CIDR |
| `GEOIP` | `GEOIP,CN,DIRECT,no-resolve` | Built-in `LAN`; `geoip.dat` / MMDB; `!` negates |
| `SRC-GEOIP` | `SRC-GEOIP,LAN,DIRECT` | Source IP group |
| `GEOSITE` | `GEOSITE,video@cn@!ads,proxy` | `geosite.dat`; `@attr`/`@!attr` and `!` |
| `DST-PORT` / `SRC-PORT` | `DST-PORT,80/443/8000-8100,proxy` | Single ports, ranges, `/`-separated |
| `NETWORK` | `NETWORK,UDP,proxy` | `TCP` / `UDP` / `ICMP` |
| `IN-NAME` | `IN-NAME,local-http/local-socks,proxy` | Inbound name list |
| `IN-USER` / `IN-USER-ID` | `IN-USER,alice/bob,vip` | Auth username / global `users[].id` |
| `UID` | `UID,1000/2000-2005,proxy` | Socket UID (no UID on raw TUN ICMP) |
| `PROCESS-NAME` / `PROCESS-PATH` | `PROCESS-NAME,curl,proxy` | Process name (Android package) / path |
| `PROCESS-NAME-REGEX` / `PROCESS-PATH-REGEX` | `PROCESS-NAME-REGEX,^(curl\|wget)$,proxy` | Case-insensitive regex |
| `AND` / `OR` | `AND,((NETWORK,TCP),(DST-PORT,443)),proxy` | Nested up to depth `63` |
| `NOT` | `NOT,((NETWORK,TCP)),proxy` | Single sub-condition only |
| `RULE-SET` | `RULE-SET,lists/media.yaml,proxy,no-resolve` | Relative to `data-dir`; no nesting |
| `LUA` | `LUA,choose.lua[,uid\|process],TARGET` | Sandboxed LuaJIT selector |
| `SLOT` | `SLOT,default` | Dynamic `route.db` anchor (`^[A-Za-z0-9_.-]{1,64}$`) |
| `MATCH` | `MATCH,DIRECT` | Top-level catch-all |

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

Paths resolve relative to `data-dir` and cannot escape it. Input table `f` provides `host`, `ip`, `port`, `source_ip`, `source_port`, `inbound`, `user`, `user_id`, `network`, plus optional `uid`, `process_name`, `process_path`.

Sandbox (`crates/route/src/lua.rs`): `io`/`os`/`require` removed, `jit.off()`, **200,000 instruction** budget (hook every 1000 instructions), **8 MiB** memory limit.
