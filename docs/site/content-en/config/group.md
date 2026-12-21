---
title: groups
sidebar_position: 10
---

# groups

```yaml
groups:
  - name: default
    type: select
    switch-behavior: reset-conn
    proxies: [edge, DIRECT, REJECT]
  - name: pool
    type: dialer
    enable-hidden: true
    switch-behavior: reset-conn
    proxies: [hop-a, DIRECT]
```

Policy selection groups and outbound chaining dialer groups. `mode: global` routes through the `GLOBAL` group.

## GroupObject

**`name`**: `string`

Required. Globally unique; `dialer` groups cannot be named `GLOBAL`.

**`type`**: `string`

Required. `select` (defaults to first entry, supports nested acyclic groups, persisted in `<data-dir>/select.db`) or `dialer` (no nesting).

**`proxies`**: `[string]`

Required non-empty list of outbound or child group names.

**`enable-hidden`**: `bool`

`dialer` only, default `true`. Set `false` to expose in `/proxies` and persist in `select.db`.

**`switch-behavior`**: `string`

Default `reset-conn` (alias `switch-behaviour`). Controls how active connections routed through this group are handled when the selected outbound changes:
- `reset-conn` (default): immediately resets active connections depending on this group so clients reconnect over the new outbound.
- `keep-conn`: keeps existing connections on the previous outbound; only new connections use the new selection.
- `trans-conn`: attempts seamless migration onto the new outbound for eligible connections, falling back to resetting non-migratable ones.

## `dialer-proxy` & `allowed-dialer-group`

```yaml
outbounds:
  - name: edge
    type: socks5
    server: edge.example.org
    port: 1080
    dialer-proxy: pool
    allowed-dialer-group: [pool]
```

**`dialer-proxy`**: `string`

Optional upstream outbound or `dialer` group name (`null` forbidden). Acyclic validation across all members, max chain length `16`.

**`allowed-dialer-group`**: `[string]`

Optional whitelist for `PUT /dialers/{name}`; `[]` forbids runtime overrides; omitted allows all `dialer` groups (`null` forbidden).

- `direct`, `reject`, and `adtp-*` outbounds cannot set `dialer-proxy` themselves (they may be targeted as upstream hops).
- `http`/`https` are TCP-only; `socks5` and native `ss`/`ss2022` UDP require UDP-capable upstream hops; `hy2` disables `ports` hopping when chained; `tcp-plug-sip003` cannot be chained.
