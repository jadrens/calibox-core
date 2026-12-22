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

Groups of outbounds. A `select` group chooses the outbound for matched traffic, and a `dialer` group chooses the upstream hop of a proxy chain. With `mode: global`, all traffic goes through the `GLOBAL` group.

**`name`**: `string`

The name of the group. Required. It must be globally unique, and a `dialer` group cannot be named `GLOBAL`.

**`type`**: `string`

The type of the group. Required. Available values:

- `select`: uses the first entry by default. Groups can be nested without cycles. The selection is saved in `<data-dir>/select.db`.
- `dialer`: cannot be nested.

**`proxies`**: `list of strings`

The outbounds or child groups in this group. Required. Must not be empty.

**`enable-hidden`**: `boolean`

Whether to hide the group. This option is only valid for `dialer` groups. Default value is `true`. When set to `false`, the group is listed in `/proxies` and its selection is saved in `select.db`.

**`switch-behavior`**: `string`

How active connections through this group are handled when the selected outbound changes. Default value is `reset-conn`. The alias `switch-behaviour` is also accepted. Available values:

- `reset-conn`: resets the active connections that depend on this group, so clients reconnect through the new outbound.
- `keep-conn`: keeps existing connections on the previous outbound. Only new connections use the new selection.
- `trans-conn`: tries to migrate eligible connections to the new outbound, and resets those that cannot be migrated.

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

The upstream outbound or `dialer` group used to reach this outbound. Optional. `null` is not allowed. Cycles are checked across all members, and a chain can have at most `16` hops.

**`allowed-dialer-group`**: `list of strings`

The `dialer` groups that `PUT /dialers/{name}` may select for this outbound. Optional. If not specified, all `dialer` groups are allowed. `[]` forbids runtime overrides, and `null` is not allowed.

- `direct`, `reject` and `adtp-*` outbounds cannot set `dialer-proxy`. They can still be used as an upstream hop.
- `http`/`https` outbounds carry TCP only.
- UDP over `socks5` and native UDP over `ss`/`ss2022` require upstream hops that support UDP.
- `hy2` does not use `ports` hopping when chained.
- `tcp-plug-sip003` cannot be chained.
