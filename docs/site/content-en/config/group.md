---
title: groups
sidebar_position: 10
---

# groups

```yaml
groups:
  - name: default                    # Required, unique. Used as a target in route
    type: select                     # select | dialer. Required
    proxies: [edge, DIRECT, REJECT]  # Outbounds or other groups. The first one is the default. Required
    # switch-behavior: reset-conn    # reset-conn | keep-conn | trans-conn. Default: reset-conn
  - name: pool                       # Used as dialer-proxy of an outbound
    type: dialer                     # Chooses the first hop of a proxy chain
    proxies: [hop-a, DIRECT]         # Only outbounds, no groups. Required
    # switch-behavior: reset-conn    # As above. Default: reset-conn
    # enable-hidden: true            # Leave the group out of /proxies. Only for dialer. Default: true
```

Groups of outbounds. A `select` group chooses the outbound for matched traffic, and a `dialer` group chooses the upstream hop of a proxy chain.

With `mode: global`, all traffic goes through the group `GLOBAL`. If you do not define it, it is created with all groups, all outbounds, `DIRECT` and `REJECT`.

**`name`**: `string`

The name of the group. Required. It must be globally unique, and a `dialer` group cannot be named `GLOBAL`.

**`type`**: `string`

The type of the group. Required. Available values:

- `select`: uses the first entry by default. Groups can be nested without cycles. The selection is saved in `<data-dir>/select.db`.
- `dialer`: uses the first entry by default. It can contain `DIRECT` and outbounds, but no groups and no `reject` outbounds.

**`proxies`**: `list of strings`

The outbounds or child groups in this group. Required. Must not be empty.

**`enable-hidden`**: `boolean`

Whether to hide the group. This option is only valid for `dialer` groups. Default value is `true`. When set to `false`, the group is listed in `/proxies` and its selection is saved in `select.db`.

**`switch-behavior`**: `string`

How active connections through this group are handled when the selected outbound changes. Default value is `reset-conn`. Available values:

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

The `dialer` groups that `PUT /dialers/{name}` may select for this outbound, either the group or one of its members. Optional. If not specified, every `dialer` group and every outbound that can be an upstream hop is allowed. `[]` forbids changes at runtime, and `null` is not allowed.

Proxy chains have these limits:

- `direct`, `direct-lab`, `reject` and `adtp-*` outbounds cannot set `dialer-proxy`. All of them except `reject` can be used as an upstream hop.
- `http`/`https` outbounds carry TCP only.
- UDP over `socks5` and native UDP over `ss`/`ss2022` require upstream hops that support UDP.
- `hy2` with `quic.hop-ports` cannot be chained, because port hopping needs a UDP socket of its own.
- `tcp-plug-sip003` only works with `DIRECT` as the upstream hop.
