---
title: groups
sidebar_position: 10
---

# groups

```yaml typical select
groups:
  - name: default
    type: select
    proxies: [auto, edge-a, DIRECT]   # The first entry is the default
```

```yaml full select
groups:
  - name: default                               # Unique. Required
    type: select                                # Required
    proxies: [auto, edge-a, DIRECT]             # Outbounds or other groups, the first is the default. Required
    switch-behavior: reset-conn                 # reset-conn | keep-conn | trans-conn. Default: reset-conn
    enable-hidden: false                        # Hide in dashboards. Default: false
    # icon: https://example.org/a.png           # Icon shown in dashboards
```

```yaml typical url-test
groups:
  - name: auto
    type: url-test
    proxies: [edge-a, edge-b]
    tolerance: 50                     # Switch only if more than 50 ms faster
```

```yaml full url-test
groups:
  - name: auto                                  # Unique. Required
    type: url-test                              # Required
    proxies: [edge-a, edge-b]                   # Outbounds or other groups. Required
    tolerance: 0                                # Switch only if faster by more than this, in ms, 0-65535. Default: 0
    <!-- quote: yaml-group-health -->
    switch-behavior: reset-conn                 # reset-conn | keep-conn | trans-conn. Default: reset-conn
    enable-hidden: false                        # Hide in dashboards. Default: false
    # icon: https://example.org/a.png           # Icon shown in dashboards
```

```yaml typical fallback
groups:
  - name: fb
    type: fallback
    proxies: [edge-a, edge-b]         # edge-a is used, and edge-b while edge-a is down
```

```yaml full fallback
groups:
  - name: fb                                    # Unique. Required
    type: fallback                              # Required
    proxies: [edge-a, edge-b]                   # Outbounds or other groups, the first ones are preferred. Required
    <!-- quote: yaml-group-health -->
    switch-behavior: reset-conn                 # reset-conn | keep-conn | trans-conn. Default: reset-conn
    enable-hidden: false                        # Hide in dashboards. Default: false
    # icon: https://example.org/a.png           # Icon shown in dashboards
```

```yaml typical load-balance
groups:
  - name: lb
    type: load-balance
    proxies: [edge-a, edge-b]
    strategy: sticky-sessions         # A device keeps the same node for a website
```

```yaml full load-balance
groups:
  - name: lb                                    # Unique. Required
    type: load-balance                          # Required
    proxies: [edge-a, edge-b]                   # Outbounds or other groups. Required
    strategy: round-robin                       # round-robin | consistent-hashing | sticky-sessions. Default: round-robin
    # hash-key: in-user                         # Assign by inbound user, not with round-robin
    <!-- quote: yaml-group-health -->
    switch-behavior: reset-conn                 # reset-conn | keep-conn | trans-conn. Default: reset-conn
    enable-hidden: false                        # Hide in dashboards. Default: false
    # icon: https://example.org/a.png           # Icon shown in dashboards
```

```yaml typical dialer
groups:
  - name: pool
    type: dialer
    proxies: [hop-a, DIRECT]

outbounds:
  - name: edge
    # ...
    dialer-proxy: pool                # Reach edge through the node chosen in pool
```

```yaml full dialer
groups:
  - name: pool                                  # Unique. Required
    type: dialer                                # Required
    proxies: [hop-a, DIRECT]                    # Outbounds only, the first is the default. Required
    switch-behavior: reset-conn                 # reset-conn | keep-conn | trans-conn. Default: reset-conn
    enable-hidden: true                         # Hide in dashboards. Default: true
```

A group holds several outbounds and uses the one that you pick, or that calibox picks for you. Write the name of a group in [`route`](/docs/config/route/), and matched traffic uses the outbound chosen there.

| `type` | Node in use | Good for |
| --- | --- | --- |
| [`select`](#type-select) | The one you picked | Switching by hand |
| [`url-test`](#type-url-test) | The one with the lowest latency | Several similar nodes |
| [`fallback`](#type-fallback) | The first one that works | A main node and backups |
| [`load-balance`](#type-load-balance) | All working nodes share the connections | Spreading traffic |
| [`dialer`](#type-dialer) | The one you picked | Choosing the first hop of a [proxy chain](#dialer-proxy-allowed-dialer-group) |

With `mode: global`, all traffic goes through the group `GLOBAL`. If you do not define it, a `select` group is created with all groups, all outbounds, `DIRECT` and `REJECT`.

**`name`**: `string`

The name of the group. Required. It must differ from the names of all other groups and outbounds.

**`type`**: `string`

The type of the group, see the table above. Required.

**`proxies`**: `list of strings`

The members of the group. Required. Must not be empty. Except in `dialer` groups, a member can be an outbound or another group, but groups must not contain each other in a cycle.

**`switch-behavior`**: `string`

What happens to connections on the old node when the group changes to another one, by hand or automatically. Default value is `reset-conn`. Available values:

- `reset-conn`: closes these connections, and the apps connect again.
- `keep-conn`: these connections stay on the old node. New ones use the new node.
- `trans-conn`: moves connections to the new node where possible and closes the others.

A `load-balance` group only handles the connections on the node that failed. Those on other nodes are not affected.

**`enable-hidden`**: `boolean`

Whether to hide the group in dashboards. Defaults to `true` for `dialer` groups and `false` for other groups.

A hidden `dialer` group is left out of [`/proxies`](/docs/other/webapi/proxies/). Other groups are still returned, marked with `"hidden": true`, and the dashboard decides whether to show them.

**`icon`**: `string`

Address of an icon shown in dashboards. Optional. Not available for `dialer` groups.

## `type: select`

Uses the member that you pick in a dashboard, or the first one by default. The choice is saved in `<data-dir>/select.db` and survives a restart.

## `type: url-test`

Tests all members regularly and uses the one with the lowest latency. Until the first results arrive, it uses the first entry. If no member works, it stays on the current one.

Every automatic switch treats existing connections according to `switch-behavior`, which closes them by default. If your nodes have similar latency, set `tolerance` to switch less often, or use `keep-conn`.

Picking a member in a dashboard fixes it. The group then no longer switches on its own, even if that member stops working. Testing the whole group or calling [`DELETE /proxies/{name}`](/docs/other/webapi/proxies/#delete-proxies-name) releases it. A fixed member is not saved, so a restart makes the group automatic again.

See [Health checks](#health-checks) for how members are tested.

**`tolerance`**: `integer`

Switches only if another member is faster than the current one by more than this many milliseconds. Value range is `0-65535`. Default value is `0`. It does not apply when the current member is down.

## `type: fallback`

Uses the first member in `proxies` that works. When an earlier member recovers, the group switches back to it. If no member works, it uses the first entry.

A member can be fixed in the same way as with [`url-test`](#type-url-test). See [Health checks](#health-checks) for how members are tested.

## `type: load-balance`

Picks a working member for each connection. It spreads connections and does not make a single one faster. If no member works, it picks among all of them. You cannot pick a member by hand.

See [Health checks](#health-checks) for how members are tested.

**`strategy`**: `string`

How a member is picked for a connection. Default value is `round-robin`. Available values:

- `round-robin`: uses the members in turn. A website sees connections from different IPs, and some will ask you to log in again.
- `consistent-hashing`: a website always gets the same member. When a member goes down, most websites keep theirs.
- `sticky-sessions`: a device keeps the same member for a website for `10` minutes.

Hosts with the same main domain count as one website, such as `a.example.com` and `b.example.com`. Without a domain name, the destination IP is used.

**`hash-key`**: `string`

With `in-user`, members are assigned by inbound user. A user always gets the same member, whatever the website or device. Connections without a user name still follow `strategy`. Optional. Not available with `round-robin`.

## `type: dialer`

Used by [`dialer-proxy`](#dialer-proxy-allowed-dialer-group) of an outbound. It decides through which node that outbound is reached. The first entry is the default.

Members can only be outbounds or `DIRECT`, not other groups or `reject` outbounds. The group cannot be named `GLOBAL`. Besides `name`, `type` and `proxies`, it only takes `switch-behavior` and `enable-hidden`.

To switch it in a dashboard like any other group, set `enable-hidden: false`. The choice is then saved in `select.db`.

## Health checks

These fields apply to `url-test`, `fallback` and `load-balance` groups. calibox regularly opens `url` through each member to see whether it works and to measure its latency. If a member is a group, all outbounds in it are tested.

A member also counts as down after `max-failed-times` failed connections in a row, and is then tested again at once. A network change triggers a new test as well.

An outbound has one test result, shared by all groups. If several groups contain the same outbound, give them the same `url` and `expected-status`. Otherwise they overwrite each other's results.

**`url`**: `string`

The address to open. It must start with `http://` or `https://` and must not contain a user name or password. Default value is `https://www.gstatic.com/generate_204`.

**`interval`**: `integer | string`

Time between two tests, in seconds or as a duration such as `30s`, `5m` or `1h`. At least `1` second and at most `365` days. Default value is `300`.

**`timeout`**: `integer`

Timeout of a test in milliseconds. Value range is `1-60000`. Default value is `5000`.

**`expected-status`**: `integer | string`

The HTTP status codes that count as success, such as `204`, `200-299` or `200-299/302`. Optional. If not specified or set to `*`, any status code counts.

**`max-failed-times`**: `integer`

How many failed connections in a row make a member count as down. Value range is `1-1000`. Default value is `5`. If an outbound belongs to several groups, the smallest value applies.

**`enable-lazy`**: `boolean`

Whether to test only while the group has traffic, which saves data and battery. Default value is `false`. With `true`, tests stop after two `interval`s without traffic and start again with the next connection. That connection uses the current member and does not wait for the result.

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
