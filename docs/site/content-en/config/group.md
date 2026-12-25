---
title: groups
sidebar_position: 10
---

# groups

```yaml
groups:
  - name: default                    # Required, unique. Used as a target in route
    type: select                     # select | url-test | fallback | load-balance | dialer. Required
    proxies: [auto, fb, lb, DIRECT]  # Outbounds or other groups. The first one is the default. Required
    # switch-behavior: reset-conn    # reset-conn | keep-conn | trans-conn. Default: reset-conn
    # enable-hidden: false           # Mark the group hidden in /proxies. Default: false (true for dialer)
    # icon: https://example/icon.png # Optional icon URL
  - name: auto
    type: url-test                   # Periodically probes and picks the lowest-latency alive member
    proxies: [edge-a, edge-b]
    # url: https://www.gstatic.com/generate_204
    # interval: 300                  # Seconds or duration string (e.g. 5m, 1h). Default: 300
    # timeout: 5000                  # Milliseconds (1..=60000). Default: 5000
    # tolerance: 50                  # Switching tolerance in ms to avoid flapping. Default: 0
    # enable-lazy: true              # Only run periodic probes when traffic hits this group. Default: false
    # expected-status: 204           # Accepted HTTP status code or ranges (e.g. 200-299/302)
    # max-failed-times: 5            # Consecutive dial failures before marking a node dead. Default: 5
  - name: fb
    type: fallback                   # Uses the first alive member in order; recovers automatically
    proxies: [edge-a, edge-b]
    # url: https://www.gstatic.com/generate_204
    # interval: 300
    # timeout: 5000
    # enable-lazy: false
    # expected-status: 204
    # max-failed-times: 5
  - name: lb
    type: load-balance               # Distributes flows across alive members
    proxies: [edge-a, edge-b]
    # strategy: round-robin          # round-robin | consistent-hashing | sticky-sessions. Default: round-robin
    # hash-key: in-user              # Optional: in-user (consistent-hashing or sticky-sessions only)
    # url: https://www.gstatic.com/generate_204
    # interval: 300
    # timeout: 5000
    # enable-lazy: false
    # expected-status: 204
    # max-failed-times: 5
  - name: pool                       # Used as dialer-proxy of an outbound
    type: dialer                     # Chooses the first hop of a proxy chain
    proxies: [hop-a, DIRECT]         # Only outbounds, no groups. Required
    # switch-behavior: reset-conn    # As above. Default: reset-conn
    # enable-hidden: true            # Leave the group out of /proxies. Default: true
```

Groups of outbounds. `select`, `url-test`, `fallback` and `load-balance` groups choose the outbound for matched traffic, and `dialer` groups choose the upstream hop of a proxy chain.

With `mode: global`, all traffic goes through the group `GLOBAL`. If you do not define it, it is created with all groups, all outbounds, `DIRECT` and `REJECT`.

**`name`**: `string`

The name of the group. Required. It must be globally unique, and a `dialer` group cannot be named `GLOBAL`.

**`type`**: `string`

The type of the group. Required. Available values:

- `select`: manual selection group. Uses the first entry by default. Groups can be nested without cycles. The selection is saved in `<data-dir>/select.db`.
- `url-test`: automatic latency-based selection group. Probes `url` periodically and selects the fastest alive member. Supports temporarily fixing a member via `PUT /proxies/{name}` and releasing it via `DELETE /proxies/{name}` or `GET /group/{name}/delay`.
- `fallback`: failover group. Picks the first alive member in `proxies` order, falling back when it fails and recovering automatically when it comes back. Also supports fixing and releasing a member.
- `load-balance`: distributes flows across alive members. When a member fails, `switch-behavior` applies only to connections pinned to the failed member; active flows on surviving members are untouched. Does not support manual selection.
- `dialer`: pre-dial group. Uses the first entry by default. It can contain `DIRECT` and outbounds, but no groups and no `reject` outbounds. Only supports `enable-hidden` and `switch-behavior`.

**`proxies`**: `list of strings`

The outbounds or child groups in this group. Required. Must not be empty.

**`enable-hidden`**: `boolean`

Whether to hide the group in `/proxies`. Defaults to `true` for `dialer` groups and `false` for other groups. When set to `false` on a `dialer` group, it is listed in `/proxies` and its selection is saved in `select.db`. Other groups with `enable-hidden: true` include `"hidden": true` in `/proxies`.

**`icon`**: `string`

Optional icon URL (non-`dialer` groups only). Passed through to `/proxies` for dashboards.

**`switch-behavior`**: `string`

How active connections through this group are handled when the selected outbound changes (or when a `load-balance` member fails). Default value is `reset-conn`. Available values:

- `reset-conn`: resets the active connections that depend on this group, so clients reconnect through the new outbound.
- `keep-conn`: keeps existing connections on the previous outbound. Only new connections use the new selection.
- `trans-conn`: tries to migrate eligible connections to the new outbound, and resets those that cannot be migrated.

## Health Check

These options apply to `url-test`, `fallback`, and `load-balance` groups (`tolerance` is for `url-test` only).

**`url`**: `string`

Probe URL (`http://` or `https://`, without credentials). Default: `https://www.gstatic.com/generate_204`.

**`interval`**: `integer | string`

Probe interval in seconds or duration string (e.g. `30s`, `5m`, `1h`), from `1s` to `365d`. Default: `300`.

**`timeout`**: `integer`

Per-probe timeout in milliseconds (`1..=60000`). Default: `5000`.

**`enable-lazy`**: `boolean`

When `true`, periodic probes only run while traffic traverses this group; after `2 × interval` idle time, probing pauses until the next flow arrives. Default: `false`.

**`expected-status`**: `integer | string`

Accepted HTTP status code or range expression (e.g. `204`, `200-299/302`, `*`). Any status is accepted if omitted.

**`max-failed-times`**: `integer`

Consecutive real dial failures before marking a node dead and triggering re-selection / health-check wakeup (`1..=1000`). Default: `5`.

**`tolerance`**: `integer`

For `url-test` groups only. Tolerance in milliseconds (`0..=65535`). Default: `0`. Switches away from the current member only when another member is faster by more than `tolerance`.

## Load Balancing

These options apply to `load-balance` groups only.

**`strategy`**: `string`

Distribution strategy. Default: `round-robin`.

- `round-robin`: rotates across alive members.
- `consistent-hashing`: Jump Consistent Hash over the target registrable domain (or IP), minimizing remapping when membership changes.
- `sticky-sessions`: pins `(source_ip, registrable_domain)` pairs for 10 minutes (bounded to 4096 entries).

**`hash-key`**: `string`

Supports `in-user` (`consistent-hashing` and `sticky-sessions` only): hashes the authenticated inbound username instead of the default key; unauthenticated flows fall back to the default key.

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
