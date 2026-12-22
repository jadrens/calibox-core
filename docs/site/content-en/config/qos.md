---
title: qos
sidebar_position: 9.5
---

# qos

```yaml
qos:
  enable: true
  up: 50Mbps
  down: auto
  default-weight: 100

route:
  - 'DOMAIN,api.example.org,default,p100:l100MiB2'
  - 'PROCESS-NAME,ssh,proxy,p1000'
  - 'GEOSITE,video,proxy,l20Mbps'
  - 'MATCH,default'
```

Shares bandwidth by weight and applies rate limits per route rule, for the TCP and UDP payload passing through the core. Hijacked DNS and ICMP are not affected.

**`enable`**: `bool`

Default `false`. While off, QoS parameters on rules are only checked for syntax. Each new connection costs one extra null check, and the data path is the same as without QoS. Reload the config to apply a change.

**`up`** / **`down`**: `auto` | rate

Default `auto`. Total bandwidth per direction, used only when at least one rule sets a weight. Set it to about 95% of the measured rate so that queues form in the core and not in an upstream device.

**`default-weight`**: `1..=10000`

Default `100`. Weight of rules without `p` and of traffic without QoS.

## Rule parameters

Written after `TARGET`, in any order with `no-resolve` and `src`, joined by `:`.

| Parameter | Example | Description |
| --- | --- | --- |
| `p<weight>` | `p100` | Relative share when bandwidth is short, `1..=10000` |
| `l<rate>[seconds]` | `l100MiB2` | Limit each direction to 100 MiB/s with a bucket holding 2 seconds of traffic. Seconds default to `1`, range `0.1..=60` |

- `qos=p100:l100MiB2` works too. `DOMAIN-REGEX`, `PROCESS-*-REGEX` and `LUA` rules **require** the `qos=` form.
- Units are case-sensitive: `B` means bytes (`MB`, `MiB`, `MiB/s`), `bps` / `bit` mean bits (`Mbps`, `Mbit`). `K`/`M`/`G`/`T` are powers of 1000, `Ki`/`Mi`/`Gi`/`Ti` powers of 1024.
- All connections matching one rule share its weight and its bucket. Reconnecting does not refill the bucket. A full bucket allows a burst of rate × seconds.
- Sub-conditions and `RULE-SET` files cannot carry QoS. `global` and `direct` mode bypass the rules and use the default weight.

## Scheduling

- Weights only matter while the bandwidth is full. Unused share goes to the other busy rules by weight, so none is wasted.
- As soon as one rule sets `p`, all traffic is scheduled. With only `l` in use, other traffic keeps its original path.
- Scheduled connections skip `splice(2)` and the dirtls direct relay, so they use more CPU than those paths.
- UDP uploads beyond the share queue up to 128 packets per flow. Newer packets are then dropped.

## Automatic detection

`auto` estimates the bandwidth from real traffic and sends no probe packets. Traffic of a single class is not limited. When several classes compete and the total rate levels off, the core schedules at 95% of that level and regularly tries a slightly higher rate to notice changes.

The estimate takes a few seconds to settle. It cannot fully tell a full link from an application that sends at a steady rate, and may briefly hold the latter about 5% below its rate. Set a fixed value if the bandwidth is stable or you use real-time audio or video.
