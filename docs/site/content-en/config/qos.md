---
title: qos
sidebar_position: 9.5
---

# qos

```yaml
qos:
  enable: true                                      # Default: false
  up: 50Mbps                                        # auto or total upload rate. Default: auto
  # down: auto                                      # auto or total download rate. Default: auto
  # default-weight: 100                             # Weight of traffic without p, 1-10000. Default: 100

route:
  - 'DOMAIN,api.example.org,default,p100:u20MiB:d100MiB2'  # Weight 100, upload at most 20 MiB/s, download at most 100 MiB/s with 2 seconds of burst
  - 'PROCESS-NAME,ssh,proxy,p1000'                  # Weight only
  - 'GEOSITE,youtube,proxy,d20Mbps'                 # Download limit only
  - 'MATCH,default'                                 # No parameters: default-weight
```

Shares bandwidth by weight and applies rate limits per route rule, for the TCP and UDP payload passing through the core. Hijacked DNS and ICMP are not affected.

**`enable`**: `boolean`

Default `false`. While off, QoS parameters on rules are only checked for syntax and cost nothing. Reload the config to apply a change.

**`up`** / **`down`**: `auto` | rate

Default `auto`. Total bandwidth per direction, used only when at least one rule sets a weight. The valid range is 1 KiB/s to 1 TiB/s. Set it to about 95% of the measured rate so that queues form in the core and not in an upstream device.

**`default-weight`**: `integer`

Default `100`. The valid range is `1–10000`. Weight of rules without `p` and of traffic without QoS.

## Rule parameters

Written after `TARGET`, in any order with `no-resolve` and `src`, joined by `:`.

| Parameter | Example | Description |
| --- | --- | --- |
| `p<weight>` | `p100` | Relative share when bandwidth is short, `1–10000` |
| `u<rate>[seconds]` | `u20MiB` | Limit the upload to 20 MiB/s |
| `d<rate>[seconds]` | `d100MiB2` | Limit the download to 100 MiB/s with a bucket holding 2 seconds of traffic. Seconds default to `1`, range `0.1–60` |

- `qos=p100:d100MiB2` works too. `DOMAIN-REGEX`, `PROCESS-*-REGEX` and `LUA` rules **require** the `qos=` form.
- A capital `B` means bytes (`MB`, `MiB`, `MiB/s`); `bps`, `bit` and a small `b` mean bits (`Mbps`, `Mbit`). The case of the other letters does not matter. `K`/`M`/`G`/`T` are powers of 1000, `Ki`/`Mi`/`Gi`/`Ti` powers of 1024.
- All connections matching one rule share its weight and its bucket. Reconnecting does not refill the bucket. A full bucket allows a burst of rate × seconds.
- Sub-conditions and `RULE-SET` files cannot carry QoS. `global` and `direct` mode bypass the rules and use the default weight.

## Scheduling

- Weights only matter while the bandwidth is full. Unused share goes to the other busy rules by weight, so none is wasted.
- As soon as one rule sets `p`, all traffic is scheduled. With only `u` and `d` in use, other traffic keeps its original path.
- Scheduled connections skip `splice(2)` and the dirtls direct relay, so they use more CPU than those paths.
- UDP uploads beyond the share queue up to 128 packets per flow. Newer packets are then dropped. Downloads beyond it wait for about 20 ms at most and are then dropped, so that the sender soon slows down.

## Automatic detection

`auto` estimates the bandwidth from real traffic and sends no probe packets. Traffic of a single class is not limited. When several classes compete and the total rate levels off, the core schedules at 95% of that level and tries a 25% higher rate every 5 to 40 seconds to notice changes.

The estimate takes a few seconds to settle. It cannot fully tell a full link from an application that sends at a steady rate, and may briefly hold the latter about 5% below its rate. Set a fixed value if the bandwidth is stable or you use real-time audio or video.
