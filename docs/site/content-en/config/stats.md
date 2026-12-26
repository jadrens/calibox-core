---
title: stats
sidebar_position: 4
---

# stats

```yaml
stats:
  persist: true        # Save totals to stat.db. Default: false
  # history: true      # Also record when the traffic happened. Default: false
  # record-interval: 15s
  # retention: {5m: 2d, 1h: 90d, 1d: forever}
  # users: true        # Count per user. Default: true if the API is on and there are users
  # connections: true  # Count per connection, inbound, outbound and domain. Default: same as api.enable
  # apps: true         # Count per app, looks up every process. Default: see below
```

Switches for traffic accounting. A disabled counter adds no overhead to forwarding.

**`persist`**: `boolean`

Whether to save cumulative totals to `<data-dir>/stat.db`. Default value is `false`.

**`history`**: `boolean`

Whether to record when traffic happened, in total and per inbound, outbound, app, domain and user. The [stats API](/docs/other/webapi/connections/#get-stats-history) and the dashboard show it by day, hour or 5 minutes. Default value is `false`.

With `persist` on, the history is saved in `stat.db`. Without it, the history stays in memory and is lost when calibox stops. Turning `persist` on later saves what is in memory. Traffic from before the history was switched on cannot be added later.

The history shows which sites were visited and when. [`DELETE /stats/history`](/docs/other/webapi/connections/#delete-stats-history) removes it.

Domains need `connections`, and apps need `apps`. With `connections` off, the traffic of a connection is only recorded when it closes.

**`record-interval`**: `duration`

How often totals and history are written, from `1s` to `5m`. Default value is `15s`.

Only changed entries are written, and the system decides when they reach the disk. A longer interval means fewer writes, but a crash loses the traffic since the last one. A normal stop loses nothing.

**`retention`**: `object`

How long each resolution of the history is kept. All three are recorded from the start, so recent traffic can be seen in detail and old traffic by day.

| Key | Resolution | Default |
| --- | --- | --- |
| `5m` | 5 minutes | `2d` |
| `1h` | 1 hour | `90d` |
| `1d` | 1 day | `forever` |

A value is a duration such as `30d`, or `forever`. It cannot be shorter than its own resolution. Days and hours follow the time zone of the machine that runs calibox.

Only entries with traffic take up space. Of each finished period, the 200 largest entries of a kind are kept, and the rest are added up under `(other)`.

**`users`**: `boolean`

Whether to count traffic per user. The default is `true` if `api.enable` is `true` and there are users, in [`users`](/docs/config/users/) or on an inbound. `traffic-limit` is enforced regardless of this option.

**`connections`**: `boolean`

Whether to count traffic per active connection, inbound, outbound and domain. The default is the value of `api.enable`.

**`apps`**: `boolean`

Whether to count traffic per application, UID and process.

This needs the process of every connection. While it is on, calibox looks it up as with [`find-process: always`](/docs/config/perf/#find-process), whatever `find-process` and `find-socket` say. Without [eBPF](/docs/config/perf/#ebpf-process-lookup), this makes each new connection slower.

The default is therefore only `true` if `api.enable` is `true` and every process is looked up anyway: `find-process` is `always` and `find-socket` is not `off`.
