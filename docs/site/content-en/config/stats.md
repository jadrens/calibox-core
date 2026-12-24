---
title: stats
sidebar_position: 4
---

# stats

```yaml
stats:
  persist: true        # Save totals to stat.db. Default: false
  # users: true        # Count per user. Default: true if the API is on and there are users
  # connections: true  # Count per connection, inbound, outbound and domain. Default: same as api.enable
  # apps: true         # Count per app, looks up every process. Default: see below
```

Switches for traffic accounting. A disabled counter adds no overhead to forwarding.

**`persist`**: `boolean`

Whether to save cumulative totals to `<data-dir>/stat.db`. Default value is `false`.

**`users`**: `boolean`

Whether to count traffic per user. The default is `true` if `api.enable` is `true` and there are users, in [`users`](/docs/config/users/) or on an inbound. `traffic-limit` is enforced regardless of this option.

**`connections`**: `boolean`

Whether to count traffic per active connection, inbound, outbound and domain. The default is the value of `api.enable`.

**`apps`**: `boolean`

Whether to count traffic per application, UID and process.

This needs the process of every connection. While it is on, calibox looks it up as with [`find-process: always`](/docs/config/perf/#find-process), whatever `find-process` and `find-socket` say. Without [eBPF](/docs/config/perf/#ebpf-process-lookup), this makes each new connection slower.

The default is therefore only `true` if `api.enable` is `true` and every process is looked up anyway: `find-process` is `always` and `find-socket` is not `off`.
