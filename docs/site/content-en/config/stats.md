---
title: stats
sidebar_position: 4
---

# stats

```yaml
stats:
  persist: false
  users: true
  connections: true
  apps: true
```

Switches for traffic accounting. A disabled counter adds no overhead to forwarding.

**`persist`**: `boolean`

Whether to save cumulative totals to `<data-dir>/stat.db`. Default value is `false`.

**`users`**: `boolean`

Whether to count traffic per user. The default is `api.enable && authenticated users exist`. `traffic-limit` is enforced regardless of this option.

**`connections`**: `boolean`

Whether to count traffic per active connection, inbound, outbound and domain. The default is the value of `api.enable`.

**`apps`**: `boolean`

Whether to count traffic per application, UID and process. The default is the value of `api.enable`. Only connections whose process or UID is looked up are assigned to an app, see [`perf.route`](/docs/config/perf/#perf-route).
