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
  # apps: true         # Count per app and process. Default: same as api.enable
```

Switches for traffic accounting. A disabled counter adds no overhead to forwarding.

**`persist`**: `boolean`

Whether to save cumulative totals to `<data-dir>/stat.db`. Default value is `false`.

**`users`**: `boolean`

Whether to count traffic per user. The default is `true` if `api.enable` is `true` and there are users, in [`users`](/docs/config/users/) or on an inbound. `traffic-limit` is enforced regardless of this option.

**`connections`**: `boolean`

Whether to count traffic per active connection, inbound, outbound and domain. The default is the value of `api.enable`.

**`apps`**: `boolean`

Whether to count traffic per application, UID and process. The default is the value of `api.enable`. Only connections whose process or UID is looked up are assigned to an app, see [`perf.route`](/docs/config/perf/#perf-route).
