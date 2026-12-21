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

On-demand traffic accounting switches. Disabled counters incur zero hot-path overhead.

**`persist`**: `bool`

Default `false`. Persist cumulative totals to `<data-dir>/stat.db`.

**`users`**: `bool`

Defaults to `api.enable && authenticated users exist`. Note that `traffic-limit` enforcement always runs independently.

**`connections`**: `bool`

Defaults to `api.enable`. Track traffic per active connection, inbound, outbound, and domain.

**`apps`**: `bool`

Defaults to `api.enable`. Track traffic per application, UID, and process.
