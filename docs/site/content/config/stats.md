---
title: stats / 流量统计
sidebar_position: 4
---

# stats / 流量统计

```yaml
stats:
  persist: false
  users: true
  connections: true
  apps: true
```

按需流量统计开关。关闭项在热路径上零开销。

**`persist`**: `bool`

默认 `false`。是否将累计流量持久化至 `<data-dir>/stat.db`。

**`users`**: `bool`

默认跟随 `api.enable && 存在认证用户`。是否按用户统计流量（`traffic-limit` 硬配额始终独立生效）。

**`connections`**: `bool`

默认跟随 `api.enable`。是否按活跃连接、入站、出站与域名统计流量。

**`apps`**: `bool`

默认跟随 `api.enable`。是否按应用 / UID / 进程统计流量。
