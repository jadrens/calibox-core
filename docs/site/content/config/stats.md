---
title: stats / 流量统计
sidebar_position: 4
---

# stats / 流量统计

```yaml
stats:
  persist: true        # 将累计值保存到 stat.db．默认：false
  # users: true        # 按用户统计．默认：启用 API 且存在用户时为 true
  # connections: true  # 按连接、入站、出站和域名统计．默认：同 api.enable
  # apps: true         # 按应用和进程统计．默认：同 api.enable
```

设置需要统计哪些流量．关闭的项目不会产生统计开销．

**`persist`**: `boolean`

是否将累计流量保存到 `<data-dir>/stat.db`．默认为 `false`．

**`users`**: `boolean`

是否按用户统计流量．`api.enable` 为 `true`，且 [`users`](/docs/config/users/) 或入站中存在用户时，默认为 `true`．`traffic-limit` 配额不受该开关影响，始终生效．

**`connections`**: `boolean`

是否按活跃连接、入站、出站和域名统计流量．默认与 `api.enable` 相同．

**`apps`**: `boolean`

是否按应用、UID 和进程统计流量．默认与 `api.enable` 相同．只有查询过进程或 UID 的连接才会归入应用，见 [`perf.route`](/docs/config/perf/#perf-route)．
