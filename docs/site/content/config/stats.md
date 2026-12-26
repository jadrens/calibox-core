---
title: stats / 流量统计
sidebar_position: 4
---

# stats / 流量统计

```yaml
stats:
  persist: true        # 将累计值保存到 stat.db．默认：false
  # history: true      # 同时记录流量发生的时间．默认：false
  # record-interval: 15s
  # retention: {5m: 2d, 1h: 90d, 1d: forever}
  # users: true        # 按用户统计．默认：启用 API 且存在用户时为 true
  # connections: true  # 按连接、入站、出站和域名统计．默认：同 api.enable
  # apps: true         # 按应用统计，会查找每个进程．默认：见下文
```

设置需要统计哪些流量．关闭的项目不会产生统计开销．

**`persist`**: `boolean`

是否将累计流量保存到 `<data-dir>/stat.db`．默认为 `false`．

**`history`**: `boolean`

是否记录流量发生的时间，包括总量，以及各入站、出站、应用、域名和用户的流量．[统计 API](/docs/other/webapi/connections/#get-stats-history) 和面板可以按天、小时或 5 分钟查看．默认为 `false`．

启用 `persist` 时，历史保存在 `stat.db` 中．未启用时，历史只保存在内存中，calibox 停止后丢失．之后再启用 `persist`，内存中的历史会一并保存．开启历史之前的流量无法补录．

历史会显示什么时候访问过哪些网站．可用 [`DELETE /stats/history`](/docs/other/webapi/connections/#delete-stats-history) 删除．

域名需要启用 `connections`，应用需要启用 `apps`．关闭 `connections` 时，连接的流量在连接关闭时才会记录．

**`record-interval`**: `duration`

累计值和历史的写入间隔，取值范围为 `1s` 到 `5m`．默认为 `15s`．

每次只写入有变化的条目，何时落盘由系统决定．间隔越长，写入越少，但崩溃时会丢失上次写入之后的流量．正常停止不会丢失．

**`retention`**: `object`

每种粒度的历史保留多久．三种粒度从一开始就同时记录，因此近期流量可以看得很细，较早的流量可以按天查看．

| 键 | 粒度 | 默认值 |
| --- | --- | --- |
| `5m` | 5 分钟 | `2d` |
| `1h` | 1 小时 | `90d` |
| `1d` | 1 天 | `forever` |

值为时长，例如 `30d`，或 `forever`（永久保留），不能短于自身的粒度．天和小时按运行 calibox 的机器的时区划分．

只有产生过流量的条目才占用空间．每个时段结束后，每一类只保留流量最大的 200 项，其余合并到 `(other)`．

**`users`**: `boolean`

是否按用户统计流量．`api.enable` 为 `true`，且 [`users`](/docs/config/users/) 或入站中存在用户时，默认为 `true`．`traffic-limit` 配额不受该开关影响，始终生效．

**`connections`**: `boolean`

是否按活跃连接、入站、出站和域名统计流量．默认与 `api.enable` 相同．

**`apps`**: `boolean`

是否按应用、UID 和进程统计流量．

统计需要知道每个连接的进程．开启后，无论 `find-process` 和 `find-socket` 如何设置，calibox 都会像 [`find-process: always`](/docs/config/perf/#find-process) 一样查找进程．不使用 [eBPF](/docs/config/perf/#ebpf-jin-cheng-cha-zhao) 时，每个新连接都会因此变慢．

因此，只有 `api.enable` 为 `true`，并且本来就会查找每个进程时（`find-process` 为 `always` 且 `find-socket` 不为 `off`），默认值才为 `true`．
