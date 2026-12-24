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
  # apps: true         # 按应用统计，会查找每个进程．默认：见下文
```

设置需要统计哪些流量．关闭的项目不会产生统计开销．

**`persist`**: `boolean`

是否将累计流量保存到 `<data-dir>/stat.db`．默认为 `false`．

**`users`**: `boolean`

是否按用户统计流量．`api.enable` 为 `true`，且 [`users`](/docs/config/users/) 或入站中存在用户时，默认为 `true`．`traffic-limit` 配额不受该开关影响，始终生效．

**`connections`**: `boolean`

是否按活跃连接、入站、出站和域名统计流量．默认与 `api.enable` 相同．

**`apps`**: `boolean`

是否按应用、UID 和进程统计流量．

统计需要知道每个连接的进程．开启后，无论 `find-process` 和 `find-socket` 如何设置，calibox 都会像 [`find-process: always`](/docs/config/perf/#find-process) 一样查找进程．不使用 [eBPF](/docs/config/perf/#ebpf-jin-cheng-cha-zhao) 时，每个新连接都会因此变慢．

因此，只有 `api.enable` 为 `true`，并且本来就会查找每个进程时（`find-process` 为 `always` 且 `find-socket` 不为 `off`），默认值才为 `true`．
