---
title: groups / 组
sidebar_position: 10
---

# groups / 组

```yaml
groups:
  - name: default
    type: select
    switch-behavior: reset-conn
    proxies: [edge, DIRECT, REJECT]
  - name: pool
    type: dialer
    enable-hidden: true
    switch-behavior: reset-conn
    proxies: [hop-a, DIRECT]
```

策略组与前置拨号器组列表。`mode: global` 使用 `GLOBAL` 组。

## GroupObject

**`name`**: `string`

必填。全局唯一名称；`dialer` 组禁名为 `GLOBAL`。

**`type`**: `string`

必填。`select`（选择组，默认选首项，支持嵌套并校验无环，切换写入 `<data-dir>/select.db`）或 `dialer`（前置拨号组，禁嵌套其他组）。

**`proxies`**: `[string]`

必填非空。候选出站或子组列表。

**`enable-hidden`**: `bool`

仅 `dialer` 组支持，默认 `true`。设为 `false` 时在 `/proxies` 公开并写入 `select.db`。

**`switch-behavior`**: `string`

默认 `reset-conn`（兼容别名 `switch-behaviour`）。切换该组选中节点时对已建立活跃连接的处理策略：
- `reset-conn`（默认）：立即中断依赖该组的活跃连接，迫使客户端尽快在新节点上重建连接。
- `keep-conn`：保留既有活跃连接继续走旧节点，仅后续新建连接使用新节点。
- `trans-conn`：对支持平滑切换的连接尝试在后台向新节点迁移，无法迁移的连接回退为断开重建。

## `dialer-proxy` 与 `allowed-dialer-group`

```yaml
outbounds:
  - name: edge
    type: socks5
    server: edge.example.org
    port: 1080
    dialer-proxy: pool
    allowed-dialer-group: [pool]
```

**`dialer-proxy`**: `string`

可选。前置出站名、`dialer` 组名或 `DIRECT`；禁 `null`。展开全部成员校验无环，最大链路长度 `16`。

**`allowed-dialer-group`**: `[string]`

可选。`PUT /dialers/{name}` 授权白名单；`[]` 禁覆盖；省略允许全部 `dialer` 组；禁 `null`。

- `direct`、`reject` 与 `adtp-*` 出站本身禁设 `dialer-proxy`（可作为前置跳被指向）。
- `http`/`https` 仅支持 TCP；`socks5` UDP 与原生 `ss`/`ss2022` UDP 要求前置跳支持 UDP；`hy2` 链式下不支持 `ports` 跳端口；`tcp-plug-sip003` 不支持链式。
