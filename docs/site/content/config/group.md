---
title: groups / 组
sidebar_position: 10
---

# groups / 组

```yaml
groups:
  - name: default
    type: select
    proxies: [edge, DIRECT, REJECT]
  - name: pool
    type: dialer
    enable-hidden: true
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
