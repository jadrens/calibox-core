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

定义策略组和前置拨号组．`mode: global` 使用名为 `GLOBAL` 的组．

## GroupObject

**`name`**: `string`

组名．必填，全局唯一．`dialer` 组不能命名为 `GLOBAL`．

**`type`**: `string`

组的类型．必填．

- `select`：选择组，默认选中第一项．可以嵌套其他组，加载时会检查是否成环．切换结果写入 `<data-dir>/select.db`．
- `dialer`：前置拨号组，不能嵌套其他组．

**`proxies`**: `[string]`

候选出站或子组的列表．必填，不能为空．

**`enable-hidden`**: `bool`

是否隐藏该组．默认为 `true`，仅 `dialer` 组支持．设为 `false` 时，该组会出现在 `/proxies` 中，选择结果写入 `select.db`．

**`switch-behavior`**: `string`

切换该组选中的节点时，如何处理已建立的活跃连接．默认为 `reset-conn`．字段名也可以写作 `switch-behaviour`．

- `reset-conn`：立即中断依赖该组的活跃连接，客户端随后在新节点上重新建立连接．
- `keep-conn`：已有的活跃连接继续使用旧节点，新建的连接使用新节点．
- `trans-conn`：对支持平滑切换的连接，尝试在后台迁移到新节点．无法迁移的连接会断开重建．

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

前置跳，可以是出站名、`dialer` 组名或 `DIRECT`．可选，不能为 `null`．加载时会展开全部成员并检查是否成环，链路长度最大为 `16`．

**`allowed-dialer-group`**: `[string]`

允许 `PUT /dialers/{name}` 切换到的 `dialer` 组白名单．可选，不能为 `null`．省略时允许全部 `dialer` 组，设为 `[]` 时禁止覆盖．

链式代理有以下限制：

- `direct`、`reject` 与 `adtp-*` 出站不能设置 `dialer-proxy`，但可以作为前置跳．
- `http` 和 `https` 只支持 TCP．
- `socks5` 的 UDP 以及 `ss`、`ss2022` 的原生 UDP 要求前置跳支持 UDP．
- `hy2` 在链式代理下不支持用 `ports` 跳端口．
- `tcp-plug-sip003` 不支持链式代理．
