---
title: groups / 组
sidebar_position: 10
---

# groups / 组

```yaml
groups:
  - name: default                    # 必填，不能重复．在 route 中用作目标
    type: select                     # select | dialer．必填
    proxies: [edge, DIRECT, REJECT]  # 出站或其他组，默认选中第一项．必填
    # switch-behavior: reset-conn    # reset-conn | keep-conn | trans-conn．默认：reset-conn
  - name: pool                       # 用作出站的 dialer-proxy
    type: dialer                     # 选择链式代理的前置跳
    proxies: [hop-a, DIRECT]         # 只能是出站，不能是组．必填
    # switch-behavior: reset-conn    # 同上．默认：reset-conn
    # enable-hidden: true            # 不在 /proxies 中列出．仅用于 dialer．默认：true
```

出站的分组．`select` 组决定命中的流量使用哪个出站，`dialer` 组决定链式代理的前置跳．

`mode: global` 时，所有流量都使用 `GLOBAL` 组．没有定义该组时会自动创建，包含所有组、所有出站、`DIRECT` 和 `REJECT`．

**`name`**: `string`

组名．必填，全局唯一．`dialer` 组不能命名为 `GLOBAL`．

**`type`**: `string`

组的类型．必填．

- `select`：选择组，默认选中第一项．可以嵌套其他组，加载时会检查是否成环．切换结果写入 `<data-dir>/select.db`．
- `dialer`：前置拨号组，默认选中第一项．可以包含 `DIRECT` 和出站，不能包含其他组或 `reject` 出站．

**`proxies`**: `字符串列表`

候选出站或子组的列表．必填，不能为空．

**`enable-hidden`**: `boolean`

是否隐藏该组．默认为 `true`，仅 `dialer` 组支持．设为 `false` 时，该组会出现在 `/proxies` 中，选择结果写入 `select.db`．

**`switch-behavior`**: `string`

切换该组选中的节点时，如何处理已建立的活跃连接．默认为 `reset-conn`．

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

**`allowed-dialer-group`**: `字符串列表`

`PUT /dialers/{name}` 可以为该出站选择的 `dialer` 组，可以选择组本身或其中的成员．可选，不能为 `null`．省略时，可以选择任何 `dialer` 组和任何能作为前置跳的出站．设为 `[]` 时禁止在运行时修改．

链式代理有以下限制：

- `direct`、`direct-lab`、`reject` 和 `adtp-*` 出站不能设置 `dialer-proxy`．除 `reject` 外都可以作为前置跳．
- `http` 和 `https` 只支持 TCP．
- `socks5` 的 UDP 以及 `ss`、`ss2022` 的原生 UDP 要求前置跳支持 UDP．
- 设置了 `quic.hop-ports` 的 `hy2` 不能用于链式代理，因为端口跳跃需要自己的 UDP 套接字．
- `tcp-plug-sip003` 的前置跳只能是 `DIRECT`．
