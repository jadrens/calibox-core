---
title: groups / 组
sidebar_position: 10
---

# groups / 组

```yaml typical select
groups:
  - name: default
    type: select
    proxies: [auto, edge-a, DIRECT]   # 第一项是默认选择
```

```yaml full select
groups:
  - name: default                               # 全局唯一．必填
    type: select                                # 必填
    proxies: [auto, edge-a, DIRECT]             # 出站或其他组，默认选中第一项．必填
    switch-behavior: reset-conn                 # reset-conn | keep-conn | trans-conn．默认：reset-conn
    enable-hidden: false                        # 在面板中隐藏．默认：false
    # icon: https://example.org/a.png           # 面板显示的图标
```

```yaml typical url-test
groups:
  - name: auto
    type: url-test
    proxies: [edge-a, edge-b]
    tolerance: 50                     # 快 50 毫秒以上才切换
```

```yaml full url-test
groups:
  - name: auto                                  # 全局唯一．必填
    type: url-test                              # 必填
    proxies: [edge-a, edge-b]                   # 出站或其他组．必填
    tolerance: 0                                # 快多少毫秒以上才切换，0-65535．默认：0
    <!-- quote: yaml-group-health -->
    switch-behavior: reset-conn                 # reset-conn | keep-conn | trans-conn．默认：reset-conn
    enable-hidden: false                        # 在面板中隐藏．默认：false
    # icon: https://example.org/a.png           # 面板显示的图标
```

```yaml typical fallback
groups:
  - name: fb
    type: fallback
    proxies: [edge-a, edge-b]         # 平时用 edge-a，它不可用时用 edge-b
```

```yaml full fallback
groups:
  - name: fb                                    # 全局唯一．必填
    type: fallback                              # 必填
    proxies: [edge-a, edge-b]                   # 出站或其他组，越靠前越优先．必填
    <!-- quote: yaml-group-health -->
    switch-behavior: reset-conn                 # reset-conn | keep-conn | trans-conn．默认：reset-conn
    enable-hidden: false                        # 在面板中隐藏．默认：false
    # icon: https://example.org/a.png           # 面板显示的图标
```

```yaml typical load-balance
groups:
  - name: lb
    type: load-balance
    proxies: [edge-a, edge-b]
    strategy: sticky-sessions         # 同一设备访问同一网站时使用同一节点
```

```yaml full load-balance
groups:
  - name: lb                                    # 全局唯一．必填
    type: load-balance                          # 必填
    proxies: [edge-a, edge-b]                   # 出站或其他组．必填
    strategy: round-robin                       # round-robin | consistent-hashing | sticky-sessions．默认：round-robin
    # hash-key: in-user                         # 按入站用户分配，不能用于 round-robin
    <!-- quote: yaml-group-health -->
    switch-behavior: reset-conn                 # reset-conn | keep-conn | trans-conn．默认：reset-conn
    enable-hidden: false                        # 在面板中隐藏．默认：false
    # icon: https://example.org/a.png           # 面板显示的图标
```

```yaml typical dialer
groups:
  - name: pool
    type: dialer
    proxies: [hop-a, DIRECT]

outbounds:
  - name: edge
    # ...
    dialer-proxy: pool                # 经过 pool 选中的节点连接 edge
```

```yaml full dialer
groups:
  - name: pool                                  # 全局唯一．必填
    type: dialer                                # 必填
    proxies: [hop-a, DIRECT]                    # 只能是出站，默认选中第一项．必填
    switch-behavior: reset-conn                 # reset-conn | keep-conn | trans-conn．默认：reset-conn
    enable-hidden: true                         # 在面板中隐藏．默认：true
```

组把多个出站放在一起，由你手动选择，或由 calibox 自动选择．[`route`](/docs/config/route/) 中填写组名，命中的流量就使用该组选中的出站．

| `type` | 使用哪个节点 | 适合 |
| --- | --- | --- |
| [`select`](#type-select) | 你选中的节点 | 手动切换 |
| [`url-test`](#type-url-test) | 延迟最低的节点 | 有多个差不多的节点 |
| [`fallback`](#type-fallback) | 排在最前的可用节点 | 有主用和备用节点 |
| [`load-balance`](#type-load-balance) | 把连接分给所有可用节点 | 分摊流量 |
| [`dialer`](#type-dialer) | 你选中的节点 | 选择[链式代理](#dialer-proxy-yu-allowed-dialer-group)的第一跳 |

`mode: global` 时，所有流量都使用 `GLOBAL` 组．没有定义该组时会自动创建一个 `select` 组，包含所有组、所有出站、`DIRECT` 和 `REJECT`．

**`name`**: `string`

组名．必填，不能与其他组或出站重名．

**`type`**: `string`

组的类型，见上表．必填．

**`proxies`**: `字符串列表`

组的成员．必填，不能为空．除 `dialer` 外，成员可以是出站，也可以是其他组，但不能互相包含成环．

**`switch-behavior`**: `string`

组改用另一个节点时，如何处理正在使用旧节点的连接．手动切换和自动切换都适用．默认为 `reset-conn`．

- `reset-conn`：断开这些连接，由应用重新连接．
- `keep-conn`：这些连接继续使用旧节点，新连接使用新节点．
- `trans-conn`：尽量把连接迁移到新节点，不能迁移的断开．

`load-balance` 组只处理失效节点上的连接，其他节点上的连接不受影响．

**`enable-hidden`**: `boolean`

是否在面板中隐藏该组．`dialer` 组默认为 `true`，其他组默认为 `false`．

隐藏的 `dialer` 组不会出现在 [`/proxies`](/docs/other/webapi/proxies/) 中．其他组仍会返回，只是带有 `"hidden": true`，由面板决定是否显示．

**`icon`**: `string`

面板显示的图标地址．可选，不能用于 `dialer` 组．

## `type: select`

使用你在面板中选中的成员，默认为第一项．选择保存在 `<data-dir>/select.db`，重启后仍然有效．

## `type: url-test`

定期测试所有成员，使用延迟最低的一个．得到第一次测试结果之前使用第一项．所有成员都不可用时，继续使用当前成员．

每次自动切换都会按 `switch-behavior` 处理已有连接，默认会断开．节点延迟接近时，可以设置 `tolerance` 减少切换，或改用 `keep-conn`．

在面板中选择某个成员会把它固定下来，此后不再自动切换，即使它已经不可用．测试整个组或调用 [`DELETE /proxies/{name}`](/docs/other/webapi/proxies/#delete-proxies-name) 会解除固定．固定的选择不会保存，重启后恢复自动．

测试方式见[健康检查](#jian-kang-jian-cha)．

**`tolerance`**: `integer`

其他成员比当前成员快多少毫秒以上才切换．取值范围为 `0–65535`．默认为 `0`．当前成员不可用时，不受此限制．

## `type: fallback`

使用 `proxies` 中排在最前的可用成员．靠前的成员恢复后，会自动切换回去．所有成员都不可用时使用第一项．

固定成员的方法与 [`url-test`](#type-url-test) 相同．测试方式见[健康检查](#jian-kang-jian-cha)．

## `type: load-balance`

为每条连接选择一个可用成员．它分摊的是连接，不会加快单条连接的速度．所有成员都不可用时，仍会在全部成员中选择．不能手动选择成员．

测试方式见[健康检查](#jian-kang-jian-cha)．

**`strategy`**: `string`

如何为连接选择成员．默认为 `round-robin`．

- `round-robin`：依次使用每个成员．同一网站的连接会来自不同 IP，有些网站会因此要求重新登录．
- `consistent-hashing`：同一网站始终使用同一成员．成员变得不可用时，大部分网站的分配不变．
- `sticky-sessions`：同一设备访问同一网站时，在 `10` 分钟内使用同一成员．

“同一网站”指主域名相同，例如 `a.example.com` 和 `b.example.com`．没有域名时按目标 IP 区分．

**`hash-key`**: `string`

设为 `in-user` 时，按入站用户分配成员，同一用户始终使用同一成员，不再区分网站和设备．没有用户名的连接仍按 `strategy` 分配．可选，不能用于 `round-robin`．

## `type: dialer`

供出站的 [`dialer-proxy`](#dialer-proxy-yu-allowed-dialer-group) 使用，决定先经过哪个节点再连接该出站．默认为第一项．

成员只能是出站或 `DIRECT`，不能是其他组或 `reject` 出站．组名不能为 `GLOBAL`．除 `name`、`type` 和 `proxies` 外，只能设置 `switch-behavior` 和 `enable-hidden`．

要在面板中像普通组一样切换它，设置 `enable-hidden: false`．此时选择保存在 `select.db` 中．

## 健康检查

以下字段适用于 `url-test`、`fallback` 和 `load-balance` 组．calibox 定期通过每个成员访问 `url`，以此判断它是否可用，并测量延迟．成员是组时，会测试该组中的所有出站．

除定期测试外，成员连续连接失败 `max-failed-times` 次后也会视为不可用，并立即重新测试．网络变化时同样会重新测试．

一个出站在所有组中共用同一个测试结果．多个组包含同一个出站时，请使用相同的 `url` 和 `expected-status`，否则它们的结果会互相覆盖．

**`url`**: `string`

测试时访问的地址．必须以 `http://` 或 `https://` 开头，不能包含用户名和密码．默认为 `https://www.gstatic.com/generate_204`．

**`interval`**: `integer | string`

两次测试的间隔．填写秒数，或 `30s`、`5m`、`1h` 这样的时长．最短 `1` 秒，最长 `365` 天．默认为 `300`．

**`timeout`**: `integer`

一次测试的超时，单位为毫秒．取值范围为 `1–60000`．默认为 `5000`．

**`expected-status`**: `integer | string`

哪些 HTTP 状态码算测试成功，例如 `204`、`200-299` 或 `200-299/302`．可选．省略或设为 `*` 时，收到任意状态码都算成功．

**`max-failed-times`**: `integer`

连续连接失败多少次后视为不可用．取值范围为 `1–1000`．默认为 `5`．一个出站属于多个组时，使用其中最小的值．

**`enable-lazy`**: `boolean`

是否只在该组有流量时测试，以节省流量和电量．默认为 `false`．设为 `true` 时，超过两个 `interval` 没有流量就停止测试，下一条连接到来时再开始．这条连接不等待测试结果，直接使用当前成员．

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
