---
title: groups / 组
sidebar_position: 10
---

# groups / 组

```yaml
groups:
  - name: default                    # 必填，不能重复．在 route 中用作目标
    type: select                     # select | url-test | fallback | load-balance | dialer．必填
    proxies: [auto, fb, lb, DIRECT]  # 出站或其他组，默认选中第一项．必填
    # switch-behavior: reset-conn    # reset-conn | keep-conn | trans-conn．默认：reset-conn
    # enable-hidden: false           # 是否在 /proxies 中标记为隐藏．默认：false（dialer 默认 true）
    # icon: https://example/icon.png # 可选图标 URL
  - name: auto
    type: url-test                   # 定期测速并自动选择延迟最低的节点
    proxies: [edge-a, edge-b]
    # url: https://www.gstatic.com/generate_204
    # interval: 300                  # 秒数或时长字符串（如 5m、1h）．默认：300
    # timeout: 5000                  # 毫秒（1..=60000）．默认：5000
    # tolerance: 50                  # 容差毫秒，避免延迟抖动频繁切换．默认：0
    # enable-lazy: true              # 仅在有流量经过时执行定期测速．默认：false
    # expected-status: 204           # 期望的 HTTP 状态码或范围（如 200-299/302）
    # max-failed-times: 5            # 连续拨号失败阈值，达到后标记不可用．默认：5
  - name: fb
    type: fallback                   # 按列表顺序选择第一个可用节点，故障时回落，恢复后切回
    proxies: [edge-a, edge-b]
    # url: https://www.gstatic.com/generate_204
    # interval: 300
    # timeout: 5000
    # enable-lazy: false
    # expected-status: 204
    # max-failed-times: 5
  - name: lb
    type: load-balance               # 将连接分散到组内可用节点
    proxies: [edge-a, edge-b]
    # strategy: round-robin          # round-robin | consistent-hashing | sticky-sessions．默认：round-robin
    # hash-key: in-user              # 可选：in-user（仅 consistent-hashing 或 sticky-sessions 可用）
    # url: https://www.gstatic.com/generate_204
    # interval: 300
    # timeout: 5000
    # enable-lazy: false
    # expected-status: 204
    # max-failed-times: 5
  - name: pool                       # 用作出站的 dialer-proxy
    type: dialer                     # 选择链式代理的前置跳
    proxies: [hop-a, DIRECT]         # 只能是出站，不能是组．必填
    # switch-behavior: reset-conn    # 同上．默认：reset-conn
    # enable-hidden: true            # 不在 /proxies 中列出．默认：true
```

出站的分组．`select`、`url-test`、`fallback`、`load-balance` 组决定命中的流量使用哪个出站，`dialer` 组决定链式代理的前置跳．

`mode: global` 时，所有流量都使用 `GLOBAL` 组．没有定义该组时会自动创建，包含所有组、所有出站、`DIRECT` 和 `REJECT`．

**`name`**: `string`

组名．必填，全局唯一．`dialer` 组不能命名为 `GLOBAL`．

**`type`**: `string`

组的类型．必填．

- `select`：手动选择组，默认选中第一项．可以嵌套其他组，加载时会检查是否成环．切换结果写入 `<data-dir>/select.db`．
- `url-test`：自动测速选择组，定期向 `url` 发送探针请求并选择延迟最低的可用节点．可通过 `PUT /proxies/{name}` 临时固定成员，通过 `DELETE /proxies/{name}` 或 `GET /group/{name}/delay` 解除固定．
- `fallback`：故障转移回落组，按 `proxies` 顺序选择第一个可用节点；前序节点失败时回落到后续可用节点，恢复后切回．同样支持临时固定与解除固定．
- `load-balance`：负载均衡组，将连接分发到组内的可用节点．当某个成员失效时，仅对承载于该失效成员上的连接应用 `switch-behavior`，其他健康成员上的活跃连接不受影响．不支持手动固定成员．
- `dialer`：前置拨号组，默认选中第一项．可以包含 `DIRECT` 和出站，不能包含其他组或 `reject` 出站．仅支持 `enable-hidden` 与 `switch-behavior`．

**`proxies`**: `字符串列表`

候选出站或子组的列表．必填，不能为空．

**`enable-hidden`**: `boolean`

是否在 `/proxies` 中隐藏该组．`dialer` 组默认为 `true`，其他组默认为 `false`．设为 `false` 的 `dialer` 组会出现在 `/proxies` 中，选择结果写入 `select.db`；其他组设为 `true` 时在 `/proxies` 响应中带 `"hidden": true`．

**`icon`**: `string`

可选图标 URL（仅非 `dialer` 组支持），非空字符串，透传至 `/proxies` 供面板展示．

**`switch-behavior`**: `string`

切换该组选中的节点（或 `load-balance` 组中某成员失效）时，如何处理已建立的活跃连接．默认为 `reset-conn`．

- `reset-conn`：立即中断依赖该组的活跃连接，客户端随后在新节点上重新建立连接．
- `keep-conn`：已有的活跃连接继续使用旧节点，新建的连接使用新节点．
- `trans-conn`：对支持平滑切换的连接，尝试在后台迁移到新节点．无法迁移的连接会断开重建．

## 健康检查

以下字段适用于 `url-test`、`fallback` 和 `load-balance` 组（`tolerance` 仅用于 `url-test`）．

**`url`**: `string`

探针地址（`http://` 或 `https://`，不能包含用户名和密码）．默认 `https://www.gstatic.com/generate_204`．

**`interval`**: `integer | string`

测速周期，正整数秒或时长字符串（如 `30s`、`5m`、`1h`），范围 `1` 秒至 `365` 天．默认 `300`．

**`timeout`**: `integer`

单次探针超时（毫秒），范围 `1..=60000`．默认 `5000`．

**`enable-lazy`**: `boolean`

设为 `true` 时仅在有流量经过该组时执行定期健康检查；超过 `2 × interval` 无流量则暂停直到下次命中．默认 `false`．

**`expected-status`**: `integer | string`

可接受的 HTTP 状态码或范围（如 `204`、`200-299/302`、`*`）．省略时接受任意状态码．

**`max-failed-times`**: `integer`

连续实际拨号失败达到此次数后标记节点不可用并触发重新选路/唤醒健康检查，范围 `1..=1000`．默认 `5`．

**`tolerance`**: `integer`

仅 `url-test` 组支持．容差（毫秒，`0..=65535`），默认 `0`．仅当新最优节点的延迟低于当前节点超过 `tolerance` 时才切换．

## 负载均衡

以下字段仅适用于 `load-balance` 组．

**`strategy`**: `string`

分发策略．默认为 `round-robin`．

- `round-robin`：按可用成员顺序轮询．
- `consistent-hashing`：按目标可注册域名（或 IP）一致性哈希（Jump Consistent Hash），尽量减少成员变化时的映射抖动．
- `sticky-sessions`：按源 IP + 目标可注册域名保持粘性映射，TTL 为 10 分钟（容量上限 4096 项）．

**`hash-key`**: `string`

目前支持 `in-user`（仅在 `consistent-hashing` 或 `sticky-sessions` 策略下可用）：优先使用入站认证用户名作为哈希键，未认证连接回退到默认键．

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
