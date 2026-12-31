---
title: 节点与策略组接口
sidebar_label: 节点与策略组
sidebar_position: 3.03
description: 列出节点和策略组，切换选择，测速，修改前置拨号．
tag: API
---

# 节点与策略组接口

节点和策略组共用一个命名空间．路径中的名称要做百分号编码．

## `GET /proxies`

按名称返回所有节点和策略组，包括内置的 `DIRECT`、`REJECT` 和 `GLOBAL`．不含隐藏的 `dialer` 组．

```json
{
  "proxies": {
    "default": {
      "name": "default",
      "type": "Selector",
      "now": "DIRECT",
      "all": ["DIRECT", "edge", "edge-2"],
      "switch-behavior": "reset-conn",
      "alive": true,
      "history": [{ "time": "2026-12-23T07:28:44.779007552Z", "delay": 21 }]
    },
    "edge-2": {
      "name": "edge-2",
      "type": "Socks5",
      "udp": true,
      "layer": "l4ut",
      "dialer-proxy": "pool",
      "history": []
    },
    "DIRECT": { "name": "DIRECT", "type": "Direct", "udp": true, "layer": "l3", "history": [] }
  }
}
```

| 字段 | 说明 |
| --- | --- |
| `type` | 策略组为 `Selector`、`URLTest`、`Fallback` 或 `LoadBalance`．节点为 `Direct`、`DirectLab`、`Reject`、`Http`（含 `https`）、`Socks5`、`Hysteria2`、`VLESS`、`WireGuard`、`Tailscale`，其他为配置中的 `type` |
| `now`、`all` | 仅策略组：选中的成员（`LoadBalance` 为空字符串）和所有成员 |
| `fixed` | 仅 `URLTest`、`Fallback`：通过 `PUT` 手动固定的成员．未固定时不返回 |
| `testUrl`、`expectedStatus` | 仅自动策略组：探针 URL 与期望状态码（如已配置） |
| `hidden`、`icon` | 仅策略组：启用 `hide-and-seek: true` 或配置了 `icon` 时返回 |
| `switch-behavior` | 仅策略组：切换时如何处理连接，见[策略组](/docs/config/group/) |
| `udp` | 节点是否支持 UDP．策略组和 `REJECT` 不返回 |
| `layer` | 节点的[级别](/docs/config/outbounds/#ke-chuan-shu-de-liu-liang)：`l3`、`l4ut` 或 `l4t`．策略组和 `REJECT` 不返回 |
| `transport` | 协议使用的传输．`vless`、`lfp`、`ss` 和 `ss2022` 为 `transport.type`，启用 DirTLS 时为 `dirtls`．`tsubasa` 为 `transport`，设置了 `look` 时加在后面，如 `faketcp-tls`．`https` 为 `tls`．`naive` 只在 `quic: true` 时返回 `quic`．其他类型不返回 |
| `dialer-proxy` | 配置的前置节点．没有时不返回 |
| `alive` | 最近一次测速是否成功．连续连接失败达到 [`max-failed-times`](/docs/config/group/#jian-kang-jian-cha) 的节点也为 `false`．第一次测速前不返回．被 [`on-unprivileged`](/docs/config/config/#config-on-unprivileged) 停用的节点为 `false` |
| `history` | 最近 10 次测速，从旧到新．`delay` 单位为毫秒，`0` 表示失败 |

## `GET /proxies/{name}`

返回 `/proxies` 中的一项，没有外层对象．名称不存在时返回 `404`．

## `PUT /proxies/{name}`

选择策略组的成员．对 `Selector` 会持久化到 `select.db`；对 `URLTest` / `Fallback` 会临时固定所选成员（写入 `fixed`）；对 `LoadBalance` 返回 `400`．

```sh
curl -X PUT -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"name":"edge"}' http://127.0.0.1:19090/proxies/default
```

| 请求体字段 | 类型 | 说明 |
| --- | --- | --- |
| `name` | string | 要选择的成员．必填 |

| 状态码 | 含义 |
| --- | --- |
| `204` | 已选择，或原本就选中 |
| `400` | 不是该组成员，`{name}` 不是可见的策略组或为 `LoadBalance`，或拨号链会无效 |
| `404` | 名称不存在 |

`Selector` 的选择保存在 `select.db` 中．已有连接按 `switch-behavior` 处理，默认断开．

## `DELETE /proxies/{name}`

解除 `URLTest` 或 `Fallback` 策略组的手动固定选择（`fixed`），立即恢复自动选路．

| 状态码 | 含义 |
| --- | --- |
| `204` | 已解除固定 |
| `400` | `{name}` 不是 `URLTest` 或 `Fallback` 策略组 |
| `404` | 名称不存在 |

## `GET /proxies/{name}/delay`

通过节点或策略组发送 HTTP 请求来测速．策略组使用选中的成员．核心会实际访问这个 URL，请使用可信的地址．

```sh
curl -G -H "Authorization: Bearer $CALIBOX_SECRET" \
  --data-urlencode 'url=http://www.example.org/generate_204' \
  -d expected=204 http://127.0.0.1:19090/proxies/edge/delay
```

| 查询参数 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `url` | string | 必填 | `http://` 或 `https://`，不能包含用户名和密码 |
| `timeout` | integer | `5000` | 毫秒，`1` 到 `60000` |
| `expected` | string | 任意状态码 | 接受的状态码：`204`、`200-299`，或用 `/`、`,` 分隔的多个值．`*` 表示任意 |
| `unified` | boolean | [配置](/docs/other/webapi/configs/#patch-configs)中的 `unified-delay` | `true` 只计一次 HTTP 往返，`false` 还包含连接和 TLS 的时间 |

```json
{ "delay": 36 }
```

`delay` 单位为毫秒．使用 `unified` 时发送 `HEAD` 请求，否则发送 `GET`．

| 状态码 | 含义 |
| --- | --- |
| `200` | 测速成功 |
| `400` | 参数缺失或无效 |
| `404` | 名称不存在 |
| `504` | 超时、连接错误或状态码不符 |

结果写入 `history`，失败也会写入．测试策略组时，实际测试的节点也会记录．开启 [`config.persist.test-history`](/docs/config/config/) 时，结果保存到 `history.db`．

## `GET /group`

只返回策略组，形式为列表．每项与 `/proxies` 中的相同．

```json
{
  "proxies": [
    {
      "name": "default",
      "type": "Selector",
      "now": "DIRECT",
      "all": ["DIRECT", "edge", "edge-2"],
      "switch-behavior": "reset-conn",
      "alive": true,
      "history": [{ "time": "2026-12-23T07:28:44.779007552Z", "delay": 21 }]
    }
  ]
}
```

## `GET /group/{name}/delay`

同时测试策略组的所有成员．参数与 [`GET /proxies/{name}/delay`](#get-proxies-name-delay) 相同．对自动策略组（`URLTest`、`Fallback`、`LoadBalance`），`url` 可省略，此时使用组配置中的 `url`、`timeout` 与 `expected-status`；对 `URLTest` 和 `Fallback` 会同时解除手动固定（`fixed`）并按本次测速结果重新选路．

```json
{ "DIRECT": 21, "edge": 36, "edge-2": 0 }
```

响应包含每个成员的延迟．失败的成员为 `0`，因此全部失败时状态码也是 `200`．策略组不存在或为隐藏的 `dialer` 组时返回 `404`，参数无效时返回 `400`．结果写入 `history`，`LoadBalance` 策略组记录存活成员中的最小延迟，其他策略组记录其选中成员的结果．同时测试的数量由 [`probe-concurrency`](/docs/config/perf/) 限制．

## `GET /dialers`

查看各节点如何连接服务器：直连，或经过另一个节点．Clash API 没有这个接口．每个代理节点一项．不列出 `direct`、`direct-lab` 和 `reject` 类型的节点，但它们可以出现在 `candidates` 中．示例中只有一项．

```json
{
  "dialers": {
    "edge": {
      "name": "edge",
      "default": "DIRECT",
      "override": null,
      "selected": "DIRECT",
      "now": "DIRECT",
      "locked": false,
      "groups": [{ "name": "pool", "all": ["DIRECT", "hop-a"], "now": "DIRECT" }],
      "candidates": ["DIRECT", "edge-2", "hop-a"]
    }
  }
}
```

## `GET /dialers/{name}`

返回一个节点的信息，不存在时返回 `404`．

```json
{
  "name": "edge-2",
  "default": "pool",
  "override": "hop-a",
  "selected": "hop-a",
  "now": "hop-a",
  "locked": false,
  "groups": [{ "name": "pool", "all": ["DIRECT", "hop-a"], "now": "DIRECT" }],
  "candidates": ["DIRECT", "edge", "hop-a"]
}
```

| 字段 | 说明 |
| --- | --- |
| `default` | 配置中的 `dialer-proxy`，没有时为 `DIRECT` |
| `override` | 用 `PUT` 设置的选择，或 `null` |
| `selected` | 有 `override` 时为该值，否则为 `default` |
| `now` | 实际使用的前置节点．`selected` 是组时，为该组当前的成员 |
| `locked` | 节点是否不允许修改 |
| `groups` | 这个节点可用的 `dialer` 组 |
| `candidates` | 这个节点可用作前置的节点．会形成环路的节点也会列出，但 `PUT` 会拒绝 |

## `PUT /dialers/{name}`

设置节点的前置节点．请求体为 `{"name":"hop-a"}`，值为 `dialer` 组或节点．

节点设置了 [`allowed-dialer-group`](/docs/config/group/) 时，只能使用这些组和它们的成员．

| 状态码 | 含义 |
| --- | --- |
| `204` | 已设置 |
| `400` | 不允许、形成环路，或前置节点不能承载该节点的协议 |
| `404` | 节点不存在 |

选择保存在 `select.db` 中．经过这个节点的连接按相关策略组的 `switch-behavior` 处理．

要切换 `dialer` 组的成员，使用 `PUT /proxies/{name}`．该组需要设置 `hide-and-seek: false`．

## `DELETE /dialers/{name}`

删除设置，恢复使用 `default`．返回 `204`，原本没有设置时也一样．节点不存在时返回 `404`．
