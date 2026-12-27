---
title: 连接与统计接口
sidebar_label: 连接与统计
sidebar_position: 3.04
description: 活跃连接、流量累计和用户．
tag: API
---

# 连接与统计接口

统计的内容取决于 [`stats`](/docs/config/stats/) 中的开关，可以用 [`PATCH /configs`](/docs/other/webapi/configs/#patch-configs) 修改．

## `GET /connections`

返回活跃连接和流量累计．普通 HTTP 请求得到一次快照．WebSocket 在握手后得到一次快照，之后每隔 `interval` 一次，见[数据流](/docs/other/webapi/streams/)．

| 查询参数 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `interval` | integer | `1000` | 仅用于 WebSocket．毫秒，`100` 到 `60000` |

```json
{
  "uploadTotal": 990,
  "downloadTotal": 5417,
  "inbounds": { "local-mixed": { "upload": 990, "download": 5417 } },
  "outbounds": { "DIRECT": { "upload": 990, "download": 5417 } },
  "connections": [
    {
      "id": "10",
      "start": "2026-12-23T07:28:25.469293809Z",
      "upload": 89,
      "download": 3119,
      "chains": ["DIRECT", "default"],
      "rule": "DOMAIN-SUFFIX",
      "rulePayload": "example.org",
      "metadata": {
        "network": "tcp",
        "type": "local-mixed",
        "inboundName": "local-mixed",
        "sourceIP": "127.0.0.1",
        "sourcePort": "47660",
        "host": "api.example.org",
        "destinationIP": "192.0.2.10",
        "destinationPort": "80",
        "sniffHost": "",
        "process": "curl",
        "processPath": "/usr/bin/curl",
        "uid": 1000,
        "gid": 1000,
        "mark": null,
        "user": null,
        "protocol": "http",
        "asn": 64500,
        "asName": "Example Net"
      }
    }
  ]
}
```

| 字段 | 说明 |
| --- | --- |
| `uploadTotal`、`downloadTotal` | 活跃连接和已关闭连接的流量 |
| `inbounds`、`outbounds` | 同样的流量，按入站和节点划分 |
| `id` | 字符串形式的数字，核心运行期间唯一 |
| `start` | 连接建立的时间 |
| `upload`、`download` | 这个连接的流量 |
| `chains` | 从节点到策略组的路径：第一项是节点，最后一项是规则指定的策略组 |
| `rule`、`rulePayload` | 命中的规则．没有命中时为空，例如 `global` 模式 |
| `metadata.network` | `tcp` 或 `udp` |
| `metadata.type`、`metadata.inboundName` | 入站名称 |
| `metadata.sourceIP`、`sourcePort` | 客户端的地址 |
| `metadata.host`、`destinationPort` | 目标的域名或 IP，以及端口 |
| `metadata.destinationIP` | 目标的 IP．`host` 是域名且没有规则解析过它时为空 |
| `metadata.sniffHost` | [嗅探器](/docs/config/sniffer/)得到的域名．未找到，或因没有规则需要而未读取时为空 |
| `metadata.process`、`processPath`、`uid` | 发起连接的应用．未知或[未查询](/docs/config/perf/#perf-route)时为空或 `null` |
| `metadata.gid`、`mark` | 套接字的组 ID 和标记．未知或未查询时为 `null` |
| `metadata.user` | 流量计入的用户，或 `null` |
| `metadata.protocol` | [识别](/docs/config/perf/#find-protocol)出的协议，如 `tls`．没有规则需要且 `find-protocol` 不是 `always` 时为 `null` |
| `metadata.asn`、`asName` | `destinationIP` 所属的自治系统．需要已加载 ASN 数据，即 [`load-asndata`](/docs/config/perf/#load-asndata) 为 `always`，或已有规则用过它 |

`interval` 超出范围时返回 `400`，普通 HTTP 请求也一样．`stats.connections` 和 `stats.apps` 都关闭时，不列出连接．

与 Clash 不同，`metadata.type` 是入站的名称，不是协议．`inbounds` 和 `outbounds` 是额外的字段．

## `DELETE /connections`

关闭所有列出的连接．返回 `204`，没有连接时也一样．

## `DELETE /connections/{id}`

关闭一个连接．返回 `204`，没有这个 ID 时返回 `404`．

```sh
curl -X DELETE -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/connections/10
```

## `GET /stats`

返回按节点、入站、用户、域名和应用统计的流量．Clash API 没有这个接口．

启用 [`stats.persist`](/docs/config/stats/) 时，累计值包括之前运行的流量．`?scope=runtime` 只返回本次启动以来的流量，默认为 `?scope=all`．

```json
{
  "startedAt": "2026-12-26T08:12:40+08:00",
  "config": { "persist": false, "history": false, "users": true, "connections": true, "apps": true },
  "up": 183,
  "down": 1275,
  "uploadTotal": 544,
  "downloadTotal": 1899,
  "activeConnections": 0,
  "closedConnections": 6,
  "totalConnections": 6,
  "outbounds": [{ "key": "DIRECT", "upload": 451, "download": 1743, "connections": 5, "active": 0 }],
  "inbounds": [{ "key": "local-mixed", "upload": 365, "download": 1587, "connections": 4, "active": 0 }],
  "users": [{ "key": "alice", "upload": 179, "download": 312, "connections": 2, "active": 0 }],
  "domains": [{ "key": "www.example.org", "upload": 366, "download": 624, "connections": 4, "active": 0 }],
  "apps": [
    { "key": "curl", "process": "curl", "uid": 1000, "upload": 451, "download": 1743, "connections": 5, "active": 0 }
  ]
}
```

| 字段 | 说明 |
| --- | --- |
| `startedAt` | calibox 的启动时间 |
| `config` | 生效的 [`stats`](/docs/config/stats/) 开关 |
| `up`、`down` | 当前速度 |
| `uploadTotal`、`downloadTotal` | 活跃连接和已关闭连接的流量 |
| `activeConnections`、`closedConnections`、`totalConnections` | 连接数 |
| `outbounds`、`inbounds`、`users`、`domains`、`apps` | 按流量从高到低排列的列表 |
| `key` | 条目的名称．`domains` 中没有域名时为 IP．`apps` 中应用未知时为 `unknown` |
| `upload`、`download` | 该条目的流量 |
| `connections`、`active` | 该条目的全部连接数，以及仍打开的连接数 |
| `process`、`uid` | 仅在 `apps` 中．未知时 `process` 为空，`uid` 为 `null` |

`users`、`domains` 和 `apps` 各自最多 [`stats-max-buckets`](/docs/config/perf/) 项，超出部分的流量计入 `(other)`．

## `DELETE /stats`

从累计和 `stat.db` 中去掉已关闭的连接．[历史](#get-stats-history) 会保留．活跃连接保持打开，仍计入累计．设置了 `traffic-limit` 的用户保留已用流量，因此不能用这个接口重置配额．返回 `204`．

## `GET /stats/history`

返回按时间划分的流量，需要启用 [`stats.history`](/docs/config/stats/)．Clash API 没有这个接口．

```sh
curl -H "Authorization: Bearer $CALIBOX_SECRET" \
  "http://127.0.0.1:19090/stats/history?step=1d&from=2026-12-01&to=2026-12-31&by=domains"
```

| 参数 | 说明 |
| --- | --- |
| `step` | 每个时段的长度：`5m`、`1h` 或 `1d`．默认：`1d` |
| `from`、`to` | 日期，例如 `2026-12-26`，或以秒为单位的 Unix 时间．`to` 为日期时包含当天．默认到当前时间为止，`5m` 为 1 天，`1h` 为 7 天，`1d` 为 365 天 |
| `by` | 增加排行 `keys`，可选 `inbounds`、`outbounds`、`apps`、`domains` 或 `users` |
| `key` | 与 `by` 一起使用，只返回该条目的流量 |
| `limit` | 排行的长度，最大 `1000`．默认：`50` |
| `scope` | `all`：`stat.db` 中保存的历史．`runtime`：仅本次启动以来，未启用 `persist` 时也可用．默认：`all` |

```json
{
  "enabled": true,
  "persist": true,
  "step": "1d",
  "from": "2026-12-01T00:00:00+08:00",
  "to": "2027-01-01T00:00:00+08:00",
  "first": "2026-11-03T00:00:00+08:00",
  "startedAt": "2026-12-26T08:12:40+08:00",
  "upload": 201326592,
  "download": 5873008640,
  "connections": 4210,
  "points": [
    { "start": "2026-12-26T00:00:00+08:00", "upload": 201326592, "download": 5873008640, "connections": 4210 }
  ],
  "keys": [{ "key": "www.example.org", "upload": 1048576, "download": 734003200, "connections": 96 }]
}
```

| 字段 | 说明 |
| --- | --- |
| `enabled`、`persist` | 是否启用了 `stats.history` 和 `stats.persist` |
| `from`、`to` | 结果的范围．`from` 会前移到所在时段的开头，因此第一个时段可能比请求的范围略多 |
| `first` | 该 `step` 最早的时段，没有时为 `null` |
| `upload`、`download`、`connections` | 所有 `points` 的总和 |
| `points` | 有流量的时段，从早到晚排列．没有流量的时段会省略 |
| `points[].start` | 时段的开始时间，使用运行 calibox 的机器的时区 |
| `connections` | 该时段内打开的连接数 |
| `keys` | 指定 `by` 且未指定 `key` 时，按流量从高到低排列的条目 |

参数或取值未知时返回 `400`．

## `DELETE /stats/history`

删除内存和 `stat.db` 中的全部历史．`GET /stats` 的累计值会保留．返回 `204`．

## `GET /users`

返回全局[用户](/docs/config/users/)的用量．Clash API 没有这个接口．

```json
{
  "users": {
    "alice": {
      "name": "alice",
      "id": "7",
      "upload": 179,
      "download": 312,
      "limit": 10737418240,
      "remaining": 10737417749,
      "active": 0
    },
    "bob": {
      "name": "bob",
      "id": null,
      "upload": 0,
      "download": 0,
      "limit": null,
      "remaining": null,
      "active": 0
    }
  }
}
```

| 字段 | 说明 |
| --- | --- |
| `name` | 用户名 |
| `id` | 配置中的 `id`，字符串形式，或 `null` |
| `upload`、`download` | 该用户的流量 |
| `limit` | `traffic-limit`，单位为字节，或 `null` |
| `remaining` | 剩余字节数，没有限额时为 `null` |
| `active` | 打开的会话数 |
