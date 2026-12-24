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
        "destinationIP": "",
        "destinationPort": "80",
        "sniffHost": "",
        "process": "curl",
        "processPath": "/usr/bin/curl",
        "uid": 1000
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
| `metadata.network` | `tcp`、`udp` 或 `icmp` |
| `metadata.type`、`metadata.inboundName` | 入站名称 |
| `metadata.sourceIP`、`sourcePort` | 客户端的地址 |
| `metadata.host`、`destinationPort` | 目标的域名或 IP，以及端口 |
| `metadata.destinationIP` | `host` 是 IP 时为目标地址，否则为空 |
| `metadata.sniffHost` | [嗅探器](/docs/config/sniffer/)得到的域名．未找到，或因没有规则需要而未读取时为空 |
| `metadata.process`、`processPath`、`uid` | 发起连接的应用．未知或[未查询](/docs/config/perf/#perf-route)时为空或 `null` |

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

```json
{
  "config": { "persist": false, "users": true, "connections": true, "apps": true },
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

从累计中去掉已关闭的连接，并清空 `stat.db`．活跃连接保持打开，仍计入累计．设置了 `traffic-limit` 的用户保留已用流量，因此不能用这个接口重置配额．返回 `204`．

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
