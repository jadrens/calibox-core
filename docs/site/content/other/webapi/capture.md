---
title: 抓包接口
sidebar_label: 抓包
sidebar_position: 3.09
description: 开关抓包，搜索记录，实时接收新记录．
tag: API
---

# 抓包接口

读取 [`capture`](/docs/config/capture/) 记录的连接和请求．只有经 [MITM](/docs/other/webapi/mitm/) 解密的主机才能看到 HTTPS 内容．Clash API 没有这些接口．

> 警告：记录中可能包含 Cookie、密码等隐私数据．

## `GET /capture/status`

返回抓包和 MITM 的状态．

```json
{
  "capture_enabled": true,
  "mitm_enabled": false,
  "ca_ready": true,
  "ca_source": "cert.db",
  "ca_fingerprint": "<sha256-hex>",
  "hosts_count": 1,
  "rules_count": 2,
  "captured_count": 13,
  "max_entries": 2000,
  "captured_size": 48213,
  "max_connection_size": 1048576,
  "max_size": 536870912,
  "persist": { "dropped_writes": 0, "failed_writes": 0 }
}
```

| 字段 | 说明 |
| --- | --- |
| `capture_enabled`、`mitm_enabled` | 两个开关 |
| `ca_ready`、`ca_source`、`ca_fingerprint` | 与 [`GET /mitm/ca`](/docs/other/webapi/mitm/#get-mitm-ca) 相同 |
| `hosts_count`、`rules_count` | MITM 主机数和重写规则数 |
| `captured_count`、`max_entries` | 记录数和上限 |
| `captured_size`、`max_size` | 已保存内容的字节数和上限 |
| `max_connection_size` | 每个连接最多保存的内容字节数 |
| `persist` | 未能写入 `capture.db` 的记录数 |

## `PATCH /capture/status`

开关抓包或 MITM．

```sh
curl -X PATCH -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"capture_enabled":true}' http://127.0.0.1:19090/capture/status
```

| 请求体字段 | 类型 | 说明 |
| --- | --- | --- |
| `capture_enabled` | boolean | 记录连接和请求 |
| `max_connection_size` | integer | 每个连接最多保存的内容字节数，不能大于 `max_size`．已打开的连接也使用新值 |
| `mitm_enabled` | boolean | 解密和重写．没有 CA 时会创建 |

至少需要一个字段．返回 `200` 和新的状态，字段未知或类型错误时返回 `400`，无法创建 CA 时返回 `500`．修改不会保存：重载或重启后恢复为 YAML 中的值．

## `GET /capture/requests`

返回记录的请求，新的在前，不含请求头、响应头和正文．

```sh
curl -H "Authorization: Bearer $CALIBOX_SECRET" \
  'http://127.0.0.1:19090/capture/requests?host=example.org&method=GET&limit=20'
```

| 查询参数 | 类型 | 说明 |
| --- | --- | --- |
| `search` | string | 在 URL、主机、方法、协议、状态码、规则、进程、UID、地址、ASN、DNS 查询、入站和出站中查找的文字．可简写为 `q` |
| `host` | string | 主机名的一部分 |
| `protocol` | string | 如 `http`、`https`、`ws`、`wss`、`tls`、`quic`、`ssh`、`dns`、`icmp`、`tcp` 或 `udp`．可用逗号分隔多个 |
| `network` | string | `tcp`、`udp` 或 `icmp` |
| `process` | string | 进程名称或路径的一部分．Android 上为包名 |
| `connection_id` | integer | 一个连接中的记录 |
| `method` | string | HTTP 方法 |
| `status` | integer | HTTP 状态码 |
| `mitm`、`rewritten` | boolean | `true` 或 `false` |
| `limit` | integer | 记录数．默认值和上限都是 `max-entries` |
| `before_id` | integer | 只返回 ID 更小的记录，用于加载下一页 |

记录需要符合所有条件．空值会被忽略，无效的值返回 `400`．

```json
{
  "requests": [
    {
      "id": 16,
      "timestamp": "2026-12-23T07:30:29.567761761Z",
      "protocol": "http",
      "method": "GET",
      "scheme": "http",
      "host": "api.example.org",
      "url": "http://api.example.org/hello",
      "status": 200,
      "duration_ms": 21,
      "mitm": false,
      "rewritten": true,
      "matched_rules": ["debug-header"],
      "request_size": 0,
      "response_size": 11,
      "frame_count": 0,
      "captured_size": 11,
      "limited": false,
      "connection": {
        "id": 9,
        "network": "tcp",
        "source": "127.0.0.1:47590",
        "destination": "api.example.org:80",
        "started_ms": 1798011029546,
        "ended_ms": 1798011029568,
        "close": "fin",
        "closed_by": "client"
      },
      "metadata": {
        "inbound": "local-mixed",
        "outbound": "DIRECT",
        "chains": ["DIRECT", "default"],
        "rule": "DOMAIN-SUFFIX:example.org",
        "process": "curl",
        "process_path": "/usr/bin/curl",
        "uid": 1000,
        "destination_ip": "192.0.2.10",
        "asn": 64500,
        "as_name": "Example Net"
      },
      "error": null
    }
  ]
}
```

| 字段 | 说明 |
| --- | --- |
| `id` | 记录的编号，越新越大 |
| `timestamp` | 请求开始的时间 |
| `protocol` | 与筛选条件 `protocol` 相同 |
| `method`、`scheme`、`host`、`url`、`status` | 来自请求和响应．端口不是默认值时，`host` 包含端口．非 HTTP 协议的 `method` 为 `STREAM`（TCP）或 `DATAGRAM`（UDP 和 ICMP），`status` 为 `0`，`url` 形如 `ssh://host.example.org:22` |
| `duration_ms` | 耗时，单位为毫秒 |
| `mitm` | 是否解密了 HTTPS |
| `rewritten`、`matched_rules` | 是否经过重写，以及使用的规则 |
| `request_size`、`response_size` | 正文大小，非 HTTP 协议为两个方向的数据大小，单位为字节 |
| `frame_count` | 记录的[帧](#get-capture-requests-id-frames)数 |
| `captured_size` | 已保存的内容，单位为字节 |
| `limited` | 是否有内容因 `max-connection-size` 没有保存 |
| `connection` | 所属的连接，见下表 |
| `metadata` | 连接的路由和来源，见下表 |
| `error` | 错误信息，或 `null` |

| `connection` 中的字段 | 说明 |
| --- | --- |
| `id` | 连接的编号．同一连接中的记录相同 |
| `network`、`source`、`destination` | 五元组：网络类型，来源和目标的地址与端口 |
| `started_ms`、`ended_ms` | 开始和结束的 Unix 毫秒．连接仍打开时 `ended_ms` 为 `null` |
| `close` | `fin`、`rst`、`timeout`（UDP 和 ICMP 空闲超时）或 `closed`（由 calibox 关闭） |
| `closed_by` | 先发送 FIN 或 RST 的一方：`client` 或 `server` |

| `metadata` 中的字段 | 说明 |
| --- | --- |
| `inbound`、`outbound` | 入站和节点的名称 |
| `chains`、`rule` | 从节点到策略组的路径，以及命中的规则 |
| `process`、`process_path`、`uid`、`gid`、`mark` | 发起连接的应用．Android 上 `process` 为包名 |
| `user` | 入站的用户 |
| `destination_ip`、`asn`、`as_name` | 目标的 IP 和它的自治系统 |
| `query`、`query_type` | 仅 DNS |
| `quic_version` | 仅 QUIC |
| `icmp_id` | 仅 ICMP |
| `upgrade` | WebSocket 为 `websocket` |
| `port` | 目标端口，仅非 HTTP 协议 |
| `sni`、`alpn`、`tls_version` | 仅未解密的 TLS．QUIC 只有 `sni` |
| `client_banner`、`server_banner` | 仅 SSH |

不适用或未知的字段不返回，`sni`、`alpn` 和 `tls_version` 也可能为 `null`．

## `DELETE /capture/requests`

删除所有记录．返回 `204`．

## `GET /capture/requests/{id}`

返回一条记录，包含请求头、响应头和正文．除列表中的所有字段外，还有以下字段．

```json
{
  "id": 16,
  "timestamp": "2026-12-23T07:30:29.567761761Z",
  "protocol": "http",
  "method": "GET",
  "scheme": "http",
  "host": "api.example.org",
  "url": "http://api.example.org/hello",
  "status": 200,
  "duration_ms": 21,
  "mitm": false,
  "rewritten": true,
  "matched_rules": ["debug-header"],
  "request_size": 0,
  "response_size": 11,
  "frame_count": 0,
  "captured_size": 11,
  "limited": false,
  "connection": {
    "id": 9,
    "network": "tcp",
    "source": "127.0.0.1:47590",
    "destination": "api.example.org:80",
    "started_ms": 1798011029546,
    "ended_ms": 1798011029568,
    "close": "fin",
    "closed_by": "client"
  },
  "request_headers": [["host", "api.example.org"], ["user-agent", "curl/8.24.0"], ["accept", "*/*"]],
  "request_body": null,
  "request_body_encoding": "none",
  "request_body_truncated": false,
  "response_headers": [["Content-Type", "application/json"], ["Content-Length", "11"]],
  "response_body": "{\"ok\":true}",
  "response_body_encoding": "utf8",
  "response_body_truncated": false,
  "rewrite_diff": {
    "original_request_headers": [["host", "api.example.org"], ["user-agent", "curl/8.24.0"], ["accept", "*/*"]],
    "rewritten_request_headers": [
      ["host", "api.example.org"],
      ["user-agent", "curl/8.24.0"],
      ["accept", "*/*"],
      ["X-Debug", "1"]
    ]
  },
  "metadata": {
    "inbound": "local-mixed",
    "outbound": "DIRECT",
    "chains": ["DIRECT", "default"],
    "rule": "DOMAIN-SUFFIX:example.org",
    "process": "curl",
    "process_path": "/usr/bin/curl",
    "uid": 1000,
    "destination_ip": "192.0.2.10",
    "asn": 64500,
    "as_name": "Example Net"
  },
  "error": null
}
```

| 字段 | 说明 |
| --- | --- |
| `request_headers`、`response_headers` | 名称和值的组合，保持原有顺序 |
| `request_body`、`response_body` | 记录的正文，或 `null` |
| `*_body_encoding` | `utf8` 为文本，`base64` 为二进制，`none` 为没有记录正文 |
| `*_body_truncated` | 正文是否超过 `max-body-size` 或连接的上限 |
| `rewrite_diff` | 重写前后的值．仅重写过的请求返回 |

`rewrite_diff` 中的名称为 `original_` 或 `rewritten_`，后接 `url`、`request_headers`、`request_body`、`response_headers` 或 `response_body`．只列出有改动的部分．

ID 不存在时返回 `404`，ID 不是数字时返回 `400`．

## `GET /capture/requests/{id}/frames`

返回一条记录的 WebSocket 消息、数据包或原始数据块．

| 查询参数 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `offset` | integer | `0` | 跳过的帧数 |
| `limit` | integer | `200` | 返回的帧数，最多 `2048` |

```json
{
  "exchange_id": 15,
  "total": 4,
  "offset": 1,
  "limit": 1,
  "frames": [
    {
      "exchange_id": 15,
      "seq": 2,
      "direction": "s2c",
      "timestamp_ms": 1798010994781,
      "protocol_tag": "websocket",
      "opcode": "text",
      "fin": true,
      "summary": "WS text (5 B)",
      "length": 5,
      "payload_base64": "aGVsbG8=",
      "text_preview": "hello"
    }
  ]
}
```

| 字段 | 说明 |
| --- | --- |
| `total` | 这条记录保存的帧数，最多 `16384`．记录中的 `frame_count` 计入所有帧 |
| `seq` | 在记录中的序号，从 1 开始 |
| `direction` | `c2s` 为客户端到服务器，`s2c` 为服务器到客户端 |
| `timestamp_ms` | Unix 毫秒 |
| `protocol_tag` | `websocket`，或记录的 `protocol` |
| `opcode` | 仅 WebSocket：`text`、`binary`、`continuation`、`close`、`ping`、`pong` 或 `reserved` |
| `fin` | 仅 WebSocket：是否为消息的最后一帧 |
| `summary` | 简短的说明 |
| `length` | 原始长度，单位为字节 |
| `payload_base64` | 记录的数据，可能比 `length` 短 |
| `text_preview` | 数据开头的文本，或 `null` |

错误与 `GET /capture/requests/{id}` 相同，查询参数无效时返回 `400`．

## `GET /capture/ws`

通过 WebSocket 发送新的记录和帧．普通 HTTP 请求返回 `400`．不发送之前的记录．

| 查询参数 | 类型 | 说明 |
| --- | --- | --- |
| `exchange_id` | integer | 只接收这条记录的消息 |
| `token` | string | 见[鉴权](/docs/other/webapi/requests/#jian-quan) |

```json
{"type":"exchange","data":{"id":15,"timestamp":"2026-12-23T07:29:54.779007552Z","protocol":"ws","method":"GET","scheme":"http","host":"api.example.org","url":"http://api.example.org/chat","status":101,"duration_ms":2,"mitm":false,"rewritten":false,"matched_rules":[],"request_size":0,"response_size":0,"frame_count":0,"captured_size":0,"limited":false,"connection":{"id":8,"network":"tcp","source":"127.0.0.1:47590","destination":"api.example.org:80","started_ms":1798010994778,"ended_ms":null,"close":null,"closed_by":null},"metadata":{"inbound":"local-mixed","outbound":"DIRECT","chains":["DIRECT","default"],"rule":"DOMAIN-SUFFIX:example.org","process":"curl","uid":1000,"upgrade":"websocket"},"error":null}}
{"type":"frame","exchange_id":15,"data":{"exchange_id":15,"seq":1,"direction":"c2s","timestamp_ms":1798010994780,"protocol_tag":"websocket","opcode":"text","fin":true,"summary":"WS text (5 B)","length":5,"payload_base64":"aGVsbG8=","text_preview":"hello"}}
{"type":"lagged","skipped":12}
```

| `type` | 内容 |
| --- | --- |
| `exchange` | `data` 为记录，与 `GET /capture/requests` 中的相同．记录变化时会再次发送 |
| `frame` | `data` 为帧，与 `GET /capture/requests/{id}/frames` 中的相同，但最多包含 16 KiB 数据 |
| `lagged` | 客户端太慢．`skipped` 为丢失的消息数 |
