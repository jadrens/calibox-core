---
title: 数据流接口
sidebar_label: 数据流
sidebar_position: 3.05
description: 通过 HTTP 或 WebSocket 接收实时流量、日志和内存．
tag: API
---

# 数据流接口

数据流持续发送 JSON 对象，直到客户端断开．传输方式取决于请求：

| 请求 | 传输方式 |
| --- | --- |
| 普通 `GET` | 保持打开的 HTTP 响应，每行一个 JSON 对象 |
| WebSocket 握手 | 每条文本消息一个对象 |

```sh
curl -N -H "Authorization: Bearer $CALIBOX_SECRET" 'http://127.0.0.1:19090/traffic?interval=2000'
```

所有数据流的规则：

- [重建监听](/docs/other/webapi/requests/#chong-jian-jian-ting-de-cao-zuo)时数据流结束，客户端需要重新连接．
- 客户端发来的消息会被忽略．
- WebSocket 客户端 10 秒内不接收数据，会被断开．

另外两个数据流在其他页面：[`GET /connections`](/docs/other/webapi/connections/#get-connections) 和 [`GET /capture/ws`](/docs/other/webapi/capture/#get-capture-ws)．它们只通过 WebSocket 持续发送．普通请求在前者得到一次快照，在后者得到 `400`．

## `GET /traffic`

发送速度和累计流量．第一条消息立即发送．

| 查询参数 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `interval` | integer | `1000` | 消息间隔，毫秒，`100` 到 `60000`．其他值返回 `400` |

```json
{"down":1275,"downTotal":1899,"up":183,"upTotal":544}
{"down":624,"downTotal":1899,"up":361,"upTotal":544}
```

| 字段 | 说明 |
| --- | --- |
| `up`、`down` | 字节每秒 |
| `upTotal`、`downTotal` | 活跃连接和已关闭连接的流量 |

## `GET /logs`

实时发送新的日志．不重复之前的日志．

| 查询参数 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `level` | string | 配置中的 `log-level` | 发送的最低级别：`debug`、`info`、`warning` 或 `error`．`silent` 不发送．未知的值按默认处理 |

```json
{"type":"debug","payload":"route inbound=local-mixed host=www.example.org port=80 network=tcp target=default"}
{"type":"info","payload":"tcp inbound=local-mixed outbound=DIRECT"}
```

| 字段 | 说明 |
| --- | --- |
| `type` | `debug`、`info`、`warning` 或 `error` |
| `payload` | 日志内容，最多 1024 字节 |

`RUST_LOG` 只过滤终端输出，不影响 `level`．客户端太慢时会丢失部分日志，并收到一条 `warning`，例如 `skipped 12 log entries (slow consumer)`．开启 [`redact-logs`](/docs/config/api/) 时隐去密码和密钥．

## `GET /memory`

每秒发送一次核心的内存用量．频率固定．

```json
{"inuse":63840256,"oslimit":0}
```

| 字段 | 说明 |
| --- | --- |
| `inuse` | 进程的常驻内存，单位为字节 |
| `oslimit` | 内存上限，单位为字节，`0` 表示没有上限 |
