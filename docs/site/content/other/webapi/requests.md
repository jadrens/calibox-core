---
title: 请求与鉴权
sidebar_label: 请求与鉴权
sidebar_position: 3.01
description: 基础地址、密钥、回环限制、请求体和错误．
tag: API
---

# 请求与鉴权

所有接口共用 [`api.listen`](/docs/config/api/) 的地址，默认的基础地址为 `http://127.0.0.1:19090`．控制器只提供 HTTP 和 WebSocket．需要 HTTPS 时，在前面放一个反向代理．

```sh
export CALIBOX_SECRET='<api-secret>'
curl -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/version
```

这一组页面的示例都使用变量 `CALIBOX_SECRET`．

## 鉴权

设置了 `secret` 时，每个请求都要带这个请求头：

```text
Authorization: Bearer <api-secret>
```

浏览器等不能设置请求头的 WebSocket 客户端，把 URL 编码后的密钥放在查询参数中：

```text
ws://127.0.0.1:19090/traffic?token=<api-secret>
```

- `?token=` 只在 WebSocket 握手时有效．普通 HTTP 请求使用它会得到 `401`．
- 两者都有时，以 Bearer 请求头为准，忽略查询参数．
- `/ui/` 下的文件和 CORS 预检请求不需要密钥．

## 没有密钥时

只有监听回环地址时才能不设 `secret`．此时控制器会检查请求的来源，不符合时返回 `403`：

| 请求头 | 允许的值 |
| --- | --- |
| `Host` | `localhost` 或回环 IP |
| `Origin` | 没有，或 `localhost`、回环 IP 的来源，端口不限 |
| `Sec-Fetch-Site` | 没有、`same-origin` 或 `none`．`Origin` 符合要求时不限 |

这些检查防止网站通过浏览器调用接口．设置了 `secret` 时不做这些检查．

此外，没有设置 `secret` 时只允许以下操作，其余接口返回 `403` 并说明原因：

- 查看状态与监控流（`GET /`、`/version`、`/warnings`、`/configs`、`/configs/overrides`、`/proxies*`、`/group*`、`/dialers*`、`/rules`、`/route/slots`、`/route/rules`、`/users`、`/stats`、`/stats/history`、`/connections`、`/traffic`、`/logs`、`/memory`、`/dns/query`、`/mitm/ca`、`/mitm/hosts`、`/mitm/rules`、`/capture/status`）
- 选节点、延迟测速、断开连接与刷新缓存（`PUT`/`DELETE /proxies/{name}`、`PUT`/`DELETE /dialers/{name}`、`GET /proxies/{name}/delay`、`GET /group/{name}/delay`、`DELETE /connections*`、`POST /cache/dns/flush`、`POST /cache/fakeip/flush`、`POST /network/changed`）
- 重新加载启动时的配置文件（`PUT /configs`，请求体为空或 `path` 指向启动文件且不含 `payload`）

以下接口必须设置 `secret`：`PUT /configs`（带 `payload` 或其他 `path`）、`PATCH /configs`、`DELETE /configs/overrides*`、`POST /restart`、`POST /upgrade*`、`DELETE /stats*`、`POST`/`PATCH`/`DELETE /route/rules*`、`GET /mitm/ca.crt`、`POST /mitm/ca/regenerate`、`PUT /mitm/hosts`、`POST`/`PATCH`/`DELETE /mitm/rules*`、`PATCH /capture/status`、`GET`/`DELETE /capture/requests*` 和 `GET /capture/ws`．此外，`GET`/`PUT /config/file` 和 `POST /config/file/check` 需要同时设置 `secret` 和 `api.manage: true`，否则返回 `403`．

## 浏览器访问

响应允许所有来源（`Access-Control-Allow-Origin: *`），允许 `GET`、`POST`、`PUT`、`PATCH`、`DELETE` 方法，以及 `Authorization`、`Content-Type` 请求头．公网网站访问内网地址的请求也允许．因此其他主机上的面板只需要 `secret`，不需要其他设置．

## 请求体与响应

- 请求体是 JSON 对象，最大 2 MiB．不检查 `Content-Type`．
- `/configs`、`/config/file*` 和 `/capture/status` 遇到未知字段会报错．其他接口会忽略未知字段，请注意拼写．
- 除非接口另有说明，响应都是 JSON．`204` 没有响应体．
- 路径中的名称要做百分号编码，例如 `/proxies/My%20Group`．
- 流量单位为字节，速度单位为字节每秒．时间为 UTC，RFC 3339 格式．`created_at` 和 `updated_at` 为 Unix 秒．

## 状态码

错误只有一条简短、固定的消息．具体原因见核心的日志．`/config/file*` 例外：校验或重载失败时在 `message` 中返回脱敏后的原因．

```json
{ "message": "Bad request" }
```

| 状态码 | 含义 |
| --- | --- |
| `200` | 成功，有响应体 |
| `201` | 已新建规则 |
| `204` | 成功，没有响应体 |
| `400` | 参数、请求体或值无效，或配置未通过检查 |
| `401` | 没有密钥或密钥错误 |
| `403` | 未通过[没有密钥时](#mei-you-mi-yao-shi)的检查，或未开启 `api.manage` |
| `404` | 路径、名称或 ID 不存在 |
| `405` | 路径存在，但不支持这个方法 |
| `409` | 磁盘上的配置文件已变更，与请求的 `revision` 不一致 |
| `413` | 请求体超过 2 MiB |
| `500` | 核心未能完成操作，例如写数据库失败 |
| `501` | 当前配置下没有这个功能 |
| `504` | 测速失败或超时 |

大多数接口都可能返回 `401`、`405`、`413`、`500` 和未知路径的 `404`，其他页面不再重复．

以下情况的响应体是纯文本，不是 JSON：`413`，WebSocket 握手缺少请求头，以及 `/dns/query` 和测速接口的查询参数缺失或格式错误．

## 重建监听的操作

有些接口会重建 DNS 服务器、所有入站和控制器本身，对应页面会注明．重建时，所有代理连接和数据流都会断开，客户端需要重新连接．新的监听启动失败时，核心恢复之前的监听，并返回 `500`．

## 与 Clash 的区别

Clash 客户端可以使用版本、配置、节点、策略组、测速、规则、连接、流量、日志、内存和 DNS 查询接口．行为不同的地方在各页注明．没有 `/providers` 接口．
