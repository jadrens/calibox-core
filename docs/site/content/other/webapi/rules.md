---
title: 路由规则接口
sidebar_label: 路由规则
sidebar_position: 3.07
description: 查看生效的规则，在运行时管理动态规则．
tag: API
---

# 路由规则接口

静态规则来自 YAML 文件的 [`route`](/docs/config/route/)．动态规则通过接口添加，插入到指定的槽位，并保存在 `route.db` 中．设置 [`persist.route: false`](/docs/config/config/#config-persist) 时，只保留到核心退出．Clash API 没有 `/route` 接口．

## `GET /rules`

按匹配顺序返回生效的规则．包括生效的动态规则，不含 `SLOT` 行．

```json
{
  "rules": [
    { "type": "DOMAIN", "payload": "a.example.com", "proxy": "DIRECT" },
    { "type": "DOMAIN-SUFFIX", "payload": "example.org", "proxy": "default" },
    { "type": "MATCH", "payload": "", "proxy": "DIRECT" }
  ]
}
```

`type` 是规则类型，`payload` 是匹配的值，`MATCH` 的为空．`proxy` 是规则的目标，`SUB-RULE` 的为文件名．

## `GET /route/slots`

按顺序返回槽位的名称．

```json
{ "slots": ["default", "work", "bottom"] }
```

槽位用 `route` 中的 `SLOT,<name>` 行声明．有两个槽位始终存在：`default` 在第一条规则之前，`bottom` 在最后一条 `MATCH` 之前，没有 `MATCH` 时在末尾．也可以声明在其他位置．

## `GET /route/rules`

返回所有动态规则，先按 `priority`、再按 `id` 排序．

```json
{
  "slots": ["default", "bottom"],
  "rules": [
    {
      "id": 4,
      "rule": "DOMAIN,video.example.com,DIRECT",
      "enabled": true,
      "priority": 100,
      "slot": "work",
      "note": null,
      "created_at": 1798011029,
      "updated_at": 1798011029
    }
  ],
  "inactive": [
    { "id": 4, "reason": "slot \"work\" is not declared in the static rules" }
  ]
}
```

| 字段 | 说明 |
| --- | --- |
| `slots` | 与 `GET /route/slots` 相同 |
| `created_at`、`updated_at` | Unix 秒 |
| `inactive` | 已启用但目前不能使用的规则和原因，例如槽位不存在，或 `unknown target edge`（目标不存在）．原因消除后会生效 |

其他字段见 [`POST /route/rules`](#post-route-rules)．

## `POST /route/rules`

添加规则．

```sh
curl -X POST -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"rule":"DOMAIN-SUFFIX,video.example.com,default","slot":"work","priority":10,"note":"Video"}' \
  http://127.0.0.1:19090/route/rules
```

| 请求体字段 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `rule` | string | 必填 | 一行规则，[语法与 `route` 相同](/docs/config/route/)，需包含目标．不能是 `SLOT` |
| `enabled` | boolean | `true` | 是否使用这条规则 |
| `priority` | integer | `100` | 槽位内的顺序，小的在前 |
| `slot` | string | `default` | 插入的槽位 |
| `note` | string | `null` | 备注 |

```json
{
  "id": 1,
  "rule": "DOMAIN-SUFFIX,video.example.com,default",
  "enabled": true,
  "priority": 10,
  "slot": "work",
  "note": "Video",
  "created_at": 1798010950,
  "updated_at": 1798010950
}
```

| 状态码 | 含义 |
| --- | --- |
| `201` | 已添加．响应体为新规则 |
| `400` | 规则无效，或目标、槽位不存在，或规则需要的数据在 [`perf.route`](/docs/config/perf/#perf-route) 中设为 `off` |
| `501` | 启动时无法创建 `route.db` |

规则立即用于新连接，已有连接的路由不变．没有 `route.db` 时，`PATCH` 和 `DELETE` 也返回 `501`，`GET` 返回空列表．

## `PATCH /route/rules/{id}`

修改规则．只需发送上表中要改的字段．`note` 为空字符串时删除备注．值为 `null` 的字段不变．

修改时会重新检查整条规则．如果规则的目标已不存在，只修改 `enabled` 会返回 `400`，需要发送新的 `rule` 或删除该规则．

| 状态码 | 含义 |
| --- | --- |
| `200` | 已修改．响应体为该规则 |
| `400` | 值或 ID 无效 |
| `404` | ID 不存在 |

## `DELETE /route/rules/{id}`

删除规则．返回 `204`，ID 不存在时返回 `404`，ID 不是数字时返回 `400`．
