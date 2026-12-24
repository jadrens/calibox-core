---
title: MITM 接口
sidebar_label: MITM
sidebar_position: 3.08
description: CA 证书、解密的主机和动态重写规则．
tag: API
---

# MITM 接口

管理 HTTPS 解密和重写，原理见 [`mitm`](/docs/config/mitm/)．用 [`PATCH /capture/status`](/docs/other/webapi/capture/#patch-capture-status) 开关．Clash API 没有这些接口．

在这里设置的主机和规则保存在 `mitm.db` 中．设置 [`mitm.persist: false`](/docs/config/mitm/) 时，只保留到核心退出．

## `GET /mitm/ca.crt`

下载 PEM 格式的 CA 证书，类型为 `application/x-x509-ca-cert`．还没有 CA 时会创建一个．不会返回私钥．

```sh
curl -H "Authorization: Bearer $CALIBOX_SECRET" -o calibox-mitm-ca.crt http://127.0.0.1:19090/mitm/ca.crt
```

需要解密哪些设备的流量，就在那些设备上安装这个证书．

## `GET /mitm/ca`

返回 CA 的信息．不会创建 CA．

```json
{
  "source": "cert.db",
  "common_name": "Calibox Local MITM CA",
  "fingerprint": "<sha256-hex>",
  "not_before": "2026-12-22T07:29:10.595671016Z",
  "not_after": "2036-12-20T07:29:10.595671016Z",
  "ready": true
}
```

| 字段 | 说明 |
| --- | --- |
| `source` | `cert.db` 为自动生成的 CA，`file` 为配置中的 `ca-cert` 和 `ca-key` |
| `ready` | 是否已有 CA．没有时 `fingerprint` 和日期为 `null` |
| `common_name` | CA 的名称 |
| `fingerprint` | 证书的 SHA-256 |
| `not_before`、`not_after` | 证书的有效期 |

## `POST /mitm/ca/regenerate`

创建新的 CA，保存到 `cert.db`．请求体为空，响应与 `GET /mitm/ca` 相同．

设备需要重新安装并信任新证书．CA 来自文件，或无法写入 `cert.db` 时，返回 `400`．

## `GET /mitm/hosts`

返回解密哪些主机．

```json
{
  "hosts": ["*.debug.example.org"],
  "excluded_hosts": ["pin.debug.example.org"],
  "static_hosts": ["api.example.com"],
  "static_excluded_hosts": []
}
```

| 字段 | 说明 |
| --- | --- |
| `hosts`、`excluded_hosts` | 通过接口设置的列表 |
| `static_hosts`、`static_excluded_hosts` | 配置中的列表，在这里只读．`static_hosts` 包括模块文件中声明的主机 |

## `PUT /mitm/hosts`

替换通过接口设置的两个列表．

```sh
curl -X PUT -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"hosts":["*.debug.example.org"],"excluded_hosts":["pin.debug.example.org"]}' \
  http://127.0.0.1:19090/mitm/hosts
```

| 请求体字段 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `hosts` | list of strings | `[]` | 要解密的主机，`*` 为通配符 |
| `excluded_hosts` | list of strings | `[]` | 始终不解密的主机 |

> 警告：没有发送的列表会被清空．请始终发送两个列表．

返回 `200` 和 `GET /mitm/hosts` 的内容，模式无效时返回 `400`．

## `GET /mitm/rules`

返回通过接口添加的重写规则．不含配置中的规则．

```json
{
  "rules": [
    {
      "id": 1,
      "name": "debug-header",
      "rule": null,
      "kind": "request-header",
      "pattern": "^https?://api\\.example\\.org",
      "action": "add",
      "target": "X-Debug",
      "value": "1",
      "enabled": true,
      "priority": 0,
      "note": null,
      "created_at": 1798010950,
      "updated_at": 1798010950
    },
    {
      "id": 2,
      "name": "dynamic-rule-1798010950",
      "rule": "^https?://ads\\.example\\.com/.* - reject-dict",
      "kind": null,
      "pattern": null,
      "action": null,
      "target": null,
      "value": null,
      "enabled": true,
      "priority": 5,
      "note": "Ads",
      "created_at": 1798010950,
      "updated_at": 1798010950
    }
  ]
}
```

## `POST /mitm/rules`

添加重写规则．发送 `rule`，或者发送 `kind`、`pattern` 和 `action`．

```sh
curl -X POST -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"rule":"^https?://ads\\.example\\.com/.* - reject-dict","priority":5,"note":"Ads"}' \
  http://127.0.0.1:19090/mitm/rules
```

| 请求体字段 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `rule` | string | | 一行规则，语法与 [`rewrite-rules`](/docs/config/mitm/) 相同 |
| `kind` | string | | `url`、`request-header`、`response-header`、`request-body` 或 `response-body` |
| `pattern`、`action`、`target`、`value` | string | | 与 [`mitm.rewrites`](/docs/config/mitm/#mitm-rewrites) 相同 |
| `name` | string | `dynamic-rule-<time>` | 名称，显示在抓包记录的 `matched_rules` 中 |
| `enabled` | boolean | `true` | 是否使用这条规则 |
| `priority` | integer | `0` | 顺序，小的在前 |
| `note` | string | `null` | 备注 |

返回 `201` 和新规则，规则无效时返回 `400`．

```json
{
  "id": 2,
  "name": "dynamic-rule-1798010950",
  "rule": "^https?://ads\\.example\\.com/.* - reject-dict",
  "kind": null,
  "pattern": null,
  "action": null,
  "target": null,
  "value": null,
  "enabled": true,
  "priority": 5,
  "note": "Ads",
  "created_at": 1798010950,
  "updated_at": 1798010950
}
```

规则立即生效，但只在 MITM 开启时使用，对普通 HTTP 请求也是如此．

## `PATCH /mitm/rules/{id}`

修改规则．只需发送要改的字段．值为 `null` 的字段不变．`rule` 为空字符串时删除该行，以便改用 `kind`、`pattern` 和 `action`．

| 状态码 | 含义 |
| --- | --- |
| `200` | 已修改．响应体为该规则 |
| `400` | 值或 ID 无效 |
| `404` | ID 不存在 |

## `DELETE /mitm/rules/{id}`

删除规则．返回 `204`，ID 不存在时返回 `404`，ID 不是数字时返回 `400`．
