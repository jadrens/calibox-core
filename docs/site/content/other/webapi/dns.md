---
title: DNS 与缓存接口
sidebar_label: DNS 与缓存
sidebar_position: 3.06
description: 查询内置 DNS，清空缓存．
tag: API
---

# DNS 与缓存接口

## `GET /dns/query`

用内置 DNS 解析域名，以 JSON 返回结果．

```sh
curl -H "Authorization: Bearer $CALIBOX_SECRET" 'http://127.0.0.1:19090/dns/query?name=www.example.com&type=A'
```

| 查询参数 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `name` | string | 必填 | 域名 |
| `type` | string | `A` | 记录类型，名称或数字，如 `AAAA` 或 `28` |

```json
{
  "Status": 0,
  "TC": false,
  "RD": true,
  "RA": true,
  "AD": false,
  "CD": false,
  "Question": [{ "name": "www.example.com.", "type": 1 }],
  "Answer": [{ "name": "www.example.com.", "type": 1, "TTL": 60, "data": "198.19.40.119" }]
}
```

| 字段 | 说明 |
| --- | --- |
| `Status` | DNS 响应码：`0` 为成功，`2` 为解析失败，`3` 为域名不存在 |
| `TC`、`RD`、`RA`、`AD`、`CD` | DNS 报文的标志 |
| `Question` | 查询内容，`type` 为数字 |
| `Answer`、`Authority`、`Additional` | 记录，字段相同：名称、数字类型、`TTL`（秒）和内容．为空的部分不返回 |

`fake-ip` 模式下返回 Fake-IP，如示例所示．`dns.enable: false` 时返回通过 `ns` 解析的真实地址．

| 状态码 | 含义 |
| --- | --- |
| `200` | 任何 DNS 结果，包括解析失败：`ns` 中没有服务器应答时，`Status` 为 `2` |
| `400` | 缺少 `name`，或域名、类型无效 |

## `POST /cache/dns/flush`

清空 DNS 应答缓存．Fake-IP 地址继续有效．返回 `204`．

## `POST /cache/fakeip/flush`

清除域名与 Fake-IP 的对应关系，以及真实地址与域名的对应关系．仍持有旧 Fake-IP 的应用需要重新解析．释放的地址在到期前不会分配给其他域名．

```sh
curl -X POST -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/cache/fakeip/flush
```

| 状态码 | 含义 |
| --- | --- |
| `204` | 已清空 |
| `501` | DNS 未启用 |
