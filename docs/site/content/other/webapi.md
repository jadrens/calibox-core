---
title: WebAPI
sidebar_position: 3
---

# WebAPI

WebAPI 通过 HTTP 和 WebSocket 控制运行中的核心．它可以配合 Clash API 的客户端使用，并增加了自己的接口．在 [`api`](/docs/config/api/) 中开启：

```yaml
api:
  enable: true
  listen: '127.0.0.1:19090'
  secret: '<api-secret>'
```

```sh
export CALIBOX_SECRET='<api-secret>'
curl -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/version
curl -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/proxies
curl -X PUT -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"name":"DIRECT"}' http://127.0.0.1:19090/proxies/default
```

这些命令依次查看版本，列出节点和策略组，把策略组 `default` 切换到 `DIRECT`．

## 接口

| 页面 | 内容 |
| --- | --- |
| [请求与鉴权](/docs/other/webapi/requests/) | 基础地址、密钥、请求体、状态码 |
| [配置](/docs/other/webapi/configs/) | `/configs`、已保存的修改、允许局域网 |
| [配置文件](/docs/other/webapi/config-file/) | `/config/file`、校验、备份与热重载 |
| [节点与策略组](/docs/other/webapi/proxies/) | `/proxies`、`/group`、`/dialers`、测速 |
| [连接与统计](/docs/other/webapi/connections/) | `/connections`、`/stats`、`/users` |
| [数据流](/docs/other/webapi/streams/) | `/traffic`、`/logs`、`/memory` |
| [DNS 与缓存](/docs/other/webapi/dns/) | `/dns/query`、`/cache` |
| [路由规则](/docs/other/webapi/rules/) | `/rules`、`/route` |
| [MITM](/docs/other/webapi/mitm/) | `/mitm` |
| [抓包](/docs/other/webapi/capture/) | `/capture` |
| [系统与更新](/docs/other/webapi/system/) | `/version`、`/warnings`、`/restart`、`/network/changed`、`/upgrade`、`/ui` |

## 数据文件

通过接口设置的数据保存在 SQLite 文件中，见[数据文件](/docs/config/config/#shu-ju-wen-jian)．
