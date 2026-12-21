---
title: WebAPI
sidebar_position: 2
---

# WebAPI

```yaml
api:
  enable: true
  listen: '127.0.0.1:19090'
  secret: '<API 密钥>'   # 非回环监听时必填
  ui: ./ui               # 可选，挂载至 /ui/
  redact-logs: true
```

`calibox-webapi` 提供基于 `axum` 的 Clash 兼容 HTTP / WebSocket 控制器。

**`enable`**: `bool`

默认 `false`。启停 HTTP / WS 控制器。

**`listen`**: `SocketAddr`

默认 `127.0.0.1:19090`。监听非回环地址时 `secret` 必填。

**`secret`**: `string`

可选（非回环必填）。Bearer 令牌（WS 另支持 `?token=`）。

**`ui`**: `string`

可选。静态面板目录，挂载至 `/ui/`（免鉴权）。

**`redact-logs`**: `bool`

默认 `true`。日志脱敏口令、私钥等凭据。

## 鉴权与错误码

- 配置非空 `secret`：REST 校验 `Authorization: Bearer <token>`（常数时间比较）；WS 同时支持 `?token=<token>`。`/ui/*` 静态资源免鉴权。
- 空 `secret`：仅限回环使用，检查 `Host`、`Origin` 与 `Sec-Fetch-Site`。
- 响应脱敏：上游 DNS URL 仅保留协议、主机与显式端口；日志过滤口令与私钥字段。
- 错误返回 `{"message":"..."}`：`Invalid` / `InvalidDialer` → `400`，`NotFound` → `404`，`Timeout` → `504`，`Unsupported` → `501`，`Internal` → `500`。

## 接口表

### 基础与配置

| Method | Path | 说明 |
| --- | --- | --- |
| `GET` | `/` | `{"hello":"clash"}` |
| `GET` | `/version` | `{"version":"calibox-core <pkg>","premium":false,"meta":true}` |
| `GET` | `/warnings` | 权限降级结构化告警列表（`warnings`）与探测能力（`capabilities`） |
| `GET` / `PATCH` / `PUT` | `/configs` | 读取脱敏配置（含 `on-unprivileged`、`warnings-count`）/ 原子热改运行时项 / 重载 YAML |
| `GET` / `DELETE` | `/configs/overrides` | 查看或清空 `config.db` 覆盖项（单项：`DELETE /configs/overrides/{key}`） |

### 策略组、节点与拨号链

| Method | Path | 说明 |
| --- | --- | --- |
| `GET` | `/proxies`、`/proxies/{name}` | 可见策略组与节点状态 |
| `PUT` | `/proxies/{name}` | `{"name":"<成员>"}` 切换选择组（返回 `204`） |
| `GET` | `/proxies/{name}/delay` | 测速（`url` 必填，`timeout` 默认 `5000`，`expected`，`unified`） |
| `GET` | `/group`、`/group/{name}/delay` | 策略组列表与测速 |
| `GET` | `/dialers`、`/dialers/{name}` | 拨号覆盖快照（`default`、`override`、`selected`、`now`、`groups`） |
| `PUT` / `DELETE` | `/dialers/{name}` | 覆盖或清除前置拨号节点（受 `allowed-dialer-group` 限制） |

### 规则、连接与监控流

| Method | Path | 说明 |
| --- | --- | --- |
| `GET` | `/rules` | 有序路由规则快照 |
| `GET` | `/users` | 全局用户统计与剩余配额 |
| `GET` / `DELETE` | `/stats` | 多维累计流量统计 / 清零历史 |
| `GET` / `DELETE` | `/connections`、`DELETE /connections/{id}` | REST 快照或 WS 推送 / 关闭连接 |
| `GET` | `/traffic`、`/logs`、`/memory` | NDJSON 或 WS 实时流（`interval` `100–60000 ms`） |

### DNS、运维、动态路由与抓包

| Method | Path | 说明 |
| --- | --- | --- |
| `GET` | `/dns/query` | 查询内置 DNS（`name`、`type`） |
| `POST` | `/cache/dns/flush` / `/cache/fakeip/flush` | 清普通缓存 / 清 Fake-IP 租约（旧 IP 隔离至到期） |
| `POST` | `/restart` / `/network/changed` | 进程内重启 / 通知网络变更 |
| `POST` | `/upgrade`、`/upgrade/geo`、`/upgrade/ui` | 在线更新（未配置源返回 `501`） |
| `GET` | `/route/slots` | 动态规则槽位 |
| `GET`/`POST`/`PATCH`/`DELETE` | `/route/rules`、`/{id}` | 动态路由规则（`route.db`） |
| `GET` / `POST` | `/mitm/ca.crt`、`/mitm/ca`、`/mitm/ca/regenerate` | MITM 根证书下载、信息与轮换 |
| `GET` / `PUT` | `/mitm/hosts` | 动态 MITM 主机列表 |
| `GET`/`POST`/`PATCH`/`DELETE` | `/mitm/rules`、`/{id}` | 动态重写规则（`mitm.db`） |
| `GET` / `PATCH` | `/capture/status` | 抓包与 MITM 动态开关 |
| `GET`/`DELETE` | `/capture/requests`、`/{id}`、`/{id}/frames` | 抓包记录检索与清空 |
| `GET` | `/capture/ws` | WS 实时抓包推送（可选 `?exchange_id=`） |
| `GET` | `/ui`、`/ui/`、`/ui/{*path}` | 免鉴权静态控制面板（SPA 回退，单文件上限 `32 MiB`） |

## SQLite 持久化文件（`data-dir`）

| 文件 | 用途 |
| --- | --- |
| `select.db` | 策略组选择与 `/dialers` 覆盖（WAL） |
| `config.db` | `PATCH /configs` 覆盖项（需 `enable-persist-runtime-config: true`） |
| `history.db` | 测速历史（需 `enable-save-test-history: true`） |
| `stat.db` | 累计流量统计 |
| `fakeip.db` | 进程间 Fake-IP 快照（另可配 `dns.cache.database`） |
| `route.db` | 动态路由规则 |
| `mitm.db` / `cert.db` / `capture.db` | 动态 MITM 规则 / 根 CA / 抓包记录 |

## 常用命令

```sh
curl -fsS -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/version
curl -fsS -X PUT -H "Authorization: Bearer $CALIBOX_SECRET" \
  -H 'Content-Type: application/json' -d '{"name":"DIRECT"}' \
  http://127.0.0.1:19090/proxies/default
curl -N -H "Authorization: Bearer $CALIBOX_SECRET" "http://127.0.0.1:19090/traffic?interval=1000"
curl -fsS -X POST -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/cache/fakeip/flush
```
