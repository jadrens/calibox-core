---
title: WebAPI
sidebar_position: 3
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

`calibox-webapi` 是兼容 Clash 的 HTTP / WebSocket 控制器，使用 `axum` 编写．

**`enable`**: `boolean`

是否启用 HTTP / WS 控制器．默认为 `false`．

**`listen`**: `IP:port`

控制器的监听地址．默认为 `127.0.0.1:19090`．监听非回环地址时必须设置 `secret`．

**`secret`**: `string`

访问控制器所需的 Bearer 令牌．WS 连接也可以通过 `?token=` 传递．监听回环地址时可选，监听非回环地址时必填．

**`ui`**: `string`

静态面板所在的目录，挂载至 `/ui/`，访问时无需鉴权．可选．

**`redact-logs`**: `boolean`

是否在日志中隐去口令、私钥等凭据．默认为 `true`．

## 鉴权与错误码

- `secret` 非空时，REST 请求校验 `Authorization: Bearer <token>`，比较耗时为常数．WS 还支持 `?token=<token>`．`/ui/*` 静态资源无需鉴权．
- `secret` 为空时，控制器仅限回环地址使用，并检查 `Host`、`Origin` 与 `Sec-Fetch-Site`．
- 响应中的上游 DNS URL 仅保留协议、主机与显式端口．日志会过滤口令与私钥字段．
- 出错时返回 `{"message":"..."}`．`Invalid` 与 `InvalidDialer` 对应 `400`，`NotFound` 对应 `404`，`Timeout` 对应 `504`，`Unsupported` 对应 `501`，`Internal` 对应 `500`．

## 接口表

### 基础与配置

| Method | Path | 说明 |
| --- | --- | --- |
| `GET` | `/` | `{"hello":"clash"}` |
| `GET` | `/version` | `{"version":"calibox-core <pkg>","premium":false,"meta":true}` |
| `GET` | `/warnings` | 权限降级告警列表（`warnings`）与探测到的能力（`capabilities`） |
| `GET` / `PATCH` / `PUT` | `/configs` | 读取脱敏配置（含 `on-unprivileged`、`warnings-count`）/ 原子修改运行时项 / 重载 YAML |
| `GET` / `DELETE` | `/configs/overrides` | 查看或清空 `config.db` 覆盖项（单项：`DELETE /configs/overrides/{key}`） |

`PATCH /configs` 的 `allow-lan`（`bool`）把 `http`、`https`、`socks5`、`mixed` 入站在回环地址和所有网卡之间切换，端口不变．已绑定具体局域网地址的入站在开启时不变．`tproxy` 和 VLESS 等服务端入站不受影响．切换会重建监听并断开现有连接．没有这类入站时，`GET /configs` 不返回 `allow-lan`．

开启后，能访问本机端口的设备都可以使用代理．公网机器应先给入站设置 `users`，或用防火墙限制来源．

### 策略组、节点与拨号链

| Method | Path | 说明 |
| --- | --- | --- |
| `GET` | `/proxies`、`/proxies/{name}` | 可见策略组与节点状态 |
| `PUT` | `/proxies/{name}` | `{"name":"<成员>"}` 切换选择组（返回 `204`） |
| `GET` | `/proxies/{name}/delay` | 测速（`url` 必填，`timeout` 默认为 `5000`，另有 `expected`、`unified`） |
| `GET` | `/group`、`/group/{name}/delay` | 策略组列表与测速 |
| `GET` | `/dialers`、`/dialers/{name}` | 拨号覆盖快照（`default`、`override`、`selected`、`now`、`groups`） |
| `PUT` / `DELETE` | `/dialers/{name}` | 覆盖或清除前置拨号节点（受 `allowed-dialer-group` 限制） |

### 规则、连接与监控流

| Method | Path | 说明 |
| --- | --- | --- |
| `GET` | `/rules` | 有序路由规则快照 |
| `GET` | `/users` | 全局用户统计与剩余配额 |
| `GET` / `DELETE` | `/stats` | 多维累计流量统计 / 清空历史 |
| `GET` / `DELETE` | `/connections`、`DELETE /connections/{id}` | REST 快照或 WS 推送 / 关闭连接 |
| `GET` | `/traffic`、`/logs`、`/memory` | NDJSON 或 WS 实时流（`interval` `100–60000 ms`） |

### DNS、运维、动态路由与抓包

| Method | Path | 说明 |
| --- | --- | --- |
| `GET` | `/dns/query` | 查询内置 DNS（`name`、`type`） |
| `POST` | `/cache/dns/flush` / `/cache/fakeip/flush` | 清空普通缓存 / 清空 Fake-IP 租约（旧 IP 隔离至到期） |
| `POST` | `/restart` / `/network/changed` | 进程内重启 / 通知网络变更 |
| `POST` | `/upgrade`、`/upgrade/geo`、`/upgrade/ui` | 在线更新（未配置更新源时返回 `501`） |
| `GET` | `/route/slots` | 动态规则槽位 |
| `GET`/`POST`/`PATCH`/`DELETE` | `/route/rules`、`/{id}` | 动态路由规则（`route.db`） |
| `GET` / `POST` | `/mitm/ca.crt`、`/mitm/ca`、`/mitm/ca/regenerate` | MITM 根证书下载、信息与轮换 |
| `GET` / `PUT` | `/mitm/hosts` | 动态 MITM 主机列表 |
| `GET`/`POST`/`PATCH`/`DELETE` | `/mitm/rules`、`/{id}` | 动态重写规则（`mitm.db`） |
| `GET` / `PATCH` | `/capture/status` | 抓包与 MITM 动态开关 |
| `GET`/`DELETE` | `/capture/requests`、`/{id}`、`/{id}/frames` | 抓包记录检索与清空 |
| `GET` | `/capture/ws` | WS 实时抓包推送（可选 `?exchange_id=`） |
| `GET` | `/ui`、`/ui/`、`/ui/{*path}` | 静态控制面板，无需鉴权（SPA 回退，单文件上限 `32 MiB`） |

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
