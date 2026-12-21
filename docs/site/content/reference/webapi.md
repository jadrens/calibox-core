---
title: WebAPI 控制器参考
sidebar_position: 1
---

# WebAPI 控制器参考

`calibox-webapi` 是基于 `axum` 的 Clash 兼容 HTTP / WebSocket 控制器，由顶层 `api:` 配置块启用。默认监听 `127.0.0.1:19090`，主程序通过 `Arc<dyn Control>` 向控制器暴露公开快照与运维方法。

```yaml
api:
  enable: true
  listen: '127.0.0.1:19090'
  secret: '<API 密钥>'   # 非回环监听时必填
  ui: ./ui               # 可选，挂载至 /ui/
```

## 鉴权与安全边界

- **已配置非空 `api.secret`**：
  - REST 接口校验 `Authorization: Bearer <token>`（常数时间比较 `subtle::ConstantTimeEq`）。
  - WebSocket / 流接口（`/connections`、`/logs`、`/memory`、`/traffic`、`/capture/ws`）同时支持请求头 `Authorization: Bearer <token>` 和 URL 编码查询参数 `?token=<token>`；两者同时提供时优先校验请求头。
  - `/ui`、`/ui/` 与 `/ui/{*path}` 静态资源免除 REST 鉴权，仅服务 `api.ui` 规范化目录内的普通文件。
  - 鉴权失败返回 `401 Unauthorized` 与 `WWW-Authenticate: Bearer`。
- **未配置或空串 `api.secret`**：仅限受信任的本机回环场景。
  - `Host` 仅放行 `localhost`、`127.0.0.0/8` 与 `[::1]`（其余返回 `403`）。
  - 带 `Origin` 时仅放行回环来源（允许回环跨端口的 `Sec-Fetch-Site: same-site` / `cross-site`）。
  - 无 `Origin` 时仅放行省略 `Sec-Fetch-Site` 或其值为 `same-origin` / `none` 的请求。
- **CORS 与私有网络预检**：中间件允许任意 `Origin` 携带 `Authorization`、`Content-Type` 与 `GET/POST/PUT/PATCH/DELETE` 方法，并响应 `Access-Control-Allow-Private-Network: true`。
- **错误映射**：失败统一返回 `{"message":"..."}`，不包含内部路径、凭据或原始参数：

| `ControlError` | HTTP 状态码 | 响应消息 |
| --- | --- | --- |
| `Invalid` | `400 Bad Request` | `Bad request` |
| `InvalidDialer` | `400 Bad Request` | `Invalid dialer chain or unsupported transport` |
| `NotFound` | `404 Not Found` | `Not found` |
| `Timeout` | `504 Gateway Timeout` | `Timeout` |
| `Unsupported` | `501 Not Implemented` | `Not implemented` |
| `Internal` | `500 Internal Server Error` | `Internal error` |

- **字段脱敏**：控制器通过 `snapshot::configs` 与 `snapshot::proxies` 二次白名单过滤响应；`dns.ns`、`dns.core-ns`、`dns.proxy-ns`、`dns.update-ns` 仅保留协议、主机与显式端口（省略 URL 路径、查询参数与片段）。日志流仅保留白名单字段并对 `authorization`、`password`、`secret`、`token`、`private-key`、`splice-secret` 等键脱敏。
- **TLS 终止**：控制器本身仅提供 HTTP/WS，如需 HTTPS/WSS 请由前置反向代理终止 TLS 并透传 `Upgrade` 头，且避免在代理日志中记录查询串。

## REST 与 WebSocket 接口总览

除注明「免鉴权」的静态前端路由外，所有接口均按上节规则鉴权。路径中的策略组名、节点名与出站名使用 UTF-8 百分号编码（斜杠编码为 `%2F`）。

### 基础与运行时配置

| Method | Path | 鉴权 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/` | REST | 返回 Clash 问候语 `{"hello":"clash"}` |
| `GET` | `/version` | REST | 返回 `{"version":"calibox-core <pkg>","premium":false,"meta":true}` |
| `GET` | `/configs` | REST | 读取脱敏后的生效配置，含 `mode`、`log-level`、`find-process-mode`、`sniffing`、`unified-delay`、`persist-runtime-config`、`persisted-overrides-count`、`stats.*`、`tun.*`、`dns.*` |
| `PATCH` | `/configs` | REST | 原子校验并热更新 `mode`、`log-level`、`find-process-mode`、`sniffing`、`unified-delay`、`persist-runtime-config`、`stats.*`、`tun.*`、`dns.*` 任意非空组合，成功返回 `204` |
| `PUT` | `/configs` | REST | 传入 `{}`、`{"path":"<启动配置>"}` 重读磁盘，或 `{"payload":"<YAML>"}` 临时替换并热重载；响应附带 `Connection: close`，成功返回 `204` |
| `GET` | `/configs/overrides` | REST | 列出持久化开关状态与 `config.db` 中已保存的运行时覆盖项（`key`、`category`、`value`、`base_value`、`updated_at`） |
| `DELETE` | `/configs/overrides` | REST | 清空全部持久化覆盖项并热恢复启动 YAML 基线 |
| `DELETE` | `/configs/overrides/{key}` | REST | 按点分键名（如 `mode`、`tun.mtu`、`dns.ipv6`）删除单项覆盖并热恢复基线 |

### 策略组、节点与拨号链

| Method | Path | 鉴权 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/proxies` | REST | 返回 `{"proxies":{...}}`，含全部可见策略组与节点公开状态 |
| `GET` | `/proxies/{name}` | REST | 返回单个节点或可见策略组对象；不存在返回 `404` |
| `PUT` | `/proxies/{name}` | REST | 请求体 `{"name":"<成员>"}`，原子切换策略组成员；组不存在返回 `404`，成员无效返回 `400`，成功返回 `204` |
| `GET` | `/proxies/{name}/delay` | REST | 测速单节点。查询参数：`url`（必填）、`timeout`（1–60000 ms，默认 5000）、`expected`（状态码/区间）、`unified`（布尔）。保留最近 10 次 `history`（失败记 `0`） |
| `GET` | `/group` | REST | 返回 `{"proxies":[...]}`，仅列出含 `all` 数组的可见策略组 |
| `GET` | `/group/{name}/delay` | REST | 测速策略组并同步写入解析后叶节点的 `history` |
| `GET` | `/dialers` | REST | 返回全部出站的拨号选择快照 |
| `GET` | `/dialers/{name}` | REST | 返回单个出站的拨号选择快照（见下文示例） |
| `PUT` | `/dialers/{name}` | REST | 请求体 `{"name":"<拨号组或授权成员>"}`，覆盖目标出站上游；成功返回 `204`，未知出站 `404`，未授权/环路/传输不兼容返回 `400` |
| `DELETE` | `/dialers/{name}` | REST | 清除指定出站的覆盖并恢复配置默认值，成功返回 `204` |

### 规则、连接、流量与监控流

| Method | Path | 鉴权 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/rules` | REST | 返回按匹配顺序排列的 `{"rules":[...]}` |
| `GET` | `/users` | REST | 返回 `{"users":{...}}`，含全局用户公开统计、额度、`remaining` 与活跃会话数 |
| `GET` | `/stats` | REST | 多维累计流量统计（按出站、入站、应用/UID、域名聚合） |
| `DELETE` | `/stats` | REST | 清零已关闭连接的历史流量累计（不影响活跃连接当前计数），返回 `204` |
| `GET` | `/connections` | REST / WS | HTTP 返回单次连接快照；WebSocket 按 `interval`（100–60000 ms，默认 1000）持续推送 |
| `DELETE` | `/connections` | REST | 关闭当前全部活跃 TCP/UDP 会话，返回 `204` |
| `DELETE` | `/connections/{id}` | REST | 关闭指定 ID 会话，未知 ID 返回 `404`，成功返回 `204` |
| `GET` | `/traffic` | REST / WS | HTTP 以 NDJSON 每行输出 `{"up":0,"down":0}`（字节/秒）；WS 每帧一条 JSON。支持 `interval`（100–60000 ms，默认 1000） |
| `GET` | `/logs` | REST / WS | NDJSON 或 WS 实时日志流。`level` 支持 `debug`、`info`、`warning`、`error`、`silent`（省略时取运行态 `log-level`）。慢消费者丢弃时发出 `warning` 提示 |
| `GET` | `/memory` | REST / WS | 每秒输出 `{"inuse":<bytes>,"oslimit":<bytes>}`（Linux/Android 读取 `/proc/self/statm` RSS，回退 `/proc/self/status` `VmRSS`） |

### DNS 与运维操作

| Method | Path | 鉴权 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/dns/query` | REST | 调试查询内置解析器，查询参数 `name` 与可选 `type`（如 `A`、`AAAA`） |
| `POST` | `/cache/dns/flush` | REST | 清空普通解析缓存与上游引导缓存，保留 Fake-IP 租约，返回 `204` |
| `POST` | `/cache/fakeip/flush` | REST | 清空 Fake-IP 地址池租约，返回 `204` |
| `POST` | `/restart` | REST | 进程内重读启动文件并重建服务（失败回滚）；响应附带 `Connection: close`，成功返回 `204` |
| `POST` | `/network/changed` | REST | 通知引擎宿主机网络变更（刷新 DNS / 探测 / 状态），响应附带 `Connection: close`，返回 `204` |
| `POST` | `/upgrade` | REST | 从 `config.updates.core` 拉取并替换可执行文件（Android `VpnService` 模式或未配置返回 `501`）；附带 `Connection: close` |
| `POST` | `/upgrade/geo` | REST | 成对拉取并替换 `geoip` / `geosite` 并热重载路由表；未配置返回 `501`；附带 `Connection: close` |
| `POST` | `/upgrade/ui` | REST | 下载 UI ZIP 并解包替换 `api.ui`（未配置时回落 `data-dir/ui`）；未配置返回 `501`；附带 `Connection: close` |

### 动态路由、MITM 与抓包接口

| Method | Path | 鉴权 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/route/slots` | REST | 列出可用的动态路由插桩槽位（`default`、YAML `SLOT,<name>`、`bottom`） |
| `GET` | `/route/rules` | REST | 列出 `route.db` 中的动态路由规则与槽位视图 |
| `POST` | `/route/rules` | REST | 新增动态路由规则并原子热更新，返回 `201` |
| `PATCH` | `/route/rules/{id}` | REST | 修改指定动态路由规则并原子热更新 |
| `DELETE` | `/route/rules/{id}` | REST | 删除指定动态路由规则并原子热更新，返回 `204` |
| `GET` | `/mitm/ca.crt` | REST | 下载本地 MITM Root CA PEM（`application/x-x509-ca-cert`、`nosniff`、`no-store`） |
| `GET` | `/mitm/ca` | REST | 查看当前 MITM Root CA 元信息 |
| `POST` | `/mitm/ca/regenerate` | REST | 在 `cert.db` 中轮换生成新的 MITM Root CA |
| `GET` | `/mitm/hosts` | REST | 读取动态与静态合并后的 MITM 域名视图 |
| `PUT` | `/mitm/hosts` | REST | 整体替换动态 MITM 域名列表并热更新 |
| `GET` | `/mitm/rules` | REST | 列出 `mitm.db` 中的动态重写规则 |
| `POST` | `/mitm/rules` | REST | 新增动态重写规则并热更新，返回 `201` |
| `PATCH` | `/mitm/rules/{id}` | REST | 修改动态重写规则并热更新 |
| `DELETE` | `/mitm/rules/{id}` | REST | 删除动态重写规则并热更新，返回 `204` |
| `GET` | `/capture/status` | REST | 查询抓包与 MITM 动态开关状态 |
| `PATCH` | `/capture/status` | REST | 动态切换 `capture_enabled` / `mitm_enabled` |
| `GET` | `/capture/requests` | REST | 分页检索抓包摘要，支持 `q`、`search`、`protocol`、`host`、`method`、`status`、`mitm`、`rewritten`、`before_id`、`limit` |
| `DELETE` | `/capture/requests` | REST | 清空抓包历史，返回 `204` |
| `GET` | `/capture/requests/{id}` | REST | 获取单条抓包完整详情 |
| `GET` | `/capture/requests/{id}/frames` | REST | 分页获取单条会话的帧列表（`offset`、`limit`） |
| `GET` | `/capture/ws` | REST / WS | 实时推送抓包事件，可选 `?exchange_id=<id>` 过滤；帧上限 64 KiB，滞后时发送 `{"type":"lagged","skipped":N}` |

### 静态控制面板服务（`/ui`）

| Method | Path | 鉴权 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/ui` | 免鉴权 | 永久重定向到 `/ui/` |
| `GET` | `/ui/` | 免鉴权 | 返回 `api.ui/index.html` |
| `GET` | `/ui/{*path}` | 免鉴权 | 提供静态资源（单文件上限 32 MiB）；无扩展名且不以 `/` 结尾的路径自动回退 `index.html`（SPA 路由）。拦截 `\0`、`\`、`..` 及指向根目录外的符号链接 |

## `/dialers/{name}` 响应与语义

`GET /dialers/edge` 在将出站 `edge` 固定到拨号组成员 `b` 后的典型响应：

```json
{
  "name": "edge",
  "default": "pool",
  "override": "b",
  "selected": "b",
  "now": "b",
  "groups": [
    {
      "name": "pool",
      "all": ["a", "b"],
      "now": "a"
    }
  ]
}
```

- `default`：YAML 中的 `dialer-proxy` 默认值，省略时为 `DIRECT`。
- `override`：当前通过 `PUT /dialers/{name}` 设置的覆盖值，未覆盖时为 `null`。
- `selected`：生效的覆盖或默认名称；`now`：解析组后的实际下一跳出站。
- `groups`：按该出站的 `allowed-dialer-group` 授权列出的候选拨号组及其成员。
- `PUT /dialers/{name}` 传成员名仅固定目标出站，传组名恢复跟随组；`DELETE /dialers/{name}` 恢复配置默认值。
- 切换与运行实例替换共用写锁，先完成授权、无环与传输兼容性校验并构建链路，再发布快照。仅影响新建 TCP 连接与 UDP 会话，存量会话保持原链路。

## SQLite 持久化文件（`data-dir`）

所有运行期持久化状态均存储在 `config.data-dir` 下（使用 `rusqlite` `bundled` SQLite）：

| 文件 | 用途 | 写入时机 / 开关 |
| --- | --- | --- |
| `select.db` | 策略组选择（`PUT /proxies/{name}`）与拨号覆盖（`PUT/DELETE /dialers/{name}`）；WAL 模式，首次启动自动迁移旧 `selections.json` | 默认开启；文件损坏或不可写时降级为内存默认选择 |
| `config.db` | `PATCH /configs` 的运行时覆盖项（可通过 `/configs/overrides` 查看/清理） | `config.enable-persist-runtime-config: true` |
| `history.db` | 节点与策略组测速历史（默认仅内存保留最近 10 次） | `config.enable-save-test-history: true` |
| `stat.db` | 多维累计流量统计快照（出站、入站、应用/UID、域名） | 默认开启；不可用时退回内存统计 |
| `fakeip.db` | 进程重启间的 Fake-IP 快照（另可由 `dns.cache.database` 指定租约库路径） | 启用内置 DNS 且配置 `data-dir` 时自动使用 |
| `route.db` | 动态路由规则与槽位配置（`/route/rules`） | 存在即参与合并校验；已存在且损坏时启动报错 |
| `mitm.db` | 动态 MITM 域名与重写规则（`/mitm/hosts`、`/mitm/rules`） | 启用 MITM 时使用；不可用时禁用动态规则 |
| `cert.db` | 自动生成的 10 年期 ECDSA P-256 MITM Root CA 与私钥（轮换历史） | 未显式指定 `mitm.ca-cert`/`mitm.ca-key` 时使用 |
| `capture.db` | 抓包请求摘要、正文与帧记录（异步写线程） | 启用抓包时持久化；写入滞后时计入丢弃告警 |

## 常用调试命令

```sh
# 读取版本与运行态配置
curl -fsS -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/version
curl -fsS -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/configs

# 切换策略组与拨号覆盖
curl -fsS -X PUT -H "Authorization: Bearer $CALIBOX_SECRET" \
  -H 'Content-Type: application/json' -d '{"name":"DIRECT"}' \
  http://127.0.0.1:19090/proxies/default
curl -fsS -X PUT -H "Authorization: Bearer $CALIBOX_SECRET" \
  -H 'Content-Type: application/json' -d '{"name":"b"}' \
  http://127.0.0.1:19090/dialers/edge
curl -fsS -X DELETE -H "Authorization: Bearer $CALIBOX_SECRET" \
  http://127.0.0.1:19090/dialers/edge

# 实时流量、日志与 DNS 调试
curl -N -H "Authorization: Bearer $CALIBOX_SECRET" "http://127.0.0.1:19090/traffic?interval=1000"
curl -N -H "Authorization: Bearer $CALIBOX_SECRET" "http://127.0.0.1:19090/logs?level=info"
curl -fsS -H "Authorization: Bearer $CALIBOX_SECRET" "http://127.0.0.1:19090/dns/query?name=example.org&type=A"
curl -fsS -X POST -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/cache/fakeip/flush
```

相关配置见 [基础与全局配置](../config/general.md) 与 [本地 MITM 与抓包](../config/mitm.md)。
