---
title: api / 控制接口
sidebar_position: 6
---

# api / 控制接口

```yaml
api:
  enable: true
  listen: '127.0.0.1:19090'
  secret: '<api-secret>'
  ui: ./ui-web
  redact-logs: true
```

Clash 兼容 REST / WebSocket 控制接口与静态面板服务。完整端点清单见 [WebAPI](/docs/other/webapi/)。

**`enable`**: `bool`

默认 `false`。是否启用 HTTP / WebSocket 控制器。

**`listen`**: `SocketAddr`

默认 `127.0.0.1:19090`。监听非回环地址时必须设置非空 `secret`。

**`secret`**: `string`

可选（非回环监听必填）。Bearer 认证密钥（WS 流接口另支持 `?token=`）。

**`ui`**: `string`

可选。静态面板目录路径，挂载于 `/ui/`（免鉴权，相对 YAML 目录解析）。

**`redact-logs`**: `bool`

默认 `true`。是否在日志流与输出中脱敏口令、私钥等敏感字段。
