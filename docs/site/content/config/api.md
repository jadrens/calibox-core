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

提供兼容 Clash 的 REST / WebSocket 控制接口，并托管静态面板．完整端点清单见 [WebAPI](/docs/other/webapi/)．

**`enable`**: `boolean`

是否启用 HTTP / WebSocket 控制器．默认为 `false`．

**`listen`**: `IP:port`

控制器的监听地址．默认为 `127.0.0.1:19090`．监听非回环地址时必须设置非空的 `secret`．

**`secret`**: `string`

Bearer 认证密钥．监听非回环地址时必填，其余情况可选．WebSocket 流接口也可以用 `?token=` 传递密钥．

**`ui`**: `string`

静态面板的目录，挂载在 `/ui/` 下，访问时无需认证．可选．相对路径以 YAML 文件所在目录为基准．

**`redact-logs`**: `boolean`

是否在日志流和日志输出中隐去口令、私钥等敏感字段．默认为 `true`．
