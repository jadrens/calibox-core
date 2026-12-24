---
title: api / 控制接口
sidebar_position: 6
---

# api / 控制接口

```yaml
api:
  enable: true                 # 启用 API．默认：false
  # listen: '127.0.0.1:19090'  # 监听地址．默认：127.0.0.1:19090
  secret: '<api-secret>'       # 请求的密钥．仅监听回环地址时可省略．默认：无
  # ui: ./ui-web               # Web 面板的目录．默认：<data-dir>/ui
  # redact-logs: true          # 在日志流中隐去密码和密钥．默认：true
```

兼容 Clash 的 REST 和 WebSocket 接口，同时提供 Web 面板．接口列表见 [WebAPI](/docs/other/webapi/)．

**`enable`**: `boolean`

是否启用 HTTP / WebSocket 控制器．默认为 `false`．

**`listen`**: `IP:port`

控制器的监听地址．默认为 `127.0.0.1:19090`．端口不能与入站或 `dns.listen` 冲突．

**`secret`**: `string`

Bearer 认证密钥．WebSocket 接口也可以用 `?token=` 传递密钥．监听非回环地址时必填．未设置时，只接受 `Host` 和 `Origin` 为回环地址的请求，防止其他网站调用 API．

**`ui`**: `string`

Web 面板的目录，通过 `/ui/` 访问，无需认证．默认为 `<data-dir>/ui`，仅在该目录存在或设置了 [`config.updates.ui`](/docs/config/config/#config-updates) 时使用．相对路径以 YAML 文件所在目录为基准．

**`redact-logs`**: `boolean`

是否在日志流中隐去密码、私钥等敏感内容．默认为 `true`．
