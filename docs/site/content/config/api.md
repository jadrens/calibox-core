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
  # manage: false              # 开放 /config/file 读写启动配置文件，需设置 secret．默认：false
  # ui: ./ui-web               # Web 面板的目录．默认：<data-dir>/ui
  # redact-logs: true          # 在日志流中隐去密码和密钥．默认：true
```

兼容 Clash 的 REST 和 WebSocket 接口，同时提供 Web 面板．接口列表见 [WebAPI](/docs/other/webapi/)．

**`enable`**: `boolean`

是否启用 HTTP / WebSocket 控制器．默认为 `false`．

**`listen`**: `IP:port`

控制器的监听地址．默认为 `127.0.0.1:19090`．端口不能与入站或 `dns.listen` 冲突．

**`secret`**: `string`

Bearer 认证密钥．WebSocket 接口也可以用 `?token=` 传递密钥．监听非回环地址或开启 `manage` 时必填．未设置时，只接受 `Host` 和 `Origin` 为回环地址的请求，且只开放查看状态、选节点和重新加载启动配置文件的操作；修改运行配置、加载内联 `payload` 或其他路径、重启、升级、动态路由写操作、MITM 证书与规则管理以及抓包内容读写均需设置 `secret`，读写启动配置文件还需开启 `manage`，详见[没有密钥时](/docs/other/webapi/requests/#mei-you-mi-yao-shi)．

**`manage`**: `boolean`

是否开放 [`/config/file`](/docs/other/webapi/config-file/) 接口，供服务端面板直接读取、检查和改写启动时的 YAML 配置文件．默认为 `false`．开启时必须同时设置非空的 `secret`，否则配置校验会报错．配置文件包含服务端全部凭据，仅在需要远程管理配置文件时开启．

**`ui`**: `string`

Web 面板的目录，通过 `/ui/` 访问，无需认证．默认为 `<data-dir>/ui`，仅在该目录存在或设置了 [`config.updates.ui`](/docs/config/config/#config-updates) 时使用．相对路径以 YAML 文件所在目录为基准．

**`redact-logs`**: `boolean`

是否在日志流中隐去密码、私钥等敏感内容．默认为 `true`．
