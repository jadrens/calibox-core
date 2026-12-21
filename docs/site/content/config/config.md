---
title: config / 内核配置
sidebar_position: 2
---

# config / 内核配置

```yaml
config:
  data-dir: .
  mode: rule
  log-level: info
  find-process-mode: always
  enable-persist-runtime-config: false
  enable-save-test-history: false
  enable-unified-delay: false
  updates:
    enable-auto: true
    interval: 24h
    core:
      url: 'https://updates.example.org/calibox-core'
      enable-auto: false
    geoip:
      url: 'https://updates.example.org/GeoIP.dat'
    geosite:
      url: 'https://updates.example.org/GeoSite.dat'
    ui:
      url: 'https://updates.example.org/ui.zip'
```

内核全局运行参数、数据目录、日志级别、进程归属查询、运行态持久化与在线更新。

**`data-dir`**: `string`

默认 `.`。Geo 数据、`RULE-SET`、Lua 脚本与运行态 SQLite 库（`select.db`、`config.db`、`history.db`、`stat.db`、`route.db`）目录，相对 YAML 配置文件所在目录解析。

**`mode`**: `string`

默认 `rule`。路由模式：`rule`（按 `route` 匹配）| `global`（走 `GLOBAL` 组）| `direct`（全局直连）。

**`log-level`**: `string`

默认 `info`。取值 `debug` | `info` | `warning`（别名 `warn`）| `error` | `silent`；设置环境变量 `RUST_LOG` 时以环境变量为准。

**`find-process-mode`**: `string`

默认开启 API 时为 `always`，否则 `strict`；可选 `off`。`hidepid` 挂载下跨 UID 读取 `/proc` 需 `CAP_SYS_PTRACE` 或 `root`。

**`enable-persist-runtime-config`**: `bool`

默认 `false`。是否将 `PATCH /configs` 修改的运行态覆盖项持久化至 `<data-dir>/config.db`。

**`enable-save-test-history`**: `bool`

默认 `false`。是否将节点与策略组测速历史（每目标最多 10 条）持久化至 `<data-dir>/history.db`。

**`enable-unified-delay`**: `bool`

默认 `false`。测速是否剔除建连与握手耗时、仅计单次 HTTP 往返 RTT。

**`updates`**: [UpdatesObject](#updatesobject)

可选。内核、Geo 数据库与 Web 面板在线更新配置。

## UpdatesObject

```yaml
config:
  updates:
    enable-auto: true
    interval: 24h
    core:
      url: 'https://updates.example.org/calibox-core'
      enable-auto: false
      interval: 7d
    geoip:
      url: 'https://updates.example.org/GeoIP.dat'
    geosite:
      url: 'https://updates.example.org/GeoSite.dat'
    ui:
      url: 'https://updates.example.org/ui.zip'
```

**`enable-auto`**: `bool`

默认 `false`。后台定时自动更新总开关。

**`interval`**: `int` | `string`

默认 `24h`。范围 `1s..=365d`，支持 `s`/`m`/`h`/`d`/`w` 单位时长或正整数秒。

**`core` / `geoip` / `geosite` / `ui`**: `{ url, enable-auto?, interval? }`

`url` 仅允许 HTTPS 或回环 HTTP（最多 10 跳重定向）。`geoip` 与 `geosite` 须成对配置。

> 注意：热重载（`PUT /configs` / `POST /restart` / `SIGHUP`）可更新 `enable-auto` 与 `interval`，禁止修改已启动条目的 `url`。
