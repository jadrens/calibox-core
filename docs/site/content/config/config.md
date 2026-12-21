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
  on-unprivileged:
    default: error
    privileged-port: "x + 10000"
    adtp-ftcp-mimic:
      action: fallback-udp
      port: "x + 1000"
    adtp-ftcp-tun: fallback-tcp
    tun: disable
    tproxy: skip
    socket-bind: ignore
    icmp: local
    tcp-cc: kernel-default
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

**`on-unprivileged`**: `string` | [OnUnprivilegedObject](#onunprivilegedobject)

默认 `error`。无对应 Linux Capabilities 或 `/dev/net/tun` 权限（如 Android 非 root 或普通用户）时的统一回落策略；支持简写 `error`（直接报错拒绝启动）| `degrade`（启用内置安全降级并输出结构化告警）或完整对象块。

**`updates`**: [UpdatesObject](#updatesobject)

可选。内核、Geo 数据库与 Web 面板在线更新配置。

## OnUnprivilegedObject

```yaml
config:
  on-unprivileged:
    default: error
    privileged-port:
      overrides: { 53: 1053, 80: 8080, 443: 8443 }
      formula: "x < 100 ? x + 10000 : x + 1000"
      on-conflict: error
    adtp-ftcp: fallback-udp
    adtp-ftcp-mimic:
      action: fallback-udp
      port: "x + 1000"
    adtp-ftcp-tun: fallback-tcp
    tun: disable
    tproxy: skip
    socket-bind: ignore
    icmp: local
    tcp-cc: kernel-default
```

**`default`**: `string`

默认 `error`。子项未显式配置时的默认行为：`error` | `degrade`。

**`privileged-port`**: `string` | `object`

控制监听端口 `< 1024`（`api`、`dns`、`inbounds`）缺少 `CAP_NET_BIND_SERVICE` 时的行为。可选 `error` | `skip` | 公式字符串（如 `"x + 10000"`）| `{ overrides, formula, on-conflict }`。公式为零依赖整数表达式，支持变量 `x`（别名 `port`）、`+ - * / %`、括号及三元比较（`< <= > >= == != ? :`）；映射结果必须落在 `1024..=65535`。`on-conflict` 可选 `error`（默认）| `skip`。

**`adtp-ftcp` / `adtp-ftcp-mimic` / `adtp-ftcp-tun`**: `string` | `object`

控制 ADTP Fake-TCP 缺少 `CAP_BPF` / `CAP_NET_ADMIN` / `/dev/net/tun`（或非 Linux 平台）时的行为。`adtp-ftcp` 作为二者共同默认值。支持 `error` | `fallback-udp`（别名 `adtp-udp` / `udp`）| `fallback-tcp`（别名 `tcp`）| `disable`，或 `{ action, port }`（`port` 为可选回落端口公式，结果需在 `1..=65535`）。

**`tun`**: `string`

可选 `error` | `strip-route`（继承 `VpnService` `tun_fd` 时剥离内核自动路由项）| `disable`（无 `tun_fd` 时关闭 TUN 启动）。

**`tproxy`**: `string`

可选 `error` | `skip`（跳过需要 `CAP_NET_ADMIN` 的 `tproxy` 入站）。

**`socket-bind`**: `string`

可选 `error` | `ignore`（忽略缺少 `CAP_NET_RAW`/`CAP_NET_ADMIN` 时的 `interface-name` 与 `routing-mark`）。

**`icmp`**: `string`

可选 `error` | `local`（栈内模拟 Echo 回包）| `blackhole`。

**`tcp-cc`**: `string`

可选 `error` | `kernel-default`（预留给 eBPF TCP 拥塞控制）。

> 提示：每次触发降级都会生成结构化 `RuntimeWarning`，启动/`--check` 时打印至 stderr、写入 `tracing::warn!`（`/logs` 可见），并可通过 `GET /warnings` 查询（`GET /configs` 同步透出 `on-unprivileged` 与 `warnings-count`）。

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
