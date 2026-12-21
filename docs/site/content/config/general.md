---
title: 通用与性能
sidebar_position: 7
---

# 通用与性能

```yaml
config:
  data-dir: .
  mode: rule
  log-level: info
perf:
  profile: balanced
stats:
  persist: false
users: []
api:
  enable: false
  listen: '127.0.0.1:19090'
```

本页覆盖 `config`、`perf`、`stats`、`users` 与 `api` 五个顶层块。全量选项见 [配置概览](/docs/config/overview/)。

## config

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

**`data-dir`**: `string`

默认 `.`。Geo、`RULE-SET`、Lua 与 SQLite 库目录（相对 YAML 目录）。

**`mode`**: `string`

默认 `rule`。取值 `rule` | `global` | `direct`。

**`log-level`**: `string`

默认 `info`。取值 `debug` | `info` | `warning`（`warn`） | `error` | `silent`；`RUST_LOG` 优先。

**`find-process-mode`**: `string`

默认开 API 为 `always`，否则 `strict`；可选 `off`。

**`enable-persist-runtime-config`**: `bool`

默认 `false`。是否将 `PATCH /configs` 覆盖项持久化至 `config.db`。

**`enable-save-test-history`**: `bool`

默认 `false`。是否将测速历史持久化至 `history.db`（每目标最多 10 条）。

**`enable-unified-delay`**: `bool`

默认 `false`。测速仅计单次 HTTP 往返 RTT。

**`updates`**: [UpdatesObject](#updatesobject)

可选。在线更新与后台定时更新配置。

### UpdatesObject

```yaml
config:
  updates:
    enable-auto: true
    interval: 24h
    core: { url: 'https://updates.example.org/calibox-core', enable-auto: false, interval: 7d }
    geoip: { url: 'https://updates.example.org/GeoIP.dat' }
    geosite: { url: 'https://updates.example.org/GeoSite.dat' }
    ui: { url: 'https://updates.example.org/ui.zip' }
```

**`enable-auto`**: `bool`

默认 `false`。后台自动更新总开关。

**`interval`**: `int` | `string`

默认 `24h`。范围 `1s..=365d`，支持 `s`/`m`/`h`/`d`/`w`。

**`core` / `geoip` / `geosite` / `ui`**: `{ url, enable-auto?, interval? }`

`url` 仅允许 HTTPS 或回环 HTTP；`geoip` 与 `geosite` 须成对配置。热重载可改 `enable-auto` 与 `interval`，禁止改已启动条目的 `url`。

## perf

```yaml
perf:
  profile: balanced
  ip-matcher: auto
  domain-matcher: auto
  checksum: auto
  salamander-xor: auto
  gf256-fec: auto
  relay-buffer-kb: 64
  splice-pipe-kb: 64
  tun-tcp-buffer-kb: 64
```

启动期按 CPU 特性（AVX2 / SSE2 / NEON）解析为函数指针分发，热路径零分支。

**`profile`**: `string`

默认 `balanced`。预设档位：`low-memory` | `balanced` | `max-throughput`。

**`ip-matcher`**: `string`

默认 `auto`。取值 `auto` | `binary-search` | `dir24-8`（2 MiB 位图）。

**`domain-matcher`**: `string`

默认 `auto`。取值 `auto` | `compact` | `fast`。

**`checksum` / `salamander-xor` / `gf256-fec`**: `string`

默认 `auto`。取值 `auto` | `scalar` | `simd`。

**`relay-buffer-kb`**: `usize`

范围 `4..=1024` KiB。

**`splice-pipe-kb`**: `usize`

范围 `16..=1024` KiB。

**`tun-tcp-buffer-kb`**: `usize`

范围 `8..=256` KiB。

| 字段 | `low-memory` | `balanced`（默认） | `max-throughput` |
| --- | :---: | :---: | :---: |
| `ip-matcher` (`auto`) | `binary-search` | `binary-search` | `dir24-8` |
| `domain-matcher` (`auto`) | `compact` | `fast` | `fast` |
| `relay-buffer-kb` | `16` | `64` | `128` |
| `splice-pipe-kb` | `64` | `64` | `256` |
| `tun-tcp-buffer-kb` | `16` | `64` | `128` |

## stats

```yaml
stats:
  persist: false
  users: true
  connections: true
  apps: true
```

关闭项零热路径开销。

**`persist`**: `bool`

默认 `false`。是否将累计统计持久化至 `<data-dir>/stat.db`。

**`users`**: `bool`

默认跟随 `api.enable && 存在认证用户`。按用户统计（`traffic-limit` 始终独立生效）。

**`connections`**: `bool`

默认跟随 `api.enable`。按连接、入站、出站、域名统计。

**`apps`**: `bool`

默认跟随 `api.enable`。按应用 / UID / 进程统计。

## users

```yaml
users:
  - name: alice
    id: 7
    traffic-limit: 10GiB
    username: alice-basic
    short-password: '<short-password>'
    password: '<password>'
    uuid: '<vless-uuid>'
    short-id: 'a1b2'
```

全局用户目录，供入站认证、出站凭据复用与共享配额。引用方式：多用户入站 `users: [{ user: alice }]`，出站及 `ss`/`ss2022` 入站 `user: alice`（与内联凭据互斥）。同一用户在多个入站共享同一 `traffic-limit`（TCP+UDP 上下行合计），出站引用不扣额。

### UserObject

**`name`**: `string`

必填。唯一标识，供 `IN-USER` 与 `user: <name>` 引用。

**`id`**: `string` | `u64`

可选。唯一 ID，供 `IN-USER-ID` 与 `user: { id }` 引用。

**`traffic-limit`**: `u64` | `string`

可选。不限额；正整数字节或 SI/IEC 单位（`B..PB`、`KiB..PiB`）。

**`username`**: `string`

可选。HTTP(S)/SOCKS5/Mixed 用户名，省略取 `name`。

**`short-password`**: `string`

可选。HTTP(S)/SOCKS5/Mixed 优先口令，缺省回退 `password`。

**`password`**: `string`

可选。HY2 / SS / SS2022（Base64 密钥）与回退口令。

**`uuid`**: `string`

可选。VLESS UUID。

**`short-id`**: `string`

可选。需配合 `uuid`；偶数位 Hex，`0..=16` 字符。

每项至少提供 `password`、`short-password` 或 `uuid` 之一。

## api

```yaml
api:
  enable: true
  listen: '127.0.0.1:19090'
  secret: '<api-secret>'
  ui: ./ui-web
  redact-logs: true
```

REST/WebSocket 控制器配置，接口全表见 [WebAPI](/docs/other/webapi/)。

**`enable`**: `bool`

默认 `false`。启停 HTTP/WS 控制器。

**`listen`**: `SocketAddr`

默认 `127.0.0.1:19090`。非回环监听时 `secret` 必填。

**`secret`**: `string`

可选（非回环必填）。Bearer 令牌（WS 另支持 `?token=`）。

**`ui`**: `string`

可选。静态面板目录，挂载至 `/ui/`（免鉴权）。

**`redact-logs`**: `bool`

默认 `true`。日志脱敏口令、私钥等凭据。
