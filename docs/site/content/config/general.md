---
title: 通用与性能
sidebar_position: 7
---

# 通用与性能

本页汇总 `config`、`perf`、`stats`、`users` 与 `api` 五个顶层块的参数。全量配置见 [配置概览](/docs/config/overview/)。

## `config`

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `data-dir` | `string` | `.` | Geo、`RULE-SET`、Lua 与 SQLite 库目录（相对 YAML 目录） |
| `mode` | `string` | `rule` | `rule` / `global` / `direct` |
| `log-level` | `string` | `info` | `debug` / `info` / `warning`(`warn`) / `error` / `silent`（`RUST_LOG` 优先） |
| `find-process-mode` | `string` | 随 API | 开 API 默认 `always`，否则 `strict`；可选 `off` |
| `enable-persist-runtime-config` | `bool` | `false` | `PATCH /configs` 覆盖项持久化至 `config.db` |
| `enable-save-test-history` | `bool` | `false` | 测速历史持久化至 `history.db`（每目标最多 10 条） |
| `enable-unified-delay` | `bool` | `false` | 测速仅计单次 HTTP 往返 RTT |
| `updates.enable-auto` | `bool` | `false` | 后台自动更新总开关 |
| `updates.interval` | `int`/`string` | `24h` | `1s..=365d`，支持 `s`/`m`/`h`/`d`/`w` |
| `updates.{core,geoip,geosite,ui}` | `object` | — | `{ url, enable-auto?, interval? }`；仅允许 HTTPS 或回环 HTTP；`geoip` 与 `geosite` 须成对 |

注：热重载可修改 `enable-auto` 与 `interval`，禁止修改已启动条目的 `url`。

## `perf`

启动期按 CPU 特性（AVX2 / SSE2 / NEON）解析为函数指针分发，热路径零分支。

| 字段 | 范围 | `low-memory` | `balanced`（默认） | `max-throughput` |
| --- | --- | :---: | :---: | :---: |
| `ip-matcher` | `auto` / `binary-search` / `dir24-8` | `binary-search` | `binary-search` | `dir24-8`（2 MiB 位图） |
| `domain-matcher` | `auto` / `compact` / `fast` | `compact` | `fast` | `fast` |
| `checksum` | `auto` / `scalar` / `simd` | `simd`/`scalar` | `simd`/`scalar` | `simd`/`scalar` |
| `salamander-xor` | `auto` / `scalar` / `simd` | `simd`/`scalar` | `simd`/`scalar` | `simd`/`scalar` |
| `gf256-fec` | `auto` / `scalar` / `simd` | `simd`/`scalar` | `simd`/`scalar` | `simd`/`scalar` |
| `relay-buffer-kb` | `4..=1024` KiB | `16` | `64` | `128` |
| `splice-pipe-kb` | `16..=1024` KiB | `64` | `64` | `256` |
| `tun-tcp-buffer-kb` | `8..=256` KiB | `16` | `64` | `128` |

## `stats`

关闭项零热路径开销。

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `persist` | `false` | 累计统计持久化至 `<data-dir>/stat.db` |
| `users` | `api.enable && 有认证用户` | 按用户统计（`traffic-limit` 始终独立生效） |
| `connections` | 跟随 `api.enable` | 按连接、入站、出站、域名统计 |
| `apps` | 跟随 `api.enable` | 按应用 / UID / 进程统计 |

## `users`

全局用户目录，供入站认证、出站凭据复用与共享配额。每项至少提供 `password`、`short-password` 或 `uuid` 之一。

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `name` | `string` | 必填 | 唯一标识，供 `IN-USER` 与 `user: <name>` 引用 |
| `id` | `string`/`u64` | — | 唯一 ID，供 `IN-USER-ID` 与 `user: { id }` 引用 |
| `traffic-limit` | `u64`/`string` | 不限 | 正整数字节或 SI/IEC 单位（`B..PB`、`KiB..PiB`） |
| `username` | `string` | 取 `name` | HTTP(S)/SOCKS5/Mixed 用户名 |
| `short-password` | `string` | — | HTTP(S)/SOCKS5/Mixed 优先口令（缺省回退 `password`） |
| `password` | `string` | — | HY2 / SS / SS2022（Base64 密钥）与回退口令 |
| `uuid` | `string` | — | VLESS UUID |
| `short-id` | `string` | — | 需配合 `uuid`；偶数位 Hex，`0..=16` 字符 |

- 引用方式：`users: [{ user: alice }]`（多用户入站）或 `user: alice`（出站及 `ss`/`ss2022` 入站），与内联凭据互斥。
- 同一用户在多个入站共享同一 `traffic-limit`（TCP+UDP 上下行合计）；出站引用不扣额。

## `api`

REST/WebSocket 控制器配置，接口全表见 [WebAPI](/docs/other/webapi/)。

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `enable` | `bool` | `false` | 启停控制器 |
| `listen` | `SocketAddr` | `127.0.0.1:19090` | 非回环监听时 `secret` 必填 |
| `secret` | `string` | — | Bearer 令牌（WS 另支持 `?token=`） |
| `ui` | `string` | — | 静态面板目录，挂载至 `/ui/`（免鉴权） |
| `redact-logs` | `bool` | `true` | 日志脱敏口令、私钥等凭据 |
