---
title: mitm 与 capture
sidebar_position: 9
---

# mitm 与 capture

`mitm` 与 `capture` 默认关闭；两者同时关闭时 TCP 保持零拷贝直通。

## `mitm` 参数表

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `enable` | `bool` | `false` | 总开关（支持 `PATCH /capture/status`） |
| `ca-cert` / `ca-key` | `string` | 自动生成 | 须成对；省略时自动生成 10 年 ECDSA P-256 CA（权限 `0600`） |
| `cert-db` | `string` | `<data-dir>` 默认 | CA 与叶证书缓存 SQLite（叶证书 365 天，LRU `512`） |
| `hosts` | `string[]` | `[]` | 精确、`*.`、`*suffix`、`*`、IP（禁中间通配如 `a*.example.com`） |
| `excluded-hosts` | `string[]` | `[]` | 豁免列表，优先级高于 `hosts` |
| `skip-cert-verify` | `bool` | `false` | 连接上游源站跳过 TLS 校验 |
| `max-body-size` | `usize` | `4 MiB` | `1..=64 MiB`，超出流式透传不改写 |
| `rewrites` | `object[]` | `[]` | `{ name?, kind, pattern, action, target?, value? }` |
| `rewrite-rules` | `string[]` | `[]` | Surge / Loon / QX 单行语法 |
| `module-files` | `string[]` | `[]` | 外部 `.sgmodule` / `.conf` 文件路径 |

`rewrites[].kind` 与 `action`：

- `url`：`302` / `307` / `reject` / `reject-200` / `reject-img` / `reject-dict` / `reject-array`
- `request-header` / `response-header`：`add` / `replace` / `del`
- `request-body` / `response-body`：`replace`

编码与超时：

- 命中 `response-body` 规则时，自动收缩 `Accept-Encoding` 为 `gzip, x-gzip, deflate, identity`（剔除 `br`/`zstd`）。不支持的响应编码原样透传并每 30s 限流告警一次。
- 内置超时（不可配置）：TLS 握手 `10s`、请求空闲 `60s`、等响应头 `300s`、响应体空闲 `600s`、升级半关闭 `30s`、头部上限 `64 KiB`。

## `capture` 参数表

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `enable` | `bool` | `false` | 总开关（支持 `PATCH /capture/status`） |
| `max-entries` | `usize` | `500` | `1..=10000`，环形缓存与持久化条数上限 |
| `max-body-size` | `usize` | `64 KiB` | `0..=4 MiB`，`0` 不存正文 |

- 异步 SQLite 写队列容量 `4096`、批大小 `256`；单 WebSocket 会话最多保留 `2048` 帧。
- 相关接口（`/mitm/ca.crt`、`/mitm/hosts`、`/mitm/rules`、`/capture/*`）见 [WebAPI](/docs/other/webapi/)。

```yaml
mitm:
  enable: false
  hosts: ['api.example.com', '*.debug.example.org']
  excluded-hosts: ['pin.debug.example.org']
  skip-cert-verify: false
  max-body-size: 4194304
  rewrites:
    - name: inject-debug-header
      kind: request-header
      pattern: '^https?://api\.example\.com/'
      action: add
      target: X-Debug
      value: Calibox
  rewrite-rules:
    - '^https?://ads\.example\.com/.* - reject-dict'
    - 'http-response ^https?://api\.example\.com/ "flag":false "flag":true'

capture:
  enable: false
  max-entries: 500
  max-body-size: 65536
```
