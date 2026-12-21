---
title: mitm 与 capture
sidebar_position: 9
---

# mitm 与 capture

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

`mitm` 与 `capture` 默认关闭；两者同时关闭时 TCP 保持零拷贝直通。

## mitm

```yaml
mitm:
  enable: false
  ca-cert: ./mitm-ca.crt
  ca-key: ./mitm-ca.key
  cert-db: ./mitm-certs.db
  hosts: ['api.example.com', '*.debug.example.org']
  excluded-hosts: ['pin.debug.example.org']
  skip-cert-verify: false
  max-body-size: 4194304
  rewrites: []
  rewrite-rules: []
  module-files: []
```

**`enable`**: `bool`

默认 `false`。总开关，支持 `PATCH /capture/status`。

**`ca-cert` / `ca-key`**: `string`

可选，须成对配置。省略时自动在 `data-dir` 生成 10 年 ECDSA P-256 CA（权限 `0600`）。

**`cert-db`**: `string`

可选。CA 与叶证书缓存 SQLite（叶证书 365 天，LRU `512`）。

**`hosts`**: `[string]`

默认 `[]`。精确、`*.`、`*suffix`、`*`、IP（禁中间通配如 `a*.example.com`）。

**`excluded-hosts`**: `[string]`

默认 `[]`。豁免列表，优先级高于 `hosts`。

**`skip-cert-verify`**: `bool`

默认 `false`。连接上游源站时是否跳过 TLS 校验。

**`max-body-size`**: `usize`

默认 `4194304`（4 MiB）。范围 `1..=64 MiB`，超出流式透传不改写。

**`rewrites`**: \[[RewriteObject](#rewriteobject)\]

默认 `[]`。结构化重写规则列表。

**`rewrite-rules`**: `[string]`

默认 `[]`。Surge / Loon / QX 单行重写规则语法。

**`module-files`**: `[string]`

默认 `[]`。外部 `.sgmodule` / `.conf` 模块文件路径。

### RewriteObject

```yaml
mitm:
  rewrites:
    - name: inject-debug-header
      kind: request-header
      pattern: '^https?://api\.example\.com/'
      action: add
      target: X-Debug
      value: Calibox
```

**`name`**: `string`

可选。规则名称。

**`kind`**: `string`

必填。`url` | `request-header` | `response-header` | `request-body` | `response-body`。

**`pattern`**: `string`

必填。匹配 URL 的正则表达式。

**`action`**: `string`

必填。`url`：`302` / `307` / `reject` / `reject-200` / `reject-img` / `reject-dict` / `reject-array`；`*-header`：`add` / `replace` / `del`；`*-body`：`replace`。

**`target`**: `string`

可选。目标头名、重定向 URL 或 Body 搜索正则。

**`value`**: `string`

可选。写入值或替换文本。

编码与超时：

- 命中 `response-body` 规则时，自动收缩 `Accept-Encoding` 为 `gzip, x-gzip, deflate, identity`（剔除 `br`/`zstd`）。不支持的响应编码原样透传并每 30s 限流告警一次。
- 内置超时（不可配置）：TLS 握手 `10s`、请求空闲 `60s`、等响应头 `300s`、响应体空闲 `600s`、升级半关闭 `30s`、头部上限 `64 KiB`。

## capture

```yaml
capture:
  enable: false
  max-entries: 500
  max-body-size: 65536
```

**`enable`**: `bool`

默认 `false`。总开关，支持 `PATCH /capture/status`。

**`max-entries`**: `usize`

默认 `500`。范围 `1..=10000`，环形缓存与持久化条数上限。

**`max-body-size`**: `usize`

默认 `65536`（64 KiB）。范围 `0..=4 MiB`，`0` 不存正文。

异步 SQLite 写队列容量 `4096`、批大小 `256`；单 WebSocket 会话最多保留 `2048` 帧。相关接口见 [WebAPI](/docs/other/webapi/)。
