---
title: MITM 与抓包
sidebar_position: 6
---

# MITM 与抓包

`mitm` 与 `capture` 默认均为关闭状态；两者同时关闭时，TCP 转发路径直接走零拷贝直通，不引入任何解析或缓冲开销。

## `mitm` 参数表

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enable` | `bool` | `false` | 布尔 | MITM 解密与重写总开关（可经 `PATCH /capture/status` 动态切换） |
| `ca-cert` | `string` | 无 | 非空路径；须与 `ca-key` 成对配置 | 自定义根证书 PEM 路径（相对配置目录解析） |
| `ca-key` | `string` | 无 | 非空路径；须与 `ca-cert` 成对配置 | 自定义根证书私钥 PEM 路径（相对配置目录解析） |
| `cert-db` | `string` | `<data-dir>` 默认库 | 非空路径 | CA 与签发叶证书持久化缓存 SQLite 数据库路径（Unix 下权限 `0600`） |
| `hosts` | `string[]` | `[]` | 精确、`*.` 子域、`*` 后缀、`*`、IP 字面量 | 执行 TLS 解密的目标主机列表 |
| `excluded-hosts` | `string[]` | `[]` | 格式同 `hosts` | 豁免解密的主机列表，**优先级始终高于 `hosts`** |
| `skip-cert-verify` | `bool` | `false` | 布尔 | MITM 连接上游源站时是否跳过 TLS 证书校验 |
| `max-body-size` | `usize` | `4194304`（4 MiB） | `1..=67108864`（64 MiB） | 单次请求/响应体改写最大缓冲字节数（超出则流式透传，不改写） |
| `rewrites` | `object[]` | `[]` | 见下表 | 结构化重写规则列表 |
| `rewrite-rules` | `string[]` | `[]` | Surge / Loon / Quantumult X 单行语法 | 单行重写规则列表，可与 `rewrites` 共存 |
| `module-files` | `string[]` | `[]` | 非空路径列表（相对配置目录解析） | 外部 `.sgmodule` / `.conf` 模块文件列表（含 `[MITM] hostname = ...` 合并与校验） |

### 结构化 `mitm.rewrites[]`

| 字段 | 类型 | 必填 | 取值/约束 |
| --- | --- | --- | --- |
| `name` | `string` | 否 | 规则名称 |
| `kind` | `string` | 是 | `url` / `request-header` / `response-header` / `request-body` / `response-body` |
| `pattern` | `string` | 是 | 匹配 URL 的正则表达式 |
| `action` | `string` | 是 | `url`：`302`/`307`/`reject`/`reject-200`/`reject-img`/`reject-dict`/`reject-array`；`header`：`add`/`replace`/`del`；`body`：`replace` |
| `target` | `string` | 否 | Header 名、重定向 URL 或 Body 搜索正则 |
| `value` | `string` | 否 | 写入的新值或替换文本 |

### CA 生成、叶证书缓存与信任

- 未配置 `ca-cert` / `ca-key` 时，自动生成并持久化 10 年期（3650 天）**ECDSA P-256** Root CA（CN：`Calibox Local MITM CA`，O：`Calibox`），私钥文件与 SQLite 数据库在 Unix 下强制 `0600` 权限。
- 叶证书按需签发，算法同样为 ECDSA P-256，有效期 365 天（含 1 天时钟偏移与提前 1 天刷新余量），内存 LRU 缓存容量为 **512**。
- 可通过控制器 `GET /mitm/ca.crt` 下载 PEM 证书并导入系统或浏览器信任库；`GET /mitm/ca` 查看摘要信息，`POST /mitm/ca/regenerate` 重新生成 CA。

### 目标域名匹配与跳过规则

- 匹配前自动规范化：去除首尾空白、方括号、端口、末尾根点并转 ASCII 小写，IP 字面量规范化。
- 支持的通配符：`*`（全局）、`*.example.org`（至少包含一个标签前缀，不匹配裸 `example.org` 或 `.example.org`）、`*suffix`（后缀匹配）、精确域名或 IP。中间通配如 `bad*.example.org` 会在校验阶段被拒绝。
- `excluded-hosts`（含模块文件中的 `-host` 条目）永远优先于 `hosts`；命中跳过时连接保持 TLS 透传。

### 内置超时常量

来自 `crates/mitm/src/proxy.rs`（当前不可通过 YAML 覆盖）：

| 阶段 | 超时时长 |
| --- | --- |
| 客户端 / 上游 TLS 握手 | `10s` |
| HTTP 请求头与请求体读写空闲 | `60s` |
| 等待上游响应头 | `300s` |
| 响应体传输空闲 | `600s` |
| 升级连接（如 WebSocket）半关闭宽限 | `30s` |
| HTTP 头部总字节上限 | `64 KiB` |

## 响应体改写与编码处理

为避免上游返回无法解压的编码导致响应体规则静默失效，MITM 代理对编码做如下处理：

1. **请求头 `Accept-Encoding` 收缩**：当请求 URL 命中任意 `response-body` 规则时，自动调用 `restrict_accept_encoding` 过滤请求头，**仅保留 `gzip`、`x-gzip`、`deflate`、`identity`**（剔除 `br`、`zstd` 等）；若全部被剔除则改为 `identity`；若请求原本无 `Accept-Encoding` 或不含不支持编码则保持原样。
2. **解压与防炸弹保护**：响应体改写与抓包解码支持 `gzip` 与 `deflate`，解压上限受 `mitm.max-body-size`（抓包侧为 `capture.max-body-size + 1024`）约束；改写后重算 `Content-Length`。
3. **编码解码回退**：若上游仍返回不支持的 `Content-Encoding`（如 `br`、`zstd`），不执行 Body 替换并原样透传，同时触发节流告警日志（每 30 秒最多 1 条：`body rewrite rules matched but were not applied: unsupported Content-Encoding`）。抓包预览遇到无法解码或不支持的编码时，按 `max-body-size` 截断并保留原始字节。

## `capture` 参数表

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enable` | `bool` | `false` | 布尔 | 抓包总开关（可经 `PATCH /capture/status` 动态开关） |
| `max-entries` | `usize` | `500` | `1..=10000` | 环形缓存与持久化库保留的最大会话条数 |
| `max-body-size` | `usize` | `65536`（64 KiB） | `0..=4194304`（4 MiB） | 单条请求/响应体截断上限（字节）；`0` 表示不保存 body |

### 抓包存储、帧上限与 WebSocket 实时订阅

- **存储方式**：`CaptureStore` 维护有界内存环形队列（上限 `max-entries`），并支持挂载 SQLite 持久化（通过异步写队列批量落盘：写队列容量 **4096**、批大小 **256**）。
- **帧上限**：单个 WebSocket / 流会话最多保留 **2048 帧**（内存与持久化上限均为 `2048` 帧/会话）。
- **WS 实时订阅**：控制器 `GET /capture/ws` 基于 capacity 为 **512** 的广播通道实时推送新记录摘要 JSON（受与 REST 相同的 Bearer / `?token=` 鉴权约束）。
- **相关 REST 接口**（详见 [Web API](/docs/reference/webapi)）：
  - `GET /mitm/ca.crt`、`GET /mitm/ca`、`POST /mitm/ca/regenerate`
  - `GET /mitm/hosts`、`PUT /mitm/hosts`
  - `GET /mitm/rules`、`POST /mitm/rules`
  - `GET /capture/status`、`PATCH /capture/status`
  - `GET /capture/requests`、`GET /capture/requests/{id}`、`DELETE /capture/requests`、`GET /capture/ws`

## 完整示例

```yaml
mitm:
  enable: false
  # ca-cert: ./mitm-ca.crt
  # ca-key: ./mitm-ca.key
  # cert-db: ./mitm-certs.db
  hosts:
    - 'api.example.com'
    - '*.debug.example.org'
  excluded-hosts:
    - 'pin.debug.example.org'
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
    - '^https?://old\.example\.com/(.*) https://new.example.com/$1 302'
    - 'http-response ^https?://api\.example\.com/ "flag":false "flag":true'
  # module-files: ['./modules/rules.sgmodule']

capture:
  enable: false
  max-entries: 500
  max-body-size: 65536
```
