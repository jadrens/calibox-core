---
title: 全局配置
sidebar_position: 1
---

# 全局配置

配置文件仅接受 `.yaml` 或 `.yml` 后缀（以及原子替换产生的 `.yaml.*.new` / `.yml.*.new` 临时文件）。根级结构使用 `#[serde(deny_unknown_fields, rename_all = "kebab-case")]`，任何未知字段或散落在根层的杂项键都会在解析阶段直接报错并返回行列号。

## 顶级配置块

根目录除 13 个核心块（`config`、`perf`、`api`、`users`、`inbounds`、`outbounds`、`groups`、`dns`、`sniffer`、`mitm`、`capture`、`proxy`、`route`）外，另支持可选的 `stats` 流量统计块（源码共 14 个顶级字段）：

| 顶级键 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `config` | 否 | 见下文 | 内核运行参数、数据目录、日志、进程查询、持久化与在线更新 |
| `perf` | 否 | `balanced` | 匹配器、SIMD 加速与缓冲区大小 |
| `stats` | 否 | 自动 | 按需流量统计开关与 `stat.db` 持久化 |
| `api` | 否 | 关闭 | REST/WebSocket 控制器与 `/ui` 静态面板 |
| `users` | 否 | `[]` | 全局用户目录与共享流量配额 |
| `inbounds` | 是 | 无 | 入站监听器列表，至少一项，详见 [本地入站](/docs/protocols/local-inbounds) |
| `outbounds` | 否 | `[]` | 出站节点列表（`DIRECT` 与 `REJECT` 始终内置，可同名覆盖） |
| `groups` | 否 | `[]` | 策略组与拨号器组，详见 [路由与策略组](/docs/config/routing) |
| `dns` | 否 | 开启 Fake-IP | 内置 DNS 与上游解析器，详见 [DNS](/docs/config/dns) |
| `sniffer` | 否 | 关闭 | TLS / HTTP / QUIC 域名嗅探，详见 [协议嗅探](/docs/config/sniffer) |
| `mitm` | 否 | 关闭 | 本地 HTTPS 解密与重写，详见 [MITM 与抓包](/docs/config/mitm) |
| `capture` | 否 | 关闭 | HTTP/HTTPS 报文环形抓包，详见 [MITM 与抓包](/docs/config/mitm) |
| `proxy` | 否 | 空 | `tun` 与桌面 `system-proxy` 接入，详见 [TUN 与透明代理](/docs/config/tun) |
| `route` | 是 | 无 | 有序路由规则列表，至少一项，详见 [路由与策略组](/docs/config/routing) |

相对路径规则：`config.data-dir`、`api.ui`、TLS 证书与 CA、`dns.cache.database`、`mitm.ca-cert`、`mitm.ca-key`、`mitm.cert-db`、`mitm.module-files` 及 `adtp-ftcp-mimic` 的自定义 `ebpf-object` 均相对 YAML 配置文件所在目录解析。

校验命令：

```sh
calibox-core --check -c config.yaml
```

`--check` 执行完整语法解析、引用校验、规则编译、端口冲突检测与内存态 DNS 参数校验；实际端口绑定、网卡权限与持久化文件读写在启动时执行。

## `config` 块

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| --- | --- | --- | --- | --- |
| `data-dir` | `string` | `.`（配置目录） | 可选路径，空串等同 `.` | Geo 数据、`RULE-SET`、Lua 脚本与运行态 SQLite 库（`select.db`、`config.db`、`history.db`、`stat.db`、`route.db`）目录 |
| `mode` | `string` | `rule` | `rule` / `global` / `direct` | 路由模式：`rule` 按 `route` 匹配；`global` 走 `GLOBAL` 组；`direct` 全局直连 |
| `log-level` | `string` | `info` | `debug` / `info` / `warning`（别名 `warn`） / `error` / `silent` | 未设置 `RUST_LOG` 环境变量时的运行时日志级别，也作为 `/logs` 省略 `level` 时的默认级别 |
| `find-process-mode` | `string` | 随 API 开关 | `strict` / `always` / `off` | 连接归属查询策略；启用控制器时默认 `always`，否则默认 `strict`；`off` 彻底禁用 UID 与进程查询 |
| `enable-persist-runtime-config` | `bool` | `false` | 布尔 | 是否将 `PATCH /configs` 修改的运行态参数持久化到 `<data-dir>/config.db` |
| `enable-save-test-history` | `bool` | `false` | 布尔 | 是否将节点与策略组测速历史（每目标最多 10 条）持久化到 `<data-dir>/history.db` |
| `enable-unified-delay` | `bool` | `false` | 布尔 | 测速是否剔除建连与握手耗时、仅计单次 HTTP 往返 RTT |
| `updates` | `object` | 见下表 | `deny_unknown_fields` | 核心、Geo 数据与 UI 在线更新配置 |

### `config.updates`

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enable-auto` | `bool` | `false` | 布尔 | 后台定时自动更新总开关；缺失目标文件或距上次修改时间超期时启动后立即检查 |
| `interval` | `int` / `string` | `24h`（`86400`） | `1s`..=`365d` | 全局默认检查间隔；支持正整数秒或组合时长串（单位 `s`/`m`/`h`/`d`/`w`，如 `'30m'`、`'1d12h'`） |
| `core` | `object` | 无 | `{ url, enable-auto?, interval? }` | 内核二进制更新源；Android `VpnService` 宿主模式下自动跳过 |
| `geoip` | `object` | 无 | `{ url, enable-auto?, interval? }` | GeoIP 数据库更新源，须与 `geosite` 成对配置 |
| `geosite` | `object` | 无 | `{ url, enable-auto?, interval? }` | GeoSite 数据库更新源，须与 `geoip` 成对配置 |
| `ui` | `object` | 无 | `{ url, enable-auto?, interval? }` | Web 面板 ZIP 更新源，解包替换 `api.ui`（未配置时回落 `<data-dir>/ui`） |

约束：

- 所有 `url` 仅允许 HTTPS 或回环 HTTP，最多跟随 10 跳重定向（每一跳均重新校验 URL）。
- `geoip` 与 `geosite` 若同时指定 `enable-auto` 或 `interval` 覆盖项，取值须一致。
- 热重载（`PUT /configs` / `POST /restart` / `SIGHUP`）禁止修改已启动条目的 `url`，但可热更新 `enable-auto` 与 `interval`。
- 下载内容与本地字节完全一致时跳过磁盘替换与路由表重建；网络失败按指数退避重试。

## `perf` 块

`perf` 在启动期解析为固定算法与缓冲区大小，通过函数指针分发，热路径无配置分支。

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| --- | --- | --- | --- | --- |
| `profile` | `string` | `balanced` | `low-memory` / `balanced` / `max-throughput` | 性能预设档位 |
| `ip-matcher` | `string` | `auto` | `auto` / `binary-search` / `dir24-8` | IP CIDR 规则匹配算法（`dir24-8` 占用 2 MiB `/24` 位图 + `/25..=/32` 溢出表） |
| `domain-matcher` | `string` | `auto` | `auto` / `compact` / `fast` | 域名匹配算法（`fast` 启用 Aho-Corasick + `RegexSet`） |
| `checksum` | `string` | `auto` | `auto` / `scalar` / `simd` | RFC 1071 校验和实现 |
| `salamander-xor` | `string` | `auto` | `auto` / `scalar` / `simd` | Hysteria 2 Salamander 混淆异或实现 |
| `gf256-fec` | `string` | `auto` | `auto` / `scalar` / `simd` | ADTP GF(2^8) FEC 编解码实现 |
| `relay-buffer-kb` | `int` | 随 `profile` | `4..=1024`（KiB） | 转发拷贝缓冲区大小 |
| `splice-pipe-kb` | `int` | 随 `profile` | `16..=1024`（KiB） | Linux `splice(2)` 管道缓冲区大小 |
| `tun-tcp-buffer-kb` | `int` | 随 `profile` | `8..=256`（KiB） | `smoltcp` 单 TCP 连接每缓冲区大小（实际单连接分配 4 块缓冲：2 块位于 `smoltcp` + 2 块位于 `TcpSocketControl`） |

### 三档预设解析值对比

`auto` 会按 `profile` 及运行时 CPU 特性检测（x86_64 AVX2/SSE2、aarch64 NEON）自动解析；支持 SIMD 时解析为 `simd`，否则回落 `scalar`：

| 参数 | `low-memory` | `balanced`（默认） | `max-throughput` |
| --- | --- | --- | --- |
| `ip-matcher`（`auto`） | `binary-search` | `binary-search` | `dir24-8` |
| `domain-matcher`（`auto`） | `compact` | `fast` | `fast` |
| `checksum`（`auto`） | `simd` / `scalar` | `simd` / `scalar` | `simd` / `scalar` |
| `salamander-xor`（`auto`） | `simd` / `scalar` | `simd` / `scalar` | `simd` / `scalar` |
| `gf256-fec`（`auto`） | `simd` / `scalar` | `simd` / `scalar` | `simd` / `scalar` |
| `relay-buffer-kb` | `16`（16 KiB） | `64`（64 KiB） | `128`（128 KiB） |
| `splice-pipe-kb` | `64`（64 KiB） | `64`（64 KiB） | `256`（256 KiB） |
| `tun-tcp-buffer-kb` | `16`（16 KiB） | `64`（64 KiB） | `128`（128 KiB） |

单个字段显式指定时会覆盖 `profile` 的默认值。

## `stats` 块

按需控制流量统计，关闭项在热路径上无开销。

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| --- | --- | --- | --- | --- |
| `persist` | `bool` | `false` | 布尔 | 是否将累计统计持久化到 `<data-dir>/stat.db` |
| `users` | `bool` | 自动 | 可选布尔 | 按用户统计流量；省略时等同 `api.enable && 存在认证用户`（`traffic-limit` 配额始终独立生效） |
| `connections` | `bool` | 自动 | 可选布尔 | 按活跃连接、入站、出站与域名统计；省略时跟随 `api.enable` |
| `apps` | `bool` | 自动 | 可选布尔 | 按应用 / UID / 进程统计；省略时跟随 `api.enable` |

## `users` 块

顶层 `users` 为对象数组，集中管理多协议复用的凭据与流量配额。

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| --- | --- | --- | --- | --- |
| `name` | `string` | 必填 | 非空、无首尾空白、无控制字符、全局唯一 | 用户标识，用于 `IN-USER` 规则、`/users` 接口与 `user: <name>` 引用 |
| `id` | `string` / `uint64` | 无 | 非空、无首尾空白、无控制字符、按字符串全局唯一 | 可选用户 ID，用于 `IN-USER-ID` 规则与 `user: { id: ... }` 引用（拒绝负数、小数、`null`、布尔） |
| `traffic-limit` | `uint64` / `string` | 无（不限额） | 正整数（字节）或大小串，不可为 `0`/负数 | 入站收发合计流量硬配额，见下方单位说明 |
| `username` | `string` | 取 `name` | 非空、无首尾空白、无控制字符 | HTTP(S) / SOCKS5 / Mixed 登录用户名 |
| `short-password` | `string` | 无 | 非空字符串 | HTTP(S) / SOCKS5 / Mixed 优先使用的短口令（缺省回退 `password`） |
| `password` | `string` | 无 | 非空字符串 | HY2、SS、SS2022（Base64 密钥）及 Basic/SOCKS5 回退口令 |
| `uuid` | `string` | 无 | 合法 UUID | VLESS 用户 UUID |
| `short-id` | `string` | 无 | 需同时配置 `uuid`；空串或 `2..=16` 位偶数长度十六进制 | REALITY 专属 `short-id` |

每个用户至少须提供 `password`、`short-password` 或 `uuid` 之一。凭据校验错误信息不会回显敏感值。

### `traffic-limit` 单位语法

- 纯整数或纯数字字符串：按字节解析。
- 十进制 SI 单位（`1000` 进制，忽略大小写与空格，支持小数）：`B`、`KB`、`MB`、`GB`、`TB`、`PB`。
- 二进制 IEC 单位（`1024` 进制，忽略大小写与空格，支持小数）：`K`/`KiB`、`M`/`MiB`、`G`/`GiB`、`T`/`TiB`、`P`/`PiB`。
- 拒绝 `0`、`0B`、负数、科学计数法（如 `1e5`）、`NaN`/`inf`、未知单位与超出 `u64::MAX` 的值。

### 引用规则与共享额度

| 协议 | 入站引用方式 | 出站引用方式 | 映射字段 |
| --- | --- | --- | --- |
| `http` / `https` / `socks5` / `mixed` | 仅 `users: [{ user: ... }]`（可混用内联项） | `user: ...` | `username`（默认 `name`）+ `short-password`（回退 `password`） |
| `hy2` | 仅 `users: [{ user: ... }]`（可混用内联项） | `user: ...` | `password`（入站写入 `auth`，出站写入 `password`） |
| `ss` / `ss2022` | 仅单账号 `user: ...` | `user: ...` | `password`（SS2022 仍校验算法要求密钥长度） |
| `vless` | 仅 `users: [{ user: ... }]`（允许附加 `transconf-override`） | `user: ...` | `uuid` + 校验/汇总 `transport.config.short-id(s)` |

- 引用语法支持 `user: alice`、`user: { name: alice }`、`user: { id: 7 }` 或 `user: { id: '7' }`（`user` 与 `users` 互斥，且禁止与节点内联 `auth`/`username`/`password`/`short-password`/`uuid` 共存）。
- 入站 `users` 列表禁止重复展开出同一登录身份（相同 `(username, password)`、HY2 `auth` 或 VLESS `uuid`）。
- VLESS `dirtls-reality-vision` / `reality-vision` 入站若未显式声明 `transport.config.short-id(s)`，自动收集引用用户的 `short-id`；存在未设 `short-id` 的用户或内联条目时追加 `""`。若节点已显式配置 `short-id` 或 `short-ids`，任何用户携带列表外的 `short-id` 都会报错（不会隐式放宽白名单）。
- 共享额度：同一用户在多个入站被引用时，TCP 与 UDP 共用同一份上下行合计 `traffic-limit`；TCP 允许消耗最后剩余额度，UDP 按整包计量。出站 `user` 引用仅用于认证，不扣减入站配额。
- 重载或进程内重启时，若 `name`、`id`、`traffic-limit` 均未变化则保留当前累计计量；进程退出后归零（`GET /users` 可查 `upload`、`download`、`limit`、`remaining`、`active`）。

## `api` 块

控制 HTTP/WebSocket REST API 与静态控制面板，完整接口清单见 [Web API](/docs/reference/webapi)。

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enable` | `bool` | `false` | 布尔 | 是否启用 HTTP/WS 控制器 |
| `listen` | `SocketAddr` | `127.0.0.1:19090` | 端口非 `0` 且不与 TCP 入站/DNS 冲突 | 监听地址；启用且为非回环地址时必须设置非空 `secret` |
| `secret` | `string` | 无 | 非回环监听时必填非空 | Bearer 认证密钥（`Authorization: Bearer <token>` 或 WS `?token=`） |
| `ui` | `string` | 无 | 非空路径，相对配置目录解析 | 静态面板目录，挂载于 `/ui`、`/ui/` 与 `/ui/{*path}` |
| `redact-logs` | `bool` | `true` | 布尔 | 是否在日志流与输出中脱敏口令、私钥等敏感凭据 |

### 鉴权、CORS 与 `/ui` 静态目录要点

- **鉴权**：配置非空 `secret` 时，HTTP 请求须携带 `Authorization: Bearer <token>`（常量时间比较）；WebSocket 流接口（`/connections`、`/logs`、`/memory`、`/traffic`、`/capture/ws`）同时支持 URL 编码的 `?token=` 查询参数，二者均提供时优先校验请求头。
- **空 `secret` 限制**：`secret` 为空或未配置时关闭令牌校验，此时带 `Origin` 的请求仅放行 `localhost`、`127.0.0.1`、`[::1]`；无 `Origin` 的请求仅在省略 `Sec-Fetch-Site` 或其值为 `same-origin`/`none` 时放行。建议始终配合回环监听使用。
- **CORS**：中间件使用 `CorsLayer` 允许任意 `Origin`，允许请求头 `Authorization` 与 `Content-Type`，允许对应 REST 方法处理浏览器预检请求。
- **`/ui` 静态服务**：`api.ui` 挂载后免除前端静态资源的 Bearer 令牌校验（REST/WS 接口仍受 `secret` 保护）。无扩展名且不以 `/` 结尾的路径自动回退到 `index.html` 以支持 SPA 路由；内置路径清洗，拒绝 `\0`、`\`、`..` 目录穿越及指向根目录外的符号链接。
- **TLS**：控制器本身仅提供明文 HTTP/WS；如需 HTTPS/WSS，请由前置反向代理终止 TLS 并透传 WebSocket Upgrade 头。

## 完整示例

```yaml
config:
  data-dir: ./data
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
      interval: 12h

perf:
  profile: balanced
  ip-matcher: auto
  domain-matcher: auto
  checksum: auto
  salamander-xor: auto
  gf256-fec: auto

stats:
  persist: false
  users: true
  connections: true
  apps: true

api:
  enable: true
  listen: '127.0.0.1:19090'
  secret: 'replace-with-strong-secret'
  ui: ./ui-web
  redact-logs: true

users:
  - name: alice
    id: 7
    traffic-limit: 10GiB
    username: alice-basic
    short-password: 'replace-short-password'
    password: 'replace-password'
    uuid: '00000000-0000-4000-8000-000000000001'
    short-id: 'a1b2'

inbounds:
  - name: local-mixed
    type: mixed
    listen: '127.0.0.1:17890'
    users:
      - user: alice

outbounds:
  - name: DIRECT
    type: direct
  - name: REJECT
    type: reject

route:
  - 'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve'
  - 'MATCH,DIRECT'
```
