---
title: 协议嗅探
sidebar_position: 3
---

# 协议嗅探

`sniffer` 从新建 TCP 连接与 UDP 会话的初始负载中提取真实域名（TLS SNI、HTTP `Host`、QUIC Initial SNI），用于路由匹配与可选出站目标覆盖。

## 参数表

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| --- | --- | --- | --- | --- |
| `enable` | `bool` | `false` | 布尔 | 协议嗅探总开关（可在运行期通过 `PATCH /configs` 修改 `sniffing`） |
| `enable-parse-pure-ip` | `bool` | `true` | 布尔 | 是否嗅探无域名元数据的纯 IP 目标连接 |
| `enable-force-dns-mapping` | `bool` | `true` | 布尔 | 是否对由 Fake-IP 还原出域名的连接继续执行嗅探校准 |
| `enable-override-destination` | `bool` | `true` | 布尔 | 嗅探成功后是否默认用嗅探域名覆盖实际出站目标 |
| `timeout` | `uint64` | `100` | `1..=10000`（毫秒） | 首包嗅探总截止时间，后续分片共用同一截止时间 |
| `sniff` | `object` | 省略时启用默认三协议 | 可含 `http` / `tls` / `quic` | 显式声明时**仅启用已声明且 `ports` 非空的协议** |
| `sniff.<proto>.ports` | `array` | 见下表 | 单端口整数或 `'start-end'` 闭区间字符串，端口 `1..=65535` | 启用嗅探的目标端口列表 |
| `sniff.<proto>.enable-override-destination` | `bool` | 继承顶层 | 可选布尔 | 单独覆盖该协议的目标覆盖策略 |
| `force-domain` | `string[]` | `[]` | 精确、`*.` 单层、`+.` 后缀 | 即使已有域名也强制触发嗅探的域名模式 |
| `skip-domain` | `string[]` | `[]` | 精确、`*.` 单层、`+.` 后缀 | 同时跳过入站域名与嗅探结果的匹配模式 |
| `skip-src-address` | `string[]` | `[]` | 单 IP 或 CIDR | 跳过嗅探的客户端源地址列表 |
| `skip-dst-address` | `string[]` | `[]` | 单 IP 或 CIDR | 跳过嗅探的目标地址列表 |

### 默认协议端口（省略 `sniff` 时生效）

| 协议 | 默认 `ports` | 提取来源 |
| --- | --- | --- |
| `http` | `[80, '8080-8880']` | HTTP/1.x 请求行与 `Host` 请求头（忽略端口与 IP 字面量） |
| `tls` | `[443, 8443]` | 单记录与多记录分片 TLS `ClientHello` 中的 `server_name`（SNI） |
| `quic` | `[443, 8443]` | QUIC v1（RFC 9001）与 v2（RFC 9369）Initial 包解密后重组的 `CRYPTO` 帧中的 ClientHello SNI |

## 协议嗅探行为与缓冲限制

| 协议 | 缓冲上限 | 解析与失败回退行为 |
| --- | --- | --- |
| TCP / `tls` | 16 KiB | 跨多 TLS Record 分片重组 ClientHello；超上限、非 TLS、超时或提前半关闭时按原目标选路，缓冲数据按序完整转发一次 |
| TCP / `http` | 前 8 KiB（总 TCP 缓冲 16 KiB） | 仅解析 HTTP/1.x 请求头；`Host` 为 IP 字面量或非法域名时放弃嗅探 |
| UDP / `quic` | 最多 4 个初始数据报 | 按 DCID 派生 Initial 密钥、去头保护并 AEAD 解密后重组 `CRYPTO` 帧；命中、判定不匹配、达 4 包上限或超时后按选路建立会话，缓冲包按序全部发送一次，后续包沿用同一出站 |

注意事项：

- 服务端先发协议（如 SSH、SMTP）的流量若误入嗅探端口，可能触发一次 `sniffer.timeout` 等待后再放行。
- 对符合嗅探条件的 TCP 连接，入站可先向客户端确认建连再读取首包进行嗅探选路；此时若后续命中 `REJECT` 或拨号失败，将关闭已确认的连接。
- 嗅探结果若命中 `skip-domain`、为空或属于 IP 字面量，则丢弃该嗅探域名并回退原始目标。

## 覆盖策略与可观测字段

- `enable-override-destination: true`（默认）：嗅探得到的域名同时用于路由匹配与实际出站目标。
- `enable-override-destination: false`（可在全局或单协议上设置）：嗅探域名**仅参与路由匹配**，实际出站仍使用原始 IP 或 Fake-IP 还原域名。
- 即使启用覆盖，原有真实 IP 仍可参与 `IP-CIDR` / `GEOIP` 等 IP 规则，按 `route` 顺序取首条命中。
- `GET /connections` 中：`metadata.host` 显示实际出站目标；`metadata.sniffHost` 显示嗅探到的域名（未命中时为空字符串 `""`）。

## 域名模式与地址过滤

`force-domain` 与 `skip-domain` 忽略 ASCII 大小写和末尾根点，支持三种模式：

- `example.org`：精确匹配。
- `*.example.org`：单层子域通配（匹配 `a.example.org`，不匹配 `example.org` 与 `a.b.example.org`）。
- `+.example.org`：后缀匹配（同时匹配 `example.org` 与任意层子域）。

`skip-src-address` 与 `skip-dst-address` 支持单个 IPv4/IPv6 或 CIDR（如 `198.51.100.3/32`、`2001:db8::/48`）。

## 与 Fake-IP 及 DNS 劫持的交互顺序

1. **DNS 劫持优先**：TCP 与 UDP 的 53 端口 DNS 接管（`dns.enable-dns-hijack` 或 TUN 本机/对端 DNS）始终优先于 `sniffer`，不会对被接管的 DNS 查询做嗅探。
2. **Fake-IP 反查**：启用内置 DNS 时，核心先用 `dns.restore` 将 Fake-IP 池地址反查为原始域名。
3. **过滤检查**：检查 `skip-src-address`、`skip-dst-address` 与 `skip-domain`。
4. **决定是否嗅探**：
   - 目标为纯 IP：受 `enable-parse-pure-ip` 控制。
   - 目标由 Fake-IP 还原出域名：受 `enable-force-dns-mapping` 或 `force-domain` 控制。
   - 已有普通域名：仅当命中 `force-domain` 时重新嗅探。
5. **路由匹配与出站**：合并嗅探域名、原始真实 IP 与还原域名，进入 `route` 顺序匹配。

## 完整示例

```yaml
sniffer:
  enable: true
  enable-parse-pure-ip: true
  enable-force-dns-mapping: true
  enable-override-destination: true
  timeout: 100
  sniff:
    http:
      ports: [80, '8080-8880']
      enable-override-destination: false
    tls:
      ports: [443, 8443]
      enable-override-destination: true
    quic:
      ports: [443, 8443]
      enable-override-destination: true
  force-domain:
    - '+.example.org'
  skip-domain:
    - '*.push.example.com'
  skip-src-address:
    - '198.51.100.3/32'
  skip-dst-address:
    - '203.0.113.4/32'
```
