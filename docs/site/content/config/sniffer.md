---
title: sniffer / 嗅探
sidebar_position: 11
---

# sniffer / 嗅探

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
  force-domain: ['+.example.org']
  skip-domain: ['*.push.example.com']
  skip-src-address: ['192.168.0.3/32']
  skip-dst-address: ['192.168.0.4/32']
```

从新建 TCP 连接与 UDP 会话首包提取域名（HTTP `Host`、TLS SNI、QUIC Initial SNI），用于路由匹配与可选目标覆盖。

**`enable`**: `bool`

默认 `false`。总开关，可经 `PATCH /configs` 修改 `sniffing`。

**`enable-parse-pure-ip`**: `bool`

默认 `true`。是否嗅探纯 IP 目标。

**`enable-force-dns-mapping`**: `bool`

默认 `true`。是否对 Fake-IP 还原的连接继续嗅探。

**`enable-override-destination`**: `bool`

默认 `true`。嗅探域名是否覆盖实际出站目标。

**`timeout`**: `u64`

默认 `100`。范围 `1..=10000` ms，首包嗅探总截止时间。

**`sniff`**: `{ http?, tls?, quic? }`

可选。省略且 `enable: true` 时启用默认三协议；显式声明时**仅启用已声明且 `ports` 非空的协议**。

**`force-domain`**: `[string]`

默认 `[]`。精确、`*.` 单层、`+.` 后缀；强制重新嗅探。

**`skip-domain`**: `[string]`

默认 `[]`。跳过入站域名与嗅探结果。

**`skip-src-address` / `skip-dst-address`**: `[string]`

默认 `[]`。IP 或 CIDR，跳过嗅探。

### SniffProtocolObject

```yaml
sniffer:
  sniff:
    tls:
      ports: [443, 8443]
      enable-override-destination: true
```

**`ports`**: `[u16 | string]`

端口整数或 `'start-end'` 闭区间（`1..=65535`）。

**`enable-override-destination`**: `bool`

可选。覆盖顶层 `enable-override-destination`。

## 默认协议与执行顺序

| 协议 | 默认端口 | 缓冲上限 | 说明 |
| --- | --- | --- | --- |
| `http` | `[80, '8080-8880']` | 8 KiB（总 16 KiB） | HTTP/1.x `Host` 头，忽略 IP 字面量 |
| `tls` | `[443, 8443]` | 16 KiB | 单/多记录 `ClientHello` SNI |
| `quic` | `[443, 8443]` | 4 个数据报 | QUIC v1/v2 Initial 解密 `CRYPTO` 帧 SNI |

执行顺序：DNS 劫持 → Fake-IP 反查 → `skip-*` 过滤 → 嗅探决策 → `route` 匹配。

- 服务端先发协议（如 SSH）误入嗅探端口时会等待一次 `timeout`。
- `GET /connections` 中 `metadata.host` 为出站目标，`metadata.sniffHost` 为嗅探结果。
