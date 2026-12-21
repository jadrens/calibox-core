---
title: inbounds
sidebar_position: 2
---

# inbounds

`inbounds` 为必填非空数组，定义所有入站监听器。所有入站结构均启用 `deny_unknown_fields` 且禁止 `bind-address`。

## 协议索引

| `type` | 承载 | UDP | 平台 | 文档 |
| --- | --- | :---: | --- | --- |
| `http` | HTTP/1.1、`CONNECT` | 否 | 全平台 | [HTTP](#http) |
| `https` | HTTP/1.1、`CONNECT` over TLS | 否 | 全平台 | [HTTPS](#https) |
| `socks5` | `CONNECT` / `UDP ASSOCIATE` | 是 | 全平台 | [SOCKS5](#socks5) |
| `mixed` | 单端口识别 HTTP 与 SOCKS5 | 是（SOCKS5） | 全平台 | [Mixed](#mixed) |
| `tproxy` | `IP_TRANSPARENT` / `IPV6_TRANSPARENT` | 是 | Linux / Android | [TPROXY](#tproxy) |
| `ss` / `ss2022` | Shadowsocks / SIP022 | 是 | 全平台 | [Shadowsocks](/docs/protocols/shadowsocks/) |
| `hy2` | QUIC / HTTP/3 | 是 | 全平台 | [Hysteria 2](/docs/protocols/hysteria2/) |
| `vless` | VLESS（含 DirTLS / REALITY / XHTTP / ADTP） | 是 | 全平台 | [VLESS / DirTLS](/docs/protocols/dirtls/) |
| `adtp-*` | ADTP（`adtp-udp` / `adtp-ftcp-mimic` / `adtp-ftcp-tun`） | 是 | Linux 等 | [ADTP](/docs/protocols/adtp/) |

## 公共字段

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `name` | `string` | 必填 | 唯一名称，供 `IN-NAME`、`proxy.tun.inbound`、`proxy.system-proxy.inbound` 引用 |
| `type` | `string` | 必填 | 见上表 |
| `listen` | `IP:port` | 必填 | 监听地址；端口 `< 1024` 需 `CAP_NET_BIND_SERVICE` |
| `interface-name` | `string` | — | `1..=15` 字节网卡名，`SO_BINDTODEVICE`；不同网卡可复用同端口（需 `CAP_NET_RAW`） |
| `users` | `array` | 免认证 | 内联 `{ username, password }` 或引用全局 `{ user: <name> }` / `{ user: { id: <id> } }` |

## HTTP

监听 HTTP/1.1 与 `CONNECT` 代理，不支持 UDP。普通请求逐请求独立选路，认证失败返回 `407`，拨号失败返回 `502`（不回退直连）。

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `users[].username` | `string` | 必填（内联） | 禁含 `:` |
| `users[].password` | `string` | 必填（内联） | 非空字符串 |

```yaml
inbounds:
  - name: local-http
    type: http
    listen: '127.0.0.1:17890'
    users:
      - username: app
        password: '<password>'
```

## HTTPS

在 TLS 之上承载 HTTP/1.1 与 `CONNECT` 代理，不支持 UDP。仅 `type: https` 允许 `tls` 字段。

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `tls.cert` | `string` | 必填 | 证书链 PEM 路径，相对 YAML 目录解析 |
| `tls.key` | `string` | 必填 | 私钥 PEM 路径，相对 YAML 目录解析 |
| `users[].username` | `string` | 必填（内联） | 禁含 `:` |
| `users[].password` | `string` | 必填（内联） | 非空字符串 |

```yaml
inbounds:
  - name: local-https
    type: https
    listen: '127.0.0.1:17892'
    tls:
      cert: ./certs/fullchain.pem
      key: ./certs/key.pem
```

## SOCKS5

支持 TCP `CONNECT` 与 `UDP ASSOCIATE`。握手超时 `30s`；单控制连接最多 `64` 个 UDP 目标会话，空闲 `60s` 回收。

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `users[].username` | `string` | 必填（内联） | `1..=255` 字节 |
| `users[].password` | `string` | 必填（内联） | `1..=255` 字节 |

```yaml
inbounds:
  - name: local-socks
    type: socks5
    listen: '127.0.0.1:17891'
    users:
      - username: app
        password: '<password>'
```

## Mixed

单端口按首字节 `0x05` 识别 SOCKS5（含 `UDP ASSOCIATE`），其余按 HTTP/1.1 处理。

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `users[].username` | `string` | 必填（内联） | 禁含 `:`，且 `1..=255` 字节 |
| `users[].password` | `string` | 必填（内联） | `1..=255` 字节 |

```yaml
inbounds:
  - name: local-mixed
    type: mixed
    listen: '127.0.0.1:17897'
    users:
      - username: app
        password: '<password>'
```

## TPROXY

仅 Linux / Android 支持，启用 `IP_TRANSPARENT` / `IPV6_TRANSPARENT` 与 `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR`，需 `CAP_NET_ADMIN`。其他平台 `--check` 直接报错。

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `enable-tcp` | `bool` | `true` | TCP 透明代理；与 `enable-udp` 至少开一项 |
| `enable-udp` | `bool` | `true` | UDP 透明代理 |
| `max-udp-sessions` | `usize` | `2048` | 最大并发 UDP 会话数（`>= 1`） |
| `enable-endpoint-independent-nat` | `bool` | `false` | 直连 IP 目标的 UDP 会话启用 Fullcone NAT |

约束：

- 目标端口等于监听端口且 IP 为监听/回环/未指定/本机地址时判为自环拒绝。
- UDP 透明回包套接字自动设置 `SO_MARK`（套接字池上限 `256`）。
- 命中无配额、无 `dialer-proxy` 的 `DIRECT` 或 `dirtls-reality-vision` 时直接执行 Linux `splice(2)` 零拷贝。

```yaml
inbounds:
  - name: local-tproxy
    type: tproxy
    listen: '127.0.0.1:17899'
    enable-tcp: true
    enable-udp: true
    max-udp-sessions: 2048
    enable-endpoint-independent-nat: false
```

配合 `nftables` 需自行维护 `ip rule` / `ip route local 0.0.0.0/0 dev lo` 与 `tproxy` 规则，并放行匹配 `routing-mark` 的出站流量。
