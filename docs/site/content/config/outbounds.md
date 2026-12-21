---
title: outbounds
sidebar_position: 3
---

# outbounds

`outbounds` 定义出站节点列表。`DIRECT` 与 `REJECT` 始终内置（即使 `outbounds` 省略也可在 `route` / `groups` / `dialer-proxy` 中引用），也可同名覆盖。

## 协议索引

| `type` | TCP | UDP | 文档 |
| --- | :---: | :---: | --- |
| `direct` | 是 | 是 | [Direct](#direct) |
| `reject` | — | — | [Reject](#reject) |
| `http` | 是 | 否 | [HTTP](#http) |
| `https` | 是 | 否 | [HTTPS](#https) |
| `socks5` | 是 | 是 | [SOCKS5](#socks5) |
| `ss` / `ss2022` | 是 | 是（原生 / UoT） | [Shadowsocks](/docs/protocols/shadowsocks/) |
| `hy2` | 是 | 是（QUIC Datagram） | [Hysteria 2](/docs/protocols/hysteria2/) |
| `vless` | 是 | 是（XUDP） | [VLESS / DirTLS](/docs/protocols/dirtls/) |
| `adtp-*` | — | — | 作为 `ss`/`ss2022`/`vless` 载体，见 [ADTP](/docs/protocols/adtp/) |

## 公共字段

除 `reject` 外所有出站均支持以下绑定字段；代理出站另支持 `server`、`port` 与链式拨号字段：

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `name` | `string` | 必填 | 唯一节点名 |
| `type` | `string` | 必填 | 见上表 |
| `server` | `string` | 必填（代理） | 域名或无方括号 IP |
| `port` | `u16` | 必填（代理） | `1..=65535` |
| `interface-name` | `string` | — | `1..=15` 字节网卡名（`SO_BINDTODEVICE`，需 `CAP_NET_RAW`） |
| `bind-address` | `string` / `string[]` | — | 单播源 IP 或 `[ipv4, ipv6]`；单栈时严格过滤目标地址族，无同族返回 `AddrNotAvailable` |
| `routing-mark` | `u32` | 继承进程级 | `1..=2147483647`（Linux `SO_MARK`） |
| `dialer-proxy` | `string` | —（直拨） | 前置出站或 `dialer` 组名；禁 `null`；`direct`/`reject`/`adtp-*` 禁设 |
| `allowed-dialer-group` | `string[]` | 全部 `dialer` 组 | `PUT /dialers/{name}` 授权白名单；`[]` 禁止覆盖；禁 `null` |

- 链式拨号细节与兼容矩阵见 [groups 与 route](/docs/config/routing/#dialer-proxy-与-allowed-dialer-group)。
- 外部 `tcp-plug-sip003` 出站不支持 `interface-name`、`bind-address` 与 `dialer-proxy`。

## Direct

直连物理套接字。解析域名顺序：`dns.hosts` → `dns.ns`（空则系统解析器），自动过滤 Fake-IP 网段。同名覆盖 `DIRECT` 为代理节点时，未设 `dialer-proxy` 的其他出站仍走物理套接字直拨，不会产生环路。

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `enable-tfo` | `bool` | `false` | Linux/Android 启用 `TCP_FASTOPEN_CONNECT` |
| `happy-eyeballs.enable` | `bool` | `true` | RFC 8305 双栈并发拨号；`false` 串行且忽略其余子项 |
| `happy-eyeballs.try-delay-ms` | `u64` | `250` | `10..=5000`，并发尝试间隔（ms） |
| `happy-eyeballs.enable-prioritize-ipv6` | `bool` | 随 `dns.prefer` | 显式优先 IPv6 或 IPv4 |
| `happy-eyeballs.interleave` | `usize` | `1` | `1..=8`，首轮连续交错同族地址数 |
| `happy-eyeballs.max-concurrent-try` | `usize` | `4` | `1..=16`，最大并发尝试数 |

```yaml
outbounds:
  - name: DIRECT
    type: direct
    enable-tfo: false
    happy-eyeballs:
      enable: true
      try-delay-ms: 250
      interleave: 1
      max-concurrent-try: 4
```

## Reject

丢弃连接，不接受任何私有或绑定字段，TCP/UDP 直接返回 `route rejected`。

```yaml
outbounds:
  - name: REJECT
    type: reject
```

## HTTP

上游 HTTP/1.1 `CONNECT` 代理出站，不支持 UDP。

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `auth` | `{ username, password }` | 免认证 | Basic 认证凭据；与 `user` 互斥 |
| `user` | `string` / `object` | — | 引用全局 `users` |

```yaml
outbounds:
  - name: corp-http
    type: http
    server: proxy.example.org
    port: 8080
    auth:
      username: app
      password: '<password>'
```

## HTTPS

TLS 封装的上游 HTTP/1.1 `CONNECT` 代理出站，不支持 UDP。

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `auth` | `{ username, password }` | 免认证 | Basic 认证凭据；与 `user` 互斥 |
| `user` | `string` / `object` | — | 引用全局 `users` |
| `tls.server-name` | `string` | `server` | SNI 与证书校验名 |
| `tls.ca-file` | `string` | 内置 WebPKI | 追加信任的 CA PEM 路径 |

```yaml
outbounds:
  - name: corp-https
    type: https
    server: proxy.example.org
    port: 8443
    tls:
      server-name: proxy.example.org
      ca-file: ./certs/ca.pem
```

## SOCKS5

上游 SOCKS5 代理出站，支持 TCP `CONNECT` 与 `UDP ASSOCIATE`。经 `dialer-proxy` 使用 UDP 时，前置节点须支持 UDP。

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `auth` | `{ username, password }` | 免认证 | RFC 1929 凭据；与 `user` 互斥 |
| `user` | `string` / `object` | — | 引用全局 `users` |

```yaml
outbounds:
  - name: corp-socks
    type: socks5
    server: proxy.example.org
    port: 1080
    auth:
      username: app
      password: '<password>'
```
