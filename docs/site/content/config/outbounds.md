---
title: outbounds / 出站
sidebar_position: 15
---

# outbounds / 出站

```yaml
outbounds:
  - name: corp-socks
    type: socks5
    server: proxy.example.org
    port: 1080
    interface-name: eth0
    bind-address: ['198.51.100.2', '2001:db8::2']
    routing-mark: 2026
    dialer-proxy: DIRECT
    allowed-dialer-group: [pool]
```

`outbounds` 定义出站节点列表。`DIRECT` 与 `REJECT` 始终内置（省略时仍可被规则、策略组或 `dialer-proxy` 引用），也允许同名覆盖。

| `type` | 文档 |
| --- | --- |
| `direct` / `reject` / `http` / `https` / `socks5` | 本页下方各节 |
| `ss` / `ss2022` | [Shadowsocks](/docs/protocols/shadowsocks/) |
| `hy2` | [Hysteria 2](/docs/protocols/hysteria2/) |
| `vless` | [VLESS / DirTLS](/docs/protocols/dirtls/) |
| `adtp-*` | [ADTP](/docs/protocols/adtp/) |

## 公共字段

**`name`**: `string`

必填。唯一节点名称。

**`type`**: `string`

必填。出站协议类型：`direct` | `reject` | `http` | `https` | `socks5` | `ss` | `ss2022` | `hy2` | `vless`。

**`server`**: `string`

代理出站必填。上游服务器域名或无方括号 IP。

**`port`**: `u16`

代理出站必填。范围 `1..=65535`。

**`interface-name`**: `string`

可选（除 `reject`）。`1..=15` 字节网卡名，`SO_BINDTODEVICE`（需 `CAP_NET_RAW`）。

**`bind-address`**: `string` | `[string]`

可选（除 `reject`）。单播源 IP 或 `[ipv4, ipv6]` 双栈数组；单栈时严格过滤目标地址族，无同族地址返回 `AddrNotAvailable`。

**`routing-mark`**: `u32`

可选（除 `reject`）。覆盖进程级 `SO_MARK`（`1..=2147483647`）。

**`dialer-proxy`**: `string`

可选。前置出站名或 `dialer` 组名；省略则本机直拨。禁填 `null`；`direct`、`reject` 与 `adtp-*` 出站禁设。详见 [groups / 组](/docs/config/group/#dialer-proxy-与-allowed-dialer-group)。

**`allowed-dialer-group`**: `[string]`

可选。限定 `PUT /dialers/{name}` 可切换的 `dialer` 组白名单；`[]` 禁止动态覆盖；省略则允许全部 `dialer` 组。禁填 `null`。

> 注意：外部 `tcp-plug-sip003` 出站不支持 `interface-name`、`bind-address` 与 `dialer-proxy`。

## Direct

```yaml
outbounds:
  - name: DIRECT
    type: direct
    enable-tfo: false
    happy-eyeballs:
      enable: true
      try-delay-ms: 250
      enable-prioritize-ipv6: true
      interleave: 1
      max-concurrent-try: 4
```

直连物理套接字。解析顺序：`dns.hosts` → `dns.ns`（空则系统解析器），自动过滤 Fake-IP 网段。同名覆盖 `DIRECT` 为代理节点时，未设 `dialer-proxy` 的其他出站仍直拨物理套接字，不产生环路。

**`enable-tfo`**: `bool`

默认 `false`。Linux / Android 启用 `TCP_FASTOPEN_CONNECT`。

**`happy-eyeballs`**: [HappyEyeballsObject](#happyeyeballsobject)

可选。RFC 8305 双栈并发拨号参数，默认启用。

### HappyEyeballsObject

```yaml
happy-eyeballs:
  enable: true
  try-delay-ms: 250
  enable-prioritize-ipv6: true
  interleave: 1
  max-concurrent-try: 4
```

**`enable`**: `bool`

默认 `true`。设为 `false` 时改为串行拨号并忽略其余子字段。

**`try-delay-ms`**: `u64`

默认 `250`。范围 `10..=5000`，并发尝试间隔（ms）。

**`enable-prioritize-ipv6`**: `bool`

可选。显式指定优先 IPv6 或 IPv4；省略时跟随 `dns.prefer`。

**`interleave`**: `usize`

默认 `1`。范围 `1..=8`，首轮连续交错的同族地址数。

**`max-concurrent-try`**: `usize`

默认 `4`。范围 `1..=16`，单次建连最大并发尝试数。

## Reject

```yaml
outbounds:
  - name: REJECT
    type: reject
```

丢弃连接，TCP / UDP 均直接返回 `route rejected`。不接受任何私有或绑定字段。

## HTTP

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

上游 HTTP/1.1 `CONNECT` 代理出站，不支持 UDP。

**`auth`**: [AuthObject](#authobject)

可选。Basic 认证凭据，与 `user` 互斥。

**`user`**: `string` | `object`

可选。引用顶层 `users`，与 `auth` 互斥。

### AuthObject

```yaml
auth:
  username: app
  password: '<password>'
```

**`username`**: `string`

必填。认证用户名。

**`password`**: `string`

必填。认证口令。

## HTTPS

```yaml
outbounds:
  - name: corp-https
    type: https
    server: proxy.example.org
    port: 8443
    auth:
      username: app
      password: '<password>'
    tls:
      server-name: proxy.example.org
      ca-file: ./certs/ca.pem
```

TLS 封装的上游 HTTP/1.1 `CONNECT` 代理出站，不支持 UDP。

**`auth`**: [AuthObject](#authobject)

可选。Basic 认证凭据，与 `user` 互斥。

**`user`**: `string` | `object`

可选。引用顶层 `users`，与 `auth` 互斥。

**`tls`**: [TlsObject](#tlsobject)

可选。客户端 TLS 参数。

### TlsObject

```yaml
tls:
  server-name: proxy.example.org
  ca-file: ./certs/ca.pem
```

**`server-name`**: `string`

可选。TLS SNI 与证书校验主机名；省略时取 `server`。

**`ca-file`**: `string`

可选。自定义根证书 PEM 路径（相对 YAML 目录），追加到内置 WebPKI 根证书。

## SOCKS5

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

上游 SOCKS5 代理出站，支持 TCP `CONNECT` 与 `UDP ASSOCIATE`。经 `dialer-proxy` 使用 UDP 时，前置节点须支持 UDP。

**`auth`**: [AuthObject](#authobject)

可选。RFC 1929 认证凭据，与 `user` 互斥。

**`user`**: `string` | `object`

可选。引用顶层 `users`，与 `auth` 互斥。
