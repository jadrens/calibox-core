---
title: inbounds / 入站
sidebar_position: 14
---

# inbounds / 入站

```yaml
inbounds:
  - name: local-mixed
    type: mixed
    listen: '127.0.0.1:17897'
    interface-name: eth0
    users:
      - username: my-username
        password: my-password
```

`inbounds` 为必填非空数组，定义所有入站监听器。所有入站均启用 `deny_unknown_fields` 且禁止 `bind-address`。

| `type` | 文档 |
| --- | --- |
| `http` / `https` / `socks5` / `mixed` / `tproxy` | 本页下方各节 |
| `ss` / `ss2022` | [Shadowsocks](/docs/protocols/shadowsocks/) |
| `hy2` | [Hysteria 2](/docs/protocols/hysteria2/) |
| `vless` | [VLESS / DirTLS](/docs/protocols/dirtls/) |
| `adtp-*` | [ADTP](/docs/protocols/adtp/) |

## 公共字段

**`name`**: `string`

必填。唯一入站名称，供 `IN-NAME`、`proxy.tun.inbound`、`proxy.system-proxy.inbound` 引用。

**`type`**: `string`

必填。协议类型：`http` | `https` | `socks5` | `mixed` | `tproxy` | `ss` | `ss2022` | `hy2` | `vless`。

**`listen`**: `string`

必填。监听 `IP:port`。端口 `< 1024` 需 `CAP_NET_BIND_SERVICE`。

**`interface-name`**: `string`

可选。`1..=15` 字节网卡名，调用 `SO_BINDTODEVICE`（需 `CAP_NET_RAW`）；不同网卡可复用同端口。

**`users`**: \[[UserObject](#userobject)\]

可选。入站认证列表；省略则免认证。

### UserObject

```yaml
inbounds:
  - # ...
    users:
      - username: my-username
        password: my-password
      # 或引用全局 users
      - user: alice
      - user: { id: 7 }
```

**`username`**: `string`

内联认证用户名（与 `user` 互斥）。

**`password`**: `string`

内联认证口令（与 `user` 互斥）。

**`user`**: `string` | `{ name: string }` | `{ id: string | uint64 }`

引用顶层 `users` 中已定义的用户。

## HTTP

```yaml
inbounds:
  - name: local-http
    type: http
    listen: '127.0.0.1:17890'
    users:
      - username: my-username
        password: my-password
```

HTTP/1.1 与 `CONNECT` 代理，不支持 UDP。普通请求逐请求独立选路；认证失败返回 `407`，拨号失败返回 `502`（不回退直连）。

**`users`**: \[[UserObject](#userobject)\]

可选。Basic 认证用户列表。内联 `username` 禁含 `:`，`password` 非空。

## HTTPS

```yaml
inbounds:
  - name: local-https
    type: https
    listen: '127.0.0.1:17892'
    tls:
      cert: ./certs/fullchain.pem
      key: ./certs/key.pem
    users:
      - username: my-username
        password: my-password
```

TLS 封装的 HTTP/1.1 与 `CONNECT` 代理，不支持 UDP。仅 `type: https` 允许 `tls` 字段。

**`tls`**: [TlsObject](#tlsobject)

必填。服务端证书与私钥配置。

**`users`**: \[[UserObject](#userobject)\]

可选。Basic 认证用户列表。内联 `username` 禁含 `:`，`password` 非空。

### TlsObject

```yaml
tls:
  cert: ./certs/fullchain.pem
  key: ./certs/key.pem
```

**`cert`**: `string`

必填。服务端证书链 PEM 文件路径，相对 YAML 目录解析。

**`key`**: `string`

必填。服务端私钥 PEM 文件路径，相对 YAML 目录解析。

## SOCKS5

```yaml
inbounds:
  - name: local-socks
    type: socks5
    listen: '127.0.0.1:17891'
    users:
      - username: my-username
        password: my-password
```

支持 TCP `CONNECT` 与 `UDP ASSOCIATE`。握手超时 `30s`；单控制连接最多 `64` 个 UDP 目标会话，空闲 `60s` 回收。

**`users`**: \[[UserObject](#userobject)\]

可选。RFC 1929 认证用户列表。内联 `username` 与 `password` 均限 `1..=255` 字节。

## Mixed

```yaml
inbounds:
  - name: local-mixed
    type: mixed
    listen: '127.0.0.1:17897'
    users:
      - username: my-username
        password: my-password
```

单端口按首字节 `0x05` 识别 SOCKS5（含 `UDP ASSOCIATE`），其余按 HTTP/1.1 处理。

**`users`**: `[UserObject]`

可选。内联 `username` 禁含 `:` 且限 `1..=255` 字节，`password` 限 `1..=255` 字节。

## TPROXY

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

仅 Linux / Android 支持，启用 `IP_TRANSPARENT` / `IPV6_TRANSPARENT` 与 `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR`。需 `CAP_NET_ADMIN`，其他平台 `--check` 直接报错。

> 注意：配合 `nftables` 需自行维护 `ip rule`、`ip route local 0.0.0.0/0 dev lo` 与 `tproxy` 规则，并放行匹配 `routing-mark` 的出站流量。

**`enable-tcp`**: `bool`

默认 `true`。TCP 透明代理开关，与 `enable-udp` 至少开启一项。

**`enable-udp`**: `bool`

默认 `true`。UDP 透明代理开关。回包套接字自动设置 `SO_MARK`（套接字池上限 `256`）。

**`max-udp-sessions`**: `usize`

默认 `2048`。最大并发 UDP 会话数（`>= 1`）。

**`enable-endpoint-independent-nat`**: `bool`

默认 `false`。直连 IP 目标的 UDP 会话是否启用 Fullcone NAT。

目标端口等于监听端口且 IP 为监听/回环/未指定/本机地址时判为自环拒绝。命中无配额、无 `dialer-proxy` 的 `DIRECT` 或 `dirtls-reality-vision` 时走 Linux `splice(2)` 零拷贝。
