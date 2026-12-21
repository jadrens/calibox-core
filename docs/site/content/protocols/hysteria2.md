---
title: Hysteria 2
sidebar_position: 3
---

# Hysteria 2

```yaml
# 服务端
inbounds:
  - name: hy2-in
    type: hy2
    listen: '0.0.0.0:443'
    users: [{ auth: '<password>' }]
    enable-udp: true
    udp-idle-timeout: 60
    enable-zero-rtt: false
    hop-ports: '20000-20010'
    tls:
      alpn: [h3]
      certs:
        - { cert-file: ./certs/fullchain.pem, key-file: ./certs/key.pem }
    security:
      type: obfs
      config: { type: salamander, password: '<obfs-password>', max-packet-size: 1350 }
    quic:
      congestion: brutal
      brutal: { up: 100 Mbps, down: 50 Mbps }

# 客户端
outbounds:
  - name: edge-hy2
    type: hy2
    server: edge.example.org
    port: 443
    password: '<password>'
    sni: edge.example.org
    enable-udp: true
    enable-zero-rtt: false
    ports: '443,20000-20010'
    hop-interval: 30
    security:
      type: obfs
      config: { type: salamander, password: '<obfs-password>', max-packet-size: 1350 }
    quic:
      congestion: brutal
      brutal: { up: 50 Mbps, down: 100 Mbps, disable-loss-compensation: false }
```

Hysteria 2（`calibox-hy2`）基于 QUIC / HTTP/3（`xray-quinn`、`xray-h3`、`shaped-rustls`），全业务经 UDP 承载。

**`users`**: `[object]`

入站必填。每项 `{ auth: '<口令>' }` 或引用全局 `user`。

**`server` / `port` / `password`**: `string` / `u16` / `string`

出站必填。直拨域名经 `dns.proxy-ns` 解析；`password` 可由全局 `user` 替代。

**`enable-udp`**: `bool`

默认 `true`。允许 QUIC Datagram 转发 UDP。

**`udp-idle-timeout`**: `u64`

入站，默认 `60`。`0`（取 60）或 `2..=600` 秒。

**`enable-zero-rtt`**: `bool`

默认 `false`。单早期流上限 `64 KiB`；开启时出站自动关闭 Chrome Parrot。

**`ports` / `hop-interval`**: `string` / `u64`

出站可选。端口跳跃目标集合与切换间隔（`>= 5` 秒，默认 `30`）；链式拨号下不支持。

**`hop-ports`**: `string`

入站可选。附加监听跳跃 UDP 端口（最多展开 `256` 个套接字）。

## TLS 配置

> 注意：入站 TLS 字段位于 `tls:` 子块下；出站 TLS 字段直接位于节点顶层。

```yaml
# 入站
inbounds:
  - # ...
    tls:
      alpn: [h3]
      client-ca-file: ./certs/client-ca.pem
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
          server-names: [a.example.org, '*.a.example.org']

# 出站
outbounds:
  - # ...
    sni: hy2.example.org
    ca: ./certs/ca.pem
    alpn: [h3]
    client-cert-file: ./certs/client.pem
    client-key-file: ./certs/client.key
    ech-config: '<base64-ech-config-list>'
    disable-cert-verify: false
    pin-sha256: '<leaf-cert-sha256-hex>'
```

**入站 `tls.certs`**: 必填非空，`cert-file`/`key-file` 或内联 `cert`/`key` 互斥，可选 `server-names`。

**入站 `tls.alpn`**: 默认 `['h3']`。

**入站 `tls.client-ca-file` / `client-ca`**: 可选，开启 mTLS（二者互斥）。

**出站 `sni`**: 可选，省略取 `server`。

**出站 `ca`**: 可选，自定义根证书 PEM（与 `disable-cert-verify: true` 互斥）。

**出站 `alpn`**: 默认 `['h3']`。

**出站 `client-cert(-file)` / `client-key(-file)`**: 可选，mTLS 客户端证书与私钥，须成对。

**出站 `ech-config`**: 可选，启用后自动关闭 Chrome Parrot。

**出站 `disable-cert-verify`**: 默认 `false`。

**出站 `pin-sha256`**: 可选，叶证书 DER SHA-256 指纹。

## QuicObject

```yaml
quic:
  congestion: bbr
  bbr-profile: standard
  init-stream-receive-window: 1048576
  max-stream-receive-window: 1048576
  init-connection-receive-window: 8388608
  max-connection-receive-window: 8388608
  max-idle-timeout: 30
  keep-alive-period: 10
  max-incoming-streams: 128
  cwnd: 32
  udp-mtu: 1350
  disable-path-mtu-discovery: false
  disable-gso: false
  disable-chrome-parrot: false
```

**`congestion`**: `string`

默认 `bbr`。可选：`bbr` | `cubic` | `reno` | `brutal` | `force-brutal`。

**`bbr-profile`**: `string`

默认 `standard`（仅 `bbr`）。可选：`standard` | `aggressive` | `conservative`。

**`brutal`**: `BrutalObject`

仅 `brutal` / `force-brutal` 有效，不可与 `cwnd` 同用。

**`init-stream-receive-window` / `max-stream-receive-window`**: `u64`

默认 `8 MiB`（`0` 或 `>= 16384`）。

**`init-connection-receive-window` / `max-connection-receive-window`**: `u64`

默认 `20 MiB`（`0` 或 `>= 16384`）。

**`max-idle-timeout`**: `u64`

默认 `30`（`4..=120` 秒）。

**`keep-alive-period`**: `u64`

默认 `10`（`0` 关闭或 `2..=60` 秒）。

**`max-incoming-streams`**: `u32`

`0` 或 `8..=1073741824`。

**`cwnd`**: `u64`

默认 `0`（`4..=20000` 包，禁与 `brutal`/`force-brutal` 同用）。

**`udp-mtu`**: `u16`

默认 `0`（`1200..=1452`；开 `obfs` 上限为 `min(max-packet-size, 1452) - 8`）。

**`disable-path-mtu-discovery` / `disable-gso`**: `bool`

默认 `false`。开 `obfs` 时强制关闭 GSO。

**`disable-chrome-parrot`**: `bool`

出站默认 `false`（启用模拟）；入站禁设 `false`。开 0-RTT 或 `ech-config` 时自动关闭。

### BrutalObject

```yaml
quic:
  congestion: brutal
  brutal:
    up: 100 Mbps
    down: 50 Mbps
    disable-loss-compensation: false
```

**`up` / `down`**: `string`

1024 进制，`>= 0.5 Mbps`。`brutal` 取 `min(本端 up, 对端 down)`；`force-brutal` 忽略对端。

**`disable-loss-compensation`**: `bool`

默认 `false`（开启丢包补偿，上限 `+25%`）。

## SecurityObject

```yaml
# 变体 1：Salamander 混淆（双端）
security:
  type: obfs
  config:
    type: salamander
    password: '<obfs-password>'
    max-packet-size: 1350

# 变体 2：HTTP/3 伪装（仅入站）
security:
  type: masque
  config:
    type: proxy   # 可选：'404' | string | file | proxy
    url: 'http://127.0.0.1:1444'
    enable-rewrite-host: false
    enable-x-forwarded: false
    disable-cert-verify: false
```

**`type`**: `string`

默认 `none`。可选：`none` | `obfs` | `masque`（仅入站）。

**`config`（`obfs`）**: `type: salamander`、`password`（`4..=4096B`）、`max-packet-size`（可选 `1208..=65507`）。

**`config`（`masque`）**: `type: '404'`、`string`（`content`、`status-code`、`headers`）、`file`（`dir`）、`proxy`（`url`、`enable-rewrite-host`、`enable-x-forwarded`、`disable-cert-verify`）。
