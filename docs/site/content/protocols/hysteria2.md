---
title: Hysteria 2
sidebar_position: 3
---

# Hysteria 2

Hysteria 2（`calibox-hy2`）基于 QUIC / HTTP/3（`xray-quinn`、`xray-h3`、`shaped-rustls`）。全业务经 UDP 承载。

## 顶层字段

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `users` | `array` | 必填（入站） | `{ auth }` 或引用全局 `user` |
| `server` / `port` / `password` | `string` / `u16` / `string` | 必填（出站） | 直拨域名走 `dns.proxy-ns`；`password` 可由 `user` 替代 |
| `enable-udp` | `bool` | `true` | QUIC Datagram 转发 UDP |
| `udp-idle-timeout` | `u64` | `60` | 入站 `0`（取 60）或 `2..=600` 秒 |
| `enable-zero-rtt` | `bool` | `false` | 0-RTT；单早期流上限 `64 KiB`，开启时出站自动关闭 Chrome Parrot |
| `ports` / `hop-interval` | `string` / `u64` | — / `30` | 出站端口跳跃（`>= 5s`；链式拨号不支持） |
| `hop-ports` | `string` | — | 入站额外监听跳跃端口（最多 `256` 个套接字） |

## TLS 字段

位置差异：入站放在 `tls:` 子块下；出站直接放在节点**顶层**。

| 端 | 字段 | 说明 |
| --- | --- | --- |
| 入站 `tls` | `certs`（必填）、`alpn`（`['h3']`）、`client-ca(-file)` | `certs[]` 支持 `cert-file`/`key-file` 或内联 `cert`/`key` 及 `server-names` |
| 出站顶层 | `sni`、`ca`、`alpn`、`client-cert/key(-file)`、`ech-config`、`disable-cert-verify`、`pin-sha256` | `ca` 与 `disable-cert-verify` 互斥；`ech-config` 自动关闭 Chrome Parrot |

## `quic` 参数

| 字段 | 默认 | 约束 / 说明 |
| --- | --- | --- |
| `congestion` | `bbr` | `bbr` / `cubic` / `reno` / `brutal` / `force-brutal` |
| `bbr-profile` | `standard` | `standard` / `aggressive` / `conservative`（仅 `bbr`） |
| `brutal.up` / `brutal.down` | — | 1024 进制，`>= 0.5 Mbps`；`brutal` 取 `min(本端 up, 对端 down)`，`force-brutal` 忽略对端 |
| `brutal.disable-loss-compensation` | `false` | 默认开启丢包补偿（最高 `+25%`） |
| `init/max-stream-receive-window` | `8 MiB` | `0` 或 `>= 16384` |
| `init/max-connection-receive-window` | `20 MiB` | `0` 或 `>= 16384` |
| `max-idle-timeout` / `keep-alive-period` | `30` / `10` | `4..=120s` / `0` 或 `2..=60s` |
| `max-incoming-streams` | 默认 | `0` 或 `8..=1073741824` |
| `cwnd` | `0` | `4..=20000` 包（禁与 `brutal`/`force-brutal` 同用） |
| `udp-mtu` | `0` | `1200..=1452`；开 `obfs` 上限为 `min(max-packet-size, 1452) - 8` |
| `disable-path-mtu-discovery` / `disable-gso` | `false` | 开 `obfs` 时强制关闭 GSO |
| `disable-chrome-parrot` | 出站 `false` | 入站禁设 `false`；开 0-RTT 或 `ech-config` 时自动关闭 |

## `security`（混淆与伪装）

- `type: none`（默认）。
- `type: obfs`（Salamander，双端）：`config: { type: salamander, password, max-packet-size? }`（`password` `4..=4096B`）。
- `type: masque`（仅入站）：`config.type` 支持 `'404'`、`string`（`content`、`status-code`、`headers`）、`file`（`dir`）、`proxy`（`url`、`enable-rewrite-host`、`enable-x-forwarded`、`disable-cert-verify`）。

## 示例（`brutal` + Salamander）

```yaml
# 服务端
inbounds:
  - name: hy2-in
    type: hy2
    listen: '0.0.0.0:443'
    users: [{ auth: '<password>' }]
    tls:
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
    security:
      type: obfs
      config: { type: salamander, password: '<obfs-password>', max-packet-size: 1350 }
    quic:
      congestion: brutal
      brutal: { up: 50 Mbps, down: 100 Mbps, disable-loss-compensation: false }
```
