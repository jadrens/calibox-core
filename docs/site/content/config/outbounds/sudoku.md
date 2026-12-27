---
title: Sudoku 出站
sidebar_position: 9
---

# Sudoku 出站

连接 [Sudoku](/docs/protocols/sudoku/)（v2 / `tsudoku/1`）服务端．仅支持带 `server-key` 的 Sudoku v2；通过 `calibox-core convert` 导入 Clash / Mihomo 配置时，旧版 v1 节点会给出告警并略过．

```yaml
outbounds:
  - name: sudoku-out
    type: sudoku
    server: example.com
    port: 443
    private-key: '<user private key>'            # 或写 user: alice 引用顶层 users
    server-key: '<server public key>'
    # udp-mode: on                               # on | off | force．默认：on
    # conns: 2                                   # 1..64．默认：2
    # padding-rate: 0.1                          # 0..1．默认：0
    # table-type: prefer-ascii                   # prefer-ascii | prefer-entropy．默认：prefer-ascii
    # httpmask:
    #   enable: false                            # 默认：false
    #   tls: true                                # HTTP/3（udp-mode: force）必须为 true
    #   host: cdn.example.com
    # tls:
    #   server-name: cdn.example.com
    # allow-udp: true                            # 默认：true
    # tfo: off                                   # off | on | auto
    # dialer-proxy:前置节点
```

## 参数

**`server`**: `string` / **`port`**: `integer`

服务端主机名或 IP 地址与端口（`1`–`65535`）．启用 `httpmask` 时，`server` 可以是 CDN 的优选 IP，HTTP `Host` 头与 TLS SNI 由 `httpmask.host` 指定．必填．

**`private-key`**: `string`

本用户的私钥（43 字符无填充 URL 安全 Base64），也可省略并用 `user` 引用顶层 [`users`](/docs/config/users/) 中的 `sudoku-key`．服务端只需登记对应的 `credential`．

**`server-key`**: `string`

服务端公钥（43 字符无填充 URL 安全 Base64）．客户端在握手中验证服务端是否持有对应私钥．必填．

**`udp-mode`**: `'on'` | `'off'` | `'force'`

传输选择．默认为 `'on'`：

- `'on'`：TCP 走 TCP 会话池（`tsumux`），UDP 走原生 UDP（QUIC 数据报）．
- `'off'`：TCP 与 UDP 全部走 TCP 会话池（UDP over TCP）．
- `'force'`：TCP 与 UDP 全部走原生 UDP；若同时启用 `httpmask`，会话通过 HTTP/3（需 `httpmask.tls: true`）建立．

**`conns`**: `integer`

`tsumux` 会话池的上限，范围 `1`–`64`，默认为 `2`．按需惰性建连，新流轮询分配．

**`padding-rate`**: `number`

上行随机填充率，范围 `[0, 1]`，默认为 `0`．

**`table-type`**: `'prefer-ascii'` | `'prefer-entropy'`

会话的数独字节布局．默认为 `'prefer-ascii'`；设为 `'prefer-entropy'` 时，握手和会话全程使用低熵 ASCII 布局，服务端无需额外配置即可自动识别．

**`httpmask`**: `object`

可选的 HTTP 封装（`httpht`）：

- `enable`（`boolean`）：是否启用．写下 `httpmask` 块时默认为 `true`．
- `tls`（`boolean`）：是否使用 HTTPS（HTTP/1.1、HTTP/2，或 `udp-mode: force` 下的 HTTP/3）．默认为 `false`．
- `host`（`string`，可选）：HTTP `Host` / `:authority` 与默认 TLS SNI（格式为 `domain` 或 `domain:port`，不含协议头和路径）．

**`tls`**: `object`

当 `httpmask.tls` 为 `true` 时生效的 TLS 客户端校验选项：`server-name`、`alpn`、`ca-file`、`ca`、`pin-sha256`、`client-cert-file`、`client-key-file`、`client-cert`、`client-key`、`ech-config`、`disable-sni`、`disable-cert-verify`．

**`allow-udp`**: `boolean`

是否允许通过本出站转发 UDP 流量．默认为 `true`．

**`tfo`**: `'off'` | `'on'` | `'auto'` / **`happy-eyeballs`**: `object` / **`tcp-congestion`**: `string`

出站 TCP 连接的 Fast Open、Happy Eyeballs 与拥塞控制参数．可选．
