---
title: NaiveProxy 出站
sidebar_position: 9.5
---

# NaiveProxy 出站

连接 [NaiveProxy](/docs/protocols/naive/) 服务端．

```yaml
outbounds:
  - name: naive-out
    type: naive
    server: example.com
    port: 443
    username: alice
    password: '<password>'
    tls:
      server-name: example.com
    # quic: false
    # insecure-concurrency: 1
    # padding: true
    # allow-udp: true
```

## 参数

**`server`**: `string` / **`port`**: `integer`

服务端地址与端口．必填．

**`username`** / **`password`**: `string`

登录用户名和密码．也可以写成 `auth: { username, password }`，两种写法不能同时使用．

**`quic`**: `boolean`

使用 HTTP/3．默认为 `false`，即 HTTP/2．

**`quic-congestion-control`**: `'cubic'` | `'bbr'` | `'reno'`

HTTP/3 的拥塞控制算法．默认为 `'cubic'`．

**`insecure-concurrency`**: `integer`

同时使用的连接数，最大 `64`．默认为 `1`．增加连接数会让流量更容易被识别．

**`connection-rotation-interval`**: `integer` | `string`

连接使用多久后换新，如 `30m`．可选，默认不更换．

**`padding`**: `boolean`

是否协商填充．默认为 `true`．

**`extra-headers`**: `object`

附加到 `CONNECT` 请求的 HTTP 头．可选．

**`allow-udp`**: `boolean`

是否转发 UDP．默认为 `true`，需要服务端支持 UDP over TCP．

**`udp-over-tcp`**: `boolean` | `{ enabled, version }`

UDP over TCP 设置，`version` 为 `1` 或 `2`．默认启用版本 `2`．

**`stream-receive-window`** / **`connection-receive-window`**: `integer` | `string`

单个请求和整条连接的接收窗口．默认为 6 MiB 和 15 MiB．

**`tls`**: `object`

TLS 客户端选项：`server-name`、`alpn`、`ca-file`、`ca`、`pin-sha256`、`client-cert-file`、`client-key-file`、`client-cert`、`client-key`、`ech-config`、`disable-sni`、`disable-cert-verify`．

**`tfo`**: `'off'` | `'on'` | `'auto'` / **`happy-eyeballs`**: `object` / **`tcp-congestion`**: `string`

出站 TCP 连接的 Fast Open、Happy Eyeballs 与拥塞控制参数．可选．
