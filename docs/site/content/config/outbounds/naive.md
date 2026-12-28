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

登录用户名和密码，配置时须成对填写且不能为空．也可以写成 `auth: { username, password }` 或用 `user` 引用顶层 [`users`](/docs/config/users/)，不能同时混用．

**`quic`**: `boolean`

使用 HTTP/3．默认为 `false`，即 HTTP/2．

**`quic-congestion-control`**: `'cubic'` | `'bbr'` | `'reno'`

HTTP/3 的拥塞控制算法．默认为 `'cubic'`．

**`insecure-concurrency`**: `integer`

同时使用的连接数，范围 `1–64`．默认为 `1`．增加连接数会让流量更容易被识别．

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

**`tfo`**: `boolean | 'auto'`

是否启用 TCP Fast Open．仅在 Linux 和 Android 上生效，默认为 `false`．

**`happy-eyeballs`**: [`object`](/docs/config/outbounds/direct/#happy-eyeballs)

双栈并发拨号参数（`enable`、`try-delay-ms`、`ipver-prefer`、`interleave`、`max-concurrent-try`）．可选，默认启用．

**`tcp-congestion`**: [`object`](/docs/config/outbounds/vless/#transport-config-tcp-congestion)

出站 TCP 连接的拥塞控制．可选，省略时保持系统默认．
