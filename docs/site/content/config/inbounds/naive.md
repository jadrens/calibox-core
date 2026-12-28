---
title: NaiveProxy 入站
sidebar_position: 14.083
---

# NaiveProxy 入站

接收 [NaiveProxy](/docs/protocols/naive/) 连接，支持 HTTP/2、HTTP/3 和 HTTP/1.1．

```yaml
inbounds:
  - name: naive-in
    type: naive
    listen: 0.0.0.0:443
    users:
      - { username: alice, password: '<password>' }
      # - user: bob
    tls:
      certs:
        - cert-file: ./cert.pem
          key-file: ./key.pem
    masquerade:
      type: file
      dir: ./www
    # network: [tcp, udp]
    # probe-resistance: true
    # fallback: 127.0.0.1:8080
    # allow-udp: true
```

## 参数

**`users`**: `object[]`

允许连接的用户，至少一项．每项填写 `username`、`password`（不能为空）和可选的 `name`，或用 `user` 引用顶层 [`users`](/docs/config/users/)．用户名不能重复，也不能包含 `:`．

**`tls`**: `object`

服务端证书．省略时在 TCP 上接收明文 HTTP/2 和 HTTP/1.1，只应放在负责 TLS 的反向代理后面．使用 HTTP/3 时必填．

**`network`**: `'tcp'` | `'udp'` | `string[]`

监听的网络．`tcp` 提供 HTTP/2 和 HTTP/1.1，`udp` 提供 HTTP/3．设置了 `tls` 时默认两者都监听，否则只监听 `tcp`．

**`probe-resistance`**: `boolean`

密码错误或未认证时按普通网站应答（普通请求返回 `masquerade` 内容，`CONNECT` 返回 `405`），不发送 `Proxy-Authenticate`．默认为 `true`．设为 `false` 时对未认证的 `CONNECT` 返回 `407`，会暴露这是代理．

**`masquerade`**: `object`

伪装网站．省略时返回 `404` 页面．`type` 可选：

- `not-found`：返回 `404` 页面．
- `string`：返回固定内容，使用 `status-code`（`200–599`，不含 `407`，默认 `200`）、`headers` 和 `content`．
- `file`：提供 `dir` 目录里的静态文件，单个文件最大 16 MiB．
- `proxy`：转发到 `url`（`http://`、`https://` 或 `unix:`）．`rewrite-host` 把 `Host` 改成目标地址；`insecure` 不校验目标证书．单个响应最大 16 MiB．

所有未登录请求的内容合计最多占用 64 MiB 内存，超出时会被拒绝．

**`fallback`**: `string` | `{ server, port }`

把不是 HTTP 的连接原样转发到该地址．可选．

**`fallback-for-alpn`**: `object`

按 TLS ALPN 选择转发地址，键为 ALPN，值的格式与 `fallback` 相同．对 `h2` 和 `http/1.1` 无效．可选．

**`allow-tcp`**: `boolean` / **`allow-udp`**: `boolean` / **`udp-over-tcp`**: `boolean`

是否允许转发 TCP 和 UDP．均默认为 `true`．UDP 需要 `allow-udp` 和 `udp-over-tcp` 同时为 `true`．

**`quic-congestion-control`**: `'bbr'` | `'cubic'` | `'reno'`

HTTP/3 的拥塞控制算法．默认为 `'bbr'`．

**`stream-receive-window`** / **`connection-receive-window`**: `integer` | `string`

单个请求和整条连接的接收窗口，如 `8MiB`．默认为 6 MiB 和 15 MiB．

**`tfo`**: `boolean | 'auto'`

监听套接字是否启用 TCP Fast Open．默认为 `false`．`auto` 在支持的平台上启用，是否使用由客户端决定．

**`tcp-congestion`**: [`object`](/docs/config/outbounds/vless/#transport-config-tcp-congestion)

TCP 拥塞控制．可选，省略时保持系统默认．
