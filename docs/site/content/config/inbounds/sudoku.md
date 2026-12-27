---
title: Sudoku 入站
sidebar_position: 9
---

# Sudoku 入站

接收 [Sudoku](/docs/protocols/sudoku/)（v2 / `tsudoku/1`）连接．同一端口可同时处理 TCP 会话、原生 UDP（QUIC 数据报）以及可选的 `httpmask` 请求．

```yaml
inbounds:
  - name: sudoku-in
    type: sudoku
    listen: 0.0.0.0:443
    private-key: '<server private key>'
    users:
      - name: alice
        credential: '<user credential>'
      # - user: bob                              # 也可引用顶层 users 目录
    fallback: 127.0.0.1:8080
    # udp-mode: on                               # on | off | force．默认：on
    # padding-rate: 0.1                          # 0..1．默认：0
    # httpmask:
    #   enable: false                            # 默认：false
    # allow-udp: true                            # 默认：true
    # interface-name: eth0
```

## 参数

**`private-key`**: `string`

服务端私钥（43 字符无填充 URL 安全 Base64），由 `calibox-core keygen sudoku` 生成．对应的 `public-key` 填到客户端的 `server-key`．必填．

**`users`**: `object[]`

允许连接的用户列表，至少一项，且不同用户的 8 字节 UID 不能重复：

- `credential`（`string`）：用户的 54 字符凭据，由客户端私钥通过 `calibox-core keygen sudoku` 生成．
- `name`（`string`，可选）：用于日志和统计显示的名称．
- `user`：引用顶层 [`users`](/docs/config/users/) 目录中的用户（使用其 `sudoku-credential` 或由 `sudoku-key` 自动导出）．

**`fallback`**: `string` | `{ server, port }`

握手失败、未知用户或重放连接转交的目标地址，支持 `host:port`、`http://host[:port][/path]`、`https://host[:port][/path]` 或 `{ server, port }`．`udp-mode` 不为 `force` 时推荐配置：非 `httpmask` 流量将收到的原始字节一并透传给该目标；启用 `httpmask` 时，非隧道的普通 HTTP 请求以反向代理方式转发给该目标（未配置 `fallback` 时返回 `404`）．

**`udp-mode`**: `'on'` | `'off'` | `'force'`

原生 UDP 监听模式．默认为 `'on'`：

- `'on'`：在同一 `listen` 端口同时监听 TCP 和原生 UDP（QUIC）．
- `'off'`：仅监听 TCP，客户端仍可通过 TCP 会话转发 UDP（UDP over TCP）．
- `'force'`：仅监听原生 UDP，不监听 TCP；此时不能启用 `httpmask`．

**`padding-rate`**: `number`

服务端下行填充率，取值范围 `[0, 1]`．默认为 `0`．建议不超过 `0.2`．

**`httpmask.enable`**: `boolean`

是否在同一 TCP 端口接受 `httpht` HTTP 封装请求．省略 `httpmask` 块时不启用；写下 `httpmask` 块时 `enable` 默认为 `true`．`httpmask` 在入站侧接受明文 HTTP/1.1；如需对外提供 HTTPS 或 HTTP/3，请在前端放置 Nginx、Caddy 或 CDN 终止 TLS 后反代到本入站．

**`allow-udp`**: `boolean`

是否允许转发客户端的 UDP 目标流量．默认为 `true`．

**`tfo`**: `'off'` | `'on'` | `'auto'`

监听套接字的 TCP Fast Open 设置．默认为 `'off'`．

**`tcp-congestion`**: `string`

TCP 拥塞控制算法（例如 `'bbr'`、`'cubic'`）．可选．
