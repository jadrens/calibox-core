---
title: SOCKS5 入站
sidebar_label: SOCKS5
sidebar_position: 14.03
description: SOCKS5 代理监听端．
tag: inbounds
---

# SOCKS5 入站

```yaml
inbounds:
  - name: local-socks                   # 名称，不能重复．必填
    type: socks5                        # 必填
    listen: '127.0.0.1:17891'           # IP:port 或列表．必填
    # interface-name: eth0              # 绑定网卡．默认：不绑定
    # fullcone: false                   # 直连 UDP 使用 Fullcone NAT．默认：false
    <!-- quote: yaml-users -->
```

SOCKS5 代理，支持 TCP `CONNECT` 与 `UDP ASSOCIATE`．握手超时为 `30s`．每个控制连接最多有 `64` 个 UDP 目标会话，会话空闲 `60s` 后回收．协议介绍见 [SOCKS5](/docs/protocols/socks5/)．

UDP 使用随机端口．服务端位于 NAT 之后（例如云服务器只有内网地址），而客户端来自公网时，会让客户端使用它连接服务端的地址．此时防火墙或安全组需要放行系统临时端口范围内的 UDP，Linux 上通常为 `32768–60999`．

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME`、`proxy.tun.inbound` 和 `proxy.system-proxy.inbound` 引用．

**`type`**: `string`

必填，填写 `socks5`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．可以写[多个端口](/docs/config/inbounds/#duo-ge-duan-kou)．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．绑定不同网卡的入站可以使用相同端口．

**`fullcone`**: `boolean`

是否为直连 UDP 会话启用 Fullcone NAT．默认为 `false`（每个目标使用已连接的 UDP 套接字，只接收目标原地址和原端口的回包）．设为 `true` 时，同一客户端源端点（按认证用户隔离）共享对外端口，接受其他地址或端口发来的回包，并在 SOCKS5 UDP 头中写入真实来源地址．

**`users`**: [`对象列表`](#users)

RFC 1929 认证用户列表．可选，填写时不能为空列表．用户名不能重复．`username` 与 `password` 的长度均为 `1–255` 字节．

## `users`

```yaml
inbounds:
  - # ...
    users:
      - username: my-username
        password: my-password
      - user: alice
      - user: { id: 7 }
```

**`username`**: `string`

用户名．不能与 `user` 同时使用．

**`password`**: `string`

口令．不能为空，也不能与 `user` 同时使用．

**`user`**: `string` | `{ name: string }` | `{ id: string | integer }`

引用顶层 [`users`](/docs/config/users/) 中的用户．使用其 `username` 和 `short-password`，没有设置时使用 `name` 和 `password`．
