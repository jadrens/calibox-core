---
title: Mixed 入站
sidebar_label: Mixed
sidebar_position: 14.04
description: 在同一端口接受 SOCKS5 和 HTTP．
tag: inbounds
---

# Mixed 入站

```yaml
inbounds:
  - name: local-mixed                   # 名称，不能重复．必填
    type: mixed                         # 必填
    listen: '127.0.0.1:17897'           # IP:port 或列表．必填
    # interface-name: eth0              # 绑定网卡．默认：不绑定
    # fullcone: false                   # 直连 UDP 使用 Fullcone NAT．默认：false
    <!-- quote: yaml-users -->
```

在同一端口上同时提供 SOCKS5 和 HTTP 代理．首字节为 `0x05` 时按 SOCKS5 处理，支持 `UDP ASSOCIATE`．其余连接按 HTTP/1.1 处理．

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME`、`proxy.tun.inbound` 和 `proxy.system-proxy.inbound` 引用．

**`type`**: `string`

必填，填写 `mixed`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．可以写[多个端口](/docs/config/inbounds/#duo-ge-duan-kou)．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．绑定不同网卡的入站可以使用相同端口．

**`fullcone`**: `boolean`

是否为 SOCKS5 直连 UDP 会话启用 Fullcone NAT．默认为 `false`．行为与 [SOCKS5 入站的 `fullcone`](/docs/config/inbounds/socks5/) 相同．

**`users`**: [`对象列表`](#users)

认证用户列表．可选，填写时不能为空列表．用户名不能重复，也不能包含 `:`．`username` 与 `password` 的长度均为 `1–255` 字节．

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
