---
title: HTTPS 入站
sidebar_label: HTTPS
sidebar_position: 14.02
description: 经 TLS 加密的 HTTP 代理监听端．
tag: inbounds
---

# HTTPS 入站

```yaml
inbounds:
  - name: local-https
    type: https
    listen: '127.0.0.1:17892'
    # interface-name: eth0  # 绑定网卡
    tls:
      cert: ./certs/fullchain.pem
      key: ./certs/key.pem
    <!-- quote: yaml-users -->
```

经 TLS 加密的 HTTP/1.1 与 `CONNECT` 代理，不支持 UDP．在 HTTP、SOCKS5 和 Mixed 等本地代理入站中，只有 `type: https` 可以使用 `tls` 字段．

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME`、`proxy.tun.inbound` 和 `proxy.system-proxy.inbound` 引用．

**`type`**: `string`

必填，填写 `https`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．可以写[多个端口](/docs/config/inbounds/#duo-ge-duan-kou)．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．绑定不同网卡的入站可以使用相同端口．

**`tls`**: [`object`](#tls)

服务端证书与私钥配置．必填．

**`users`**: [`对象列表`](#users)

Basic 认证用户列表．可选．内联的 `username` 不能包含 `:`，`password` 不能为空．

## `tls`

```yaml
tls:
  cert: ./certs/fullchain.pem
  key: ./certs/key.pem
```

**`cert`**: `string`

服务端证书链的 PEM 文件路径．必填．相对路径以 YAML 文件所在目录为基准．

**`key`**: `string`

服务端私钥的 PEM 文件路径．必填．相对路径以 YAML 文件所在目录为基准．

## `users`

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

内联认证的用户名．不能与 `user` 同时使用．

**`password`**: `string`

内联认证的口令．不能与 `user` 同时使用．

**`user`**: `string` | `{ name: string }` | `{ id: string | integer }`

引用顶层 `users` 中已定义的用户．
