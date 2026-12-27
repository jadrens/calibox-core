---
title: HTTPS 入站
sidebar_label: HTTPS
sidebar_position: 14.02
description: 经 TLS 加密的 HTTP 代理监听端．
tag: inbounds
---

# HTTPS 入站

```yaml typical
inbounds:
  - name: local-https
    type: https
    listen: '127.0.0.1:17892'
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
    users:
      - username: my-username
        password: my-password
```

```yaml full
inbounds:
  - name: local-https                   # 名称，不能重复．必填
    type: https                         # 必填
    listen: '127.0.0.1:17892'           # IP:port 或列表．必填
    # interface-name: eth0              # 绑定网卡．默认：不绑定
    tls:                                # 必填
      <!-- quote: yaml-tls-server -->
      # alpn: [http/1.1]                          # 默认：不协商
    <!-- quote: yaml-users -->
```

经 TLS 加密的 HTTP/1.1 与 `CONNECT` 代理，不支持 UDP．在 HTTP、SOCKS5 和 Mixed 等本地代理入站中，只有 `type: https` 可以使用 `tls` 字段．协议介绍见 [HTTP](/docs/protocols/http/)．

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME` 和 `proxy.tun.inbound` 引用．

**`type`**: `string`

必填，填写 `https`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．可以写[多个端口](/docs/config/inbounds/#duo-ge-duan-kou)．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．绑定不同网卡的入站可以使用相同端口．

**`tls`**: [`object`](#tls)

服务端证书与私钥配置．必填．

**`users`**: [`对象列表`](#users)

Basic 认证用户列表．可选，填写时不能为空列表．用户名不能重复，也不能包含 `:`．

## `tls`

```yaml typical
tls:
  certs:
    - cert-file: ./certs/fullchain.pem
      key-file: ./certs/key.pem
```

```yaml full
tls:
  <!-- quote: yaml-tls-server -->
  # alpn: [http/1.1]                          # 默认：不协商
```

**`certs`**: `对象列表`

服务端证书列表．必填，不能为空．每一项的字段如下：

- `cert-file`：证书文件．也可以用 `cert` 填写 PEM 文本行的数组．
- `key-file`：私钥文件．也可以用 `key` 填写 PEM 文本行的数组．
- `server-names`：该证书用于哪些域名．可选，省略时读取证书的 SAN 或 CN．

**`client-ca-file` / `client-ca`**: `string` / `字符串列表`

校验客户端证书的 CA．可选，两者只能选择一项．填写后启用 mTLS．

**`alpn`**: `字符串列表`

TLS ALPN 列表．可选，只能为 `[http/1.1]`．省略时不协商 ALPN．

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
