---
title: HTTPS 出站
sidebar_label: HTTPS
sidebar_position: 15.04
description: 经 TLS 连接的上游 HTTP CONNECT 代理．
tag: outbounds
---

# HTTPS 出站

```yaml typical
outbounds:
  - name: corp-https
    type: https
    server: proxy.example.org
    port: 8443
    auth:
      username: app
      password: '<password>'
```

```yaml full
outbounds:
  - name: corp-https                            # 名称，不能重复．必填
    type: https                                 # 必填
    server: proxy.example.org                   # 域名或 IP．必填
    port: 8443                                  # 1-65535．必填
    # auth:                                     # 默认：不验证
    #   username: app                           # 必填
    #   password: '<password>'                  # 必填
    # user: alice                               # 代替 auth，引用顶层 users
    # tls:                                      # 与服务器之间的 TLS
    #   server-name: proxy.example.org          # SNI，也用于校验证书．默认：server
    #   # ca-file: ./certs/ca.pem               # 内置根证书之外的 CA．默认：无
    <!-- quote: yaml-dial -->
```

通过上游 HTTP/1.1 `CONNECT` 代理转发，与代理之间使用 TLS 加密．不支持 UDP．协议介绍见 [HTTP](/docs/protocols/http/)．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `https`．

**`server`**: `string`

上游服务器的域名或 IP．必填．IPv6 地址不加方括号．

**`port`**: `integer`

上游服务器的端口．必填．取值范围为 `1–65535`．

**`interface-name`**: `string`

出站套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．

**`bind-address`**: `string` | `字符串列表`

出站使用的源地址．可选．可以填写一个单播 IP，也可以用 `[ipv4, ipv6]` 数组指定双栈地址．

只填写一个地址族时，会过滤掉其他地址族的目标地址．没有同族地址时返回 `AddrNotAvailable`．

**`routing-mark`**: `integer`

覆盖进程级的 `SO_MARK`．可选．取值范围为 `1–2147483647`．

**`dialer-proxy`**: `string`

前置出站名或 `dialer` 组名．可选，省略时由本机直接拨号．不能填写 `null`．

详见 [groups / 组](/docs/config/group/#dialer-proxy-yu-allowed-dialer-group)．

**`allowed-dialer-group`**: `字符串列表`

允许 `PUT /dialers/{name}` 切换到的 `dialer` 组白名单．可选，省略时允许全部 `dialer` 组．设为 `[]` 时禁止动态覆盖．不能填写 `null`．

**`auth`**: [`object`](#auth)

Basic 认证凭据．可选．不能与 `user` 同时使用．

**`user`**: `string` | `object`

引用顶层 [`users`](/docs/config/users/) 中的用户．可选．不能与 `auth` 同时使用．使用其 `username` 和 `short-password`，没有设置时使用 `name` 和 `password`．

**`tls`**: [`object`](#tls)

客户端 TLS 参数．可选．

## `tls`

```yaml
tls:
  server-name: proxy.example.org
  ca-file: ./certs/ca.pem
```

**`server-name`**: `string`

TLS SNI 与证书校验使用的主机名．可选，省略时使用 `server`．

**`ca-file`**: `string`

自定义根证书的 PEM 文件路径．可选．相对路径以 YAML 文件所在目录为基准．该证书会追加到内置的 WebPKI 根证书中．

## `auth`

```yaml
auth:
  username: app
  password: '<password>'
```

**`username`**: `string`

认证用户名．必填，不能包含 `:`．

**`password`**: `string`

认证口令．必填．
