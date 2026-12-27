---
title: SOCKS5 出站
sidebar_label: SOCKS5
sidebar_position: 15.05
description: 上游 SOCKS5 代理．
tag: outbounds
---

# SOCKS5 出站

```yaml
outbounds:
  - name: corp-socks                            # 名称，不能重复．必填
    type: socks5                                # 必填
    server: proxy.example.org                   # 域名或 IP．必填
    port: 1080                                  # 1-65535．必填
    # auth:                                     # 默认：不验证
    #   username: app                           # 必填
    #   password: '<password>'                  # 必填
    # user: alice                               # 代替 auth，引用顶层 users
    <!-- quote: yaml-dial -->
```

通过上游 SOCKS5 代理转发，支持 TCP `CONNECT` 与 `UDP ASSOCIATE`．通过 `dialer-proxy` 转发 UDP 时，前置节点必须支持 UDP．协议介绍见 [SOCKS5](/docs/protocols/socks5/)．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `socks5`．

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

RFC 1929 认证凭据．可选．不能与 `user` 同时使用．

**`user`**: `string` | `object`

引用顶层 [`users`](/docs/config/users/) 中的用户．可选．不能与 `auth` 同时使用．使用其 `username` 和 `short-password`，没有设置时使用 `name` 和 `password`．

## `auth`

```yaml
auth:
  username: app
  password: '<password>'
```

**`username`**: `string`

认证用户名，长度为 `1–255` 字节．必填．

**`password`**: `string`

认证口令，长度为 `1–255` 字节．必填．
