---
title: TPROXY 入站
sidebar_label: TPROXY
sidebar_position: 14.05
description: Linux 和 Android 的透明代理监听端．
tag: inbounds
---

# TPROXY 入站

```yaml
inbounds:
  - name: local-tproxy                        # 名称，不能重复．必填
    type: tproxy                              # 必填
    listen: '127.0.0.1:17899'                 # IP:port 或列表．必填
    # interface-name: eth0                    # 绑定网卡．默认：不绑定
    # enable-tcp: true                        # TCP 和 UDP 至少开启一项．默认：true
    # enable-udp: true                        # 默认：true
    # max-udp-sessions: 2048                  # 至少 1．默认：2048
    # enable-endpoint-independent-nat: false  # 直连 UDP 使用 Fullcone NAT．默认：false
```

TCP 和 UDP 透明代理，仅支持 Linux 和 Android，需要 `CAP_NET_ADMIN`．在其他平台上，`--check` 会直接报错．

该入站会启用套接字选项 `IP_TRANSPARENT`、`IPV6_TRANSPARENT`、`IP_RECVORIGDSTADDR` 和 `IPV6_RECVORIGDSTADDR`．

> 注意：配合 `nftables` 使用时，需要自行维护 `ip rule`、`ip route local 0.0.0.0/0 dev lo` 和 `tproxy` 规则，并放行带有 `routing-mark` 标记的出站流量．

目标是监听端自身的连接会被判为自环并拒绝，即目标端口等于监听端口，且目标 IP 为监听地址、回环地址、未指定地址或本机地址．

连接命中 `DIRECT` 或 `dirtls-reality-vision`，且没有 `dialer-proxy` 时，使用 `splice(2)` 零拷贝转发．

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME` 和 `proxy.tun.inbound` 引用．

**`type`**: `string`

必填，填写 `tproxy`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．可以写[多个端口](/docs/config/inbounds/#duo-ge-duan-kou)．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．绑定不同网卡的入站可以使用相同端口．

**`enable-tcp`**: `boolean`

是否启用 TCP 透明代理．默认为 `true`．`enable-tcp` 与 `enable-udp` 至少要开启一项．

**`enable-udp`**: `boolean`

是否启用 UDP 透明代理．默认为 `true`．回包套接字会自动设置 `SO_MARK`，套接字池上限为 `256`．

**`max-udp-sessions`**: `integer`

并发 UDP 会话数上限．默认为 `2048`，必须 `>= 1`．

**`enable-endpoint-independent-nat`**: `boolean`

是否为直连 IP 目标的 UDP 会话启用 Fullcone NAT．默认为 `false`．
