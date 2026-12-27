---
title: WireGuard 入站
sidebar_label: WireGuard
sidebar_position: 14.09
description: WireGuard 服务端，不需要创建网卡．
tag: inbounds
---

# WireGuard 入站

```yaml
inbounds:
  - name: local-wg                                 # 名称，不能重复．必填
    type: wireguard                                # 必填
    listen: '0.0.0.0:51820'                        # IP:port 或列表，UDP．必填
    # interface-name: eth0                         # 绑定网卡．默认：不绑定
    private-key: '<server private key>'            # 由 wg genkey 生成．必填
    # mtu: 1420                                    # 隧道内的最大包长，1280-9000．默认：1420
    # forward-icmp: blackhole                      # ping：blackhole | local | route．默认：blackhole
    # fullcone: false                              # 直连 UDP 使用 Fullcone NAT．默认：false
    peers:                                         # 客户端，至少一个
      - public-key: '<client public key>'          # 不能重复．必填
        allowed-ips: [10.0.0.2/32, 'fd00::2/128']  # 客户端的隧道地址．必填
        # preshared-key: '<Base64 key>'            # 与客户端相同．默认：无
        # persistent-keepalive: 0                  # 保活间隔秒数．默认：0，不发送
```

WireGuard 服务端，任何 WireGuard 客户端都可以连接．它在用户态运行，不需要 root，也不创建网卡或修改系统路由．监听 UDP 端口．协议介绍见 [WireGuard](/docs/protocols/wireguard/)．

客户端的流量与 [TUN](/docs/config/tun/) 的流量处理方式相同，会经过 `dns`、`sniffer` 和 `route`．要让客户端使用内核的 DNS，在客户端填写任意 DNS 地址，并保持 `dns.enable` 和 `dns.hijack-dns` 开启即可．

这些流量不归属 `users` 中的用户．需要在 `route` 中区分客户端时，用 `SRC-IP-CIDR` 匹配隧道地址．

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME` 和 `proxy.tun.inbound` 引用．

**`type`**: `string`

必填，填写 `wireguard`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．可以写[多个端口](/docs/config/inbounds/#duo-ge-duan-kou)．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．

**`private-key`**: `string`

服务端私钥，Base64 格式，与 `wg genkey` 的输出相同．必填．

**`peers`**: [`对象列表`](#peers)

客户端列表．必填，不能为空．

**`mtu`**: `integer`

隧道内数据包的最大长度．默认为 `1420`，取值范围为 `1280–9000`．客户端应填写相同的值．

**`forward-icmp`**: `string`

ping 的处理方式，取值与 [`proxy.tun.forward-icmp`](/docs/config/tun/) 相同．默认为 `blackhole`．

**`fullcone`**: `boolean`

是否为直连 IP 目标的 UDP 会话启用 Fullcone NAT．默认为 `false`．

## `peers`

**`public-key`**: `string`

客户端公钥，Base64 格式．必填，不能重复．

**`allowed-ips`**: `字符串列表`

客户端的隧道地址，CIDR 格式．必填．源地址不在其中的数据包会被丢弃．两个客户端不能填写相同的网段．网段重叠时，前缀最长的优先．

**`preshared-key`**: `string`

附加的预共享密钥，Base64 格式，与 `wg genpsk` 的输出相同．可选．客户端必须填写相同的值．

**`persistent-keepalive`**: `integer`

向该客户端发送保活包的间隔，单位为秒．默认为 `0`，表示不发送．通常只需要在 NAT 后面的客户端上设置．
