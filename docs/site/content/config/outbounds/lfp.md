---
title: LFP 出站
sidebar_label: LFP
sidebar_position: 15.085
description: LFP 客户端，不需要创建网卡．
tag: outbounds
---

# LFP 出站

```yaml typical
outbounds:
  - name: upstream-lfp
    type: lfp
    server: lfp.example.org
    port: 443
    uuid: '<UUID>'
    dns: ['tls://1.1.1.1']                # 通过隧道查询
    transport:
      type: reality
      config:
        server-name: cover.example.org
        public-key: '<X25519 public key>'
        short-id: '<short id>'
```

```yaml full
outbounds:
  - name: upstream-lfp                          # 名称，不能重复．必填
    type: lfp                                   # 必填
    server: lfp.example.org                     # 域名或 IP．必填
    port: 443                                   # 1-65535．必填
    uuid: '<UUID>'                              # 没有 user 时必填
    # user: alice                               # 代替 uuid，引用顶层 users
    # dns: ['tls://1.1.1.1']                    # 通过隧道查询．默认：隧道外的 dns.proxy-ns
    # allow-udp: true                           # 默认：true
    # unsent-buffer: 48KiB                      # 套接字中未发送的数据，4KiB-4MiB．默认：48KiB
    <!-- quote: yaml-dial -->

    transport:                                  # 与 VLESS 出站相同．必填
      type: reality
      config:
        server-name: cover.example.org
        public-key: '<X25519 public key>'
        short-id: '<short id>'
```

LFP 客户端．网站测得的 TCP 延迟与 TLS 延迟一致，看不出中间有代理．它自带 TCP/IP 协议栈，不需要 root，也不创建网卡，可以在所有平台使用．支持 TCP、UDP 和 ping．原理见 [LFP](/docs/protocols/lfp/)．

不需要填写隧道地址，服务端会自动处理．网络切换或连接中断后会自动重连，隧道中的连接在 `60` 秒内可以继续使用．

> 注意：在有丢包的线路上，速度低于 VLESS．这种线路可以改用 `adtp-*` 传输．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `lfp`．

**`server`**: `string`

上游服务器的域名或 IP．必填．IPv6 地址不加方括号．

**`port`**: `integer`

上游服务器的端口．必填．取值范围为 `1–65535`．

**`uuid`**: `string`

用户的 UUID．没有 `user` 时必填．

**`user`**: `string`

引用顶层 [`users`](/docs/config/users/) 中的用户，使用其 `uuid`．不能与 `uuid` 同时使用．

**`dns`**: `字符串列表`

本出站收到域名时，通过隧道查询的 DNS 服务器．可选．语法与 [WireGuard 出站](/docs/config/outbounds/wireguard/)相同．

省略时，所有域名都由 `dns.proxy-ns` 在隧道外解析，结果可能更适合你所在的位置，而不是服务端的位置．

**`allow-udp`**: `boolean`

是否允许 UDP．默认为 `true`．设为 `false` 后也不能传输 ping．

**`unsent-buffer`**: `string` 或 `integer`

外层 TCP 套接字中最多保留的未发送数据，影响上传．默认为 `48KiB`，取值范围为 `4KiB–4MiB`．不写单位时为字节数．

线路占满时，值越小，新连接的延迟越低．值太小时，高速线路可能达不到最高速度，可以改为 `128KiB` 或更大．另一个方向由[服务端](/docs/config/inbounds/lfp/)的同名选项决定．仅在 Linux 和 Android 上生效，对使用 UDP 的传输无效．

**`transport`**: `object`

传输方式及其参数．必填，必须与服务端一致．支持的类型和写法与 [VLESS 出站](/docs/config/outbounds/vless/#transport)相同．`reality` 不能设置 `flow` 和 `ext`．

`interface-name`、`bind-address`、`routing-mark`、`dialer-proxy` 和 `allowed-dialer-group` 与 [VLESS 出站](/docs/config/outbounds/vless/)相同．
