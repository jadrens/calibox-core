---
title: WireGuard 出站
sidebar_label: WireGuard
sidebar_position: 15.09
description: WireGuard 客户端，不需要创建网卡．
tag: outbounds
---

# WireGuard 出站

```yaml typical
outbounds:
  - name: upstream-wg
    type: wireguard
    server: wg.example.org
    port: 51820
    private-key: '<client private key>'
    public-key: '<server public key>'
    addresses: [10.0.0.2/32]              # 本机的隧道地址
```

```yaml full
outbounds:
  - name: upstream-wg                           # 名称，不能重复．必填
    type: wireguard                             # 必填
    server: wg.example.org                      # 域名或 IP．必填
    port: 51820                                 # 1-65535．必填
    private-key: '<client private key>'         # 由 wg genkey 生成．必填
    public-key: '<server public key>'           # 必填
    # preshared-key: '<Base64 key>'             # 与服务端相同．默认：无
    addresses: [10.0.0.2/32, 'fd00::2/128']     # 最多一个 IPv4 和一个 IPv6．必填
    # dns: ['tls://198.51.100.53']              # 通过隧道查询．默认：隧道外的 dns.proxy-ns
    # mtu: 1420                                 # 隧道内的最大包长，1280-9000．默认：1420
    # persistent-keepalive: 0                   # 保活间隔秒数．默认：0，不发送
    # reserved: [0, 0, 0]                       # 三个字节，仅在服务商要求时填写．默认：[0, 0, 0]
    # allow-udp: true                           # 默认：true
    <!-- quote: yaml-dial -->
```

WireGuard 出站．它自带 TCP/IP 协议栈，不需要 root，也不创建网卡或修改系统路由．支持 TCP、UDP 和 ping．协议介绍见 [WireGuard](/docs/protocols/wireguard/)．

> 注意：在有丢包的线路上，上传速度低于操作系统自带的 WireGuard．[WireGuard 入站](/docs/config/inbounds/wireguard/)的客户端下载时也是如此．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `wireguard`．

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

前置出站名或 `dialer` 组名．可选，省略时由本机直接拨号．前置出站必须支持 UDP．不能填写 `null`．

详见 [groups / 组](/docs/config/group/#dialer-proxy-yu-allowed-dialer-group)．

**`allowed-dialer-group`**: `字符串列表`

允许 `PUT /dialers/{name}` 切换到的 `dialer` 组白名单．可选，省略时允许全部 `dialer` 组．设为 `[]` 时禁止动态覆盖．不能填写 `null`．

**`private-key`**: `string`

本客户端的私钥，Base64 格式，与 `wg genkey` 的输出相同．必填．

**`public-key`**: `string`

服务端公钥，Base64 格式．必填．

**`preshared-key`**: `string`

附加的预共享密钥，Base64 格式．可选．必须与服务端相同．

**`addresses`**: `字符串列表`

本客户端的隧道地址，即 WireGuard 配置文件中的 `Address`．必填．最多填写一个 IPv4 和一个 IPv6 地址．没有填写的地址族无法访问．

**`dns`**: `字符串列表`

本出站收到域名时，通过隧道查询的 DNS 服务器．可选．WireGuard 只能传输 IP 数据包，因此 WireGuard 服务端无法代为解析域名．

| 服务器 | 示例 |
| --- | --- |
| UDP | `10.0.0.1`、`10.0.0.1:5353` 或 `udp://10.0.0.1` |
| TCP | `tcp://10.0.0.1` |
| DoT | `tls://1.1.1.1` |
| DoH | `https://1.1.1.1/dns-query` |
| DoQ | `quic://dns.example.org` |

- 语法与 [`dns.ns`](/docs/config/dns/#shang-you-url-yu-fa) 相同，包括 `?sni=` 等参数．不能使用 `local` 和 `system`．
- 按顺序查询．出错或超过 `3` 秒时改用下一个．
- 服务器自身的域名（如 `dns.example.org`）由内核的 `dns.proxy-ns` 在隧道外解析．填写 IP 可以避免．
- 省略 `dns` 时，所有域名都由 `dns.proxy-ns` 在隧道外解析，结果可能更适合你所在的位置，而不是服务端的位置．
- 本出站收到 IP 时不使用 `dns`，例如 `redir-host` 模式（[`proxy-relookup`](/docs/config/dns/#proxy-relookup) 为 `true` 时除外），以及 `fake-ip-filter` 中的域名．

**`mtu`**: `integer`

隧道内数据包的最大长度．默认为 `1420`，取值范围为 `1280–9000`．如果连接能建立但收不到数据，请调小该值，例如使用 `dialer-proxy` 时．

**`persistent-keepalive`**: `integer`

发送保活包的间隔，单位为秒．默认为 `0`，表示不发送．

**`reserved`**: `整数列表`

三个 `0–255` 的字节，用于替换每个报文的保留字节．默认为 `[0, 0, 0]`．仅在服务商要求时填写．

**`allow-udp`**: `boolean`

是否允许 UDP．默认为 `true`．设为 `false` 后也不能传输 ping．
