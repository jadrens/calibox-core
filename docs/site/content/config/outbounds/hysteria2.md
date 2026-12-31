---
title: Hysteria 2 出站
sidebar_label: Hysteria 2
sidebar_position: 15.07
description: Hysteria 2 客户端．
tag: outbounds
---

# Hysteria 2 出站

```yaml typical
outbounds:
  - name: upstream-hy2
    type: hy2
    server: hy2.example.org
    port: 443
    password: '<auth password>'
```

```yaml full
outbounds:
  - name: upstream-hy2                          # 名称，不能重复．必填
    type: hy2                                   # 必填
    server: hy2.example.org                     # 域名或 IP．必填
    port: 443                                   # 1-65535．必填
    password: '<auth password>'                 # 没有 user 时必填
    # user: alice                               # 代替 password，引用顶层 users
    # allow-udp: true                           # 默认：true
    # ext:                                      # 超出 Hysteria 2 基本协议的参数．默认：无
    #   send-earlydata: false                   # 在首包中发送数据．默认：false
    #   # hop-ports: '443,20000-20010'          # 端口跳跃的端口．默认：仅 port
    #   # hop-interval: 30                      # 秒，至少 5，仅用于 hop-ports．默认：30
    # <!-- quote: yaml-hy2-quic -->
    #   disable-chrome-parrot: false            # 不模拟 Chrome．默认：false
    <!-- quote: yaml-dial -->

    # tls:
    #   <!-- quote: yaml-tls-client -->
    #   # pin-sha256: '<SHA-256 in hex>'            # 同时校验该证书指纹．默认：无
    #   # alpn: [h3]                                # 默认：[h3]

    # security:                                 # 默认：type 为 none
    #   type: none                              # none | obfs

    # security:                                 # 混淆．security 只能选择一种
    #   type: obfs
    #   config:
    #     type: salamander                      # salamander | header．必填
    #     password: '<obfs password>'           # 4-4096 字节，与服务端相同．必填
    #     # header: srtp                        # srtp | wechat | dtls | utp | wireguard．默认：无
    #     # max-packet-size: 1400               # 1208-65507．默认：不限制
```

Hysteria 2 出站．协议细节见 [Hysteria 2](/docs/protocols/hysteria2/)．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `hy2`．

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

前置节点必须支持 UDP．不能与 `ports` 同时使用．详见 [groups / 组](/docs/config/group/#dialer-proxy-yu-allowed-dialer-group)．

**`allowed-dialer-group`**: `字符串列表`

允许 `PUT /dialers/{name}` 切换到的 `dialer` 组白名单．可选，省略时允许全部 `dialer` 组．设为 `[]` 时禁止动态覆盖．不能填写 `null`．

**`password`**: `string`

认证口令．必填，也可以改用 `user`．

**`user`**: `string` | `object`

引用顶层 [`users`](/docs/config/users/) 中的用户，使用其 `password`．可选．不能与 `password` 同时使用．

**`tls`**: [`object`](#tls)

TLS 设置．可选．

**`security`**: [`object`](#security)

混淆配置，必须与服务端一致．可选，省略时不混淆．

**`allow-udp`**: `boolean`

是否支持转发 UDP．默认为 `true`．

**`ext`**: [`object`](#ext)

超出 Hysteria 2 基本协议的参数．可选．

**`quic`**: [`object`](#quic)

QUIC 拥塞控制与窗口参数．可选．

## `tls`

```yaml typical
tls:
  server-name: hy2.example.org   # 与服务端证书一致
```

```yaml full
tls:
  <!-- quote: yaml-tls-client -->
  # pin-sha256: '<SHA-256 in hex>'            # 同时校验该证书指纹．默认：无
  # alpn: [h3]                                # 默认：[h3]
```

**`server-name`**: `string`

证书校验使用的名称，也用于 SNI．可选，省略时使用 `server`．

**`ca-file` / `ca`**: `string` / `字符串列表`

自定义 CA，可以是文件路径或内联 PEM 行．填写后不再使用内置的根证书．可选，两者只能选择一项，且不能与 `disable-cert-verify: true` 同时使用．

**`disable-cert-verify`**: `boolean`

是否跳过服务端证书校验．默认为 `false`．

**`pin-sha256`**: `string`

服务端叶证书的 SHA-256 指纹，用十六进制表示．可选．设置后会额外校验该指纹．

**`alpn`**: `字符串列表`

TLS ALPN 列表．默认为 `[h3]`．

**`client-cert-file` / `client-key-file`**: `string`

mTLS 客户端证书和私钥的文件路径．可选，两者必须同时配置．也可以用 `client-cert` 和 `client-key` 填写 PEM 文本行的数组．

**`ech-config`**: `string`

Base64 编码的 ECHConfigList．可选．启用后停用 Chrome Parrot．

## `security`

| `type` | 用途 |
| --- | --- |
| `none` | 普通 Hysteria 2．默认值 |
| [`obfs`](#type-obfs) | 混淆数据包，使其不像 QUIC |

<!-- quote: hy2-obfs -->

## `quic`

```yaml typical
quic:
  congestion: bbr
  bbr-profile: standard
```

```yaml full
<!-- quote: yaml-hy2-quic -->
  disable-chrome-parrot: false            # 不模拟 Chrome．默认：false
```

<!-- quote: hy2-quic -->

**`disable-chrome-parrot`**: `boolean`

是否关闭 Chrome QUIC 指纹模拟．默认为 `false`．

## `ext`

```yaml
ext:                                      # 超出 Hysteria 2 基本协议的参数．默认：无
  send-earlydata: false                   # 在首包中发送数据．默认：false
  # hop-ports: '443,20000-20010'          # 端口跳跃的端口．默认：仅 port
  # hop-interval: 30                      # 秒，至少 5，仅用于 hop-ports．默认：30
```

超出 Hysteria 2 基本协议的参数，对端不一定支持．

**`send-earlydata`**: `boolean`

是否使用 0-RTT．默认为 `false`．开启后，持有会话票据时，认证请求与首包数据会随 `ClientHello` 发出．

早期数据被拒绝时，会在完整握手后自动重发一次，上限为 `64 KiB`．开启该字段会自动停用 Chrome Parrot．

**`hop-ports`**: `string`

端口跳跃的目标端口集合，如 `'443,20000-20010'`．可选．不能与 `dialer-proxy` 同时使用．

**`hop-interval`**: `integer`

端口跳跃的间隔，单位为秒．默认为 `30`，必须 `>= 5`．需要与 `hop-ports` 搭配使用．
