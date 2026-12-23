---
title: Hysteria 2 出站
sidebar_label: Hysteria 2
sidebar_position: 15.07
description: Hysteria 2 客户端．
tag: outbounds
---

# Hysteria 2 出站

```yaml
outbounds:
  - name: upstream-hy2
    type: hy2
    server: hy2.example.org
    port: 443
    password: '<auth password>'             # 或 user: alice
    sni: hy2.example.org                    # 默认为 server
    enable-udp: true
    enable-zero-rtt: false
    # ports: '443,20000-20010'              # 端口跳跃
    # hop-interval: 30
    # alpn: [h3]
    # ca: ./certs/ca.pem
    disable-cert-verify: false
    # pin-sha256: '<leaf cert SHA-256>'
    # client-cert-file: ./certs/client.pem  # mTLS，与 client-key-file 成对填写
    # client-key-file: ./certs/client.key
    # ech-config: '<Base64 ECHConfigList>'

    security:
      type: none

    # --- 或混淆 ---
    # security:
    #   type: obfs
    #   config:
    #     type: salamander
    #     password: '<obfs password>'
    #     max-packet-size: 1350

    <!-- quote: yaml-hy2-quic -->
      disable-chrome-parrot: false
    <!-- quote: yaml-dial -->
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

详见 [groups / 组](/docs/config/group/#dialer-proxy-yu-allowed-dialer-group)．

**`allowed-dialer-group`**: `字符串列表`

允许 `PUT /dialers/{name}` 切换到的 `dialer` 组白名单．可选，省略时允许全部 `dialer` 组．设为 `[]` 时禁止动态覆盖．不能填写 `null`．

**`password`**: `string`

认证口令．必填，也可以改用 `user` 引用用户．

**`sni`**: `string`

TLS SNI．可选，省略时使用 `server`．

**`alpn`**: `字符串列表`

TLS ALPN 列表．默认为 `[h3]`．

**`ca`**: `string`

自定义根证书的 PEM 文件路径．可选．不能与 `disable-cert-verify: true` 同时使用．

**`disable-cert-verify`**: `boolean`

是否跳过服务端证书校验．默认为 `false`．

**`pin-sha256`**: `string`

服务端叶证书的 SHA-256 指纹，用十六进制表示．可选．设置后会额外校验该指纹．

**`client-cert-file` / `client-key-file`**: `string`

mTLS 客户端证书和私钥的文件路径．可选，两者必须同时配置．也可以使用内联的 `client-cert` 和 `client-key`．

**`ech-config`**: `string`

Base64 编码的 ECHConfigList．可选．启用后停用 Chrome Parrot．

**`security`**: [`object`](#security)

混淆配置，必须与服务端一致．可选，省略时不混淆．

**`ports`**: `string`

端口跳跃的目标端口集合，如 `'443,20000-20010'`．可选．

**`hop-interval`**: `integer`

端口跳跃的间隔，单位为秒．默认为 `30`，必须 `>= 5`．需要与 `ports` 搭配使用．

**`enable-udp`**: `boolean`

是否支持转发 UDP．默认为 `true`．

**`enable-zero-rtt`**: `boolean`

是否使用 0-RTT．默认为 `false`．开启后，持有会话票据时，认证请求与首包数据会随 `ClientHello` 发出．

早期数据被拒绝时，会在完整握手后自动重发一次，上限为 `64 KiB`．开启该字段会自动停用 Chrome Parrot．

**`quic`**: [`object`](#quic)

QUIC 拥塞控制与窗口参数．可选．

## `security`

| `type` | 用途 |
| --- | --- |
| `none` | 普通 Hysteria 2．默认值 |
| [`obfs`](#type-obfs) | 混淆数据包，使其不像 QUIC |

<!-- quote: hy2-obfs -->

<!-- quote: hy2-quic -->

**`disable-chrome-parrot`**: `boolean`

是否关闭 Chrome QUIC 指纹模拟．默认为 `false`．
