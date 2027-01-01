---
title: TUIC 出站
sidebar_label: TUIC
sidebar_position: 15.071
description: TUIC v5 客户端．
tag: outbounds
---

# TUIC 出站

```yaml typical
outbounds:
  - name: upstream-tuic
    type: tuic
    server: tuic.example.org
    port: 443
    uuid: '<uuid>'
    password: '<password>'
    tls:
      alpn: [h3]                                # 与服务端一致
```

```yaml full
outbounds:
  - name: upstream-tuic                         # 名称，不能重复．必填
    type: tuic                                  # 必填
    server: tuic.example.org                    # 域名或 IP．必填
    port: 443                                   # 1-65535．必填
    uuid: '<uuid>'                              # 没有 user 时必填
    password: '<password>'                      # 默认：空
    # user: alice                               # 代替 uuid 和 password，引用顶层 users
    # allow-udp: true                           # 默认：true
    # udp-relay-mode: native                    # native | quic．默认：native
    # udp-over-stream: false                    # 通过一个流转发 UDP．默认：false
    # udp-over-stream-version: 2                # udp-over-stream 协议版本：1 | 2．默认：2
    # congestion-control: cubic                 # cubic | bbr | new_reno．默认：cubic
    # zero-rtt-handshake: false                 # 使用 0-RTT．默认：false
    # ext:                                      # 超出 TUIC 基本协议的参数．默认：无
    #   send-earlydata: false                   # 重连时随首包发送数据．默认：false
    # heartbeat: 10s                            # 保活间隔．默认：10s
    # idle-timeout: 30s                         # 连接空闲多久后关闭．默认：30s
    # keep-alive-period: 0s                     # QUIC 传输层保活间隔（0 关闭）．默认：关闭
    # stream-receive-window: 8MiB               # 单个流的接收窗口．默认：8MiB
    # connection-receive-window: 20MiB          # 整个连接的接收窗口．默认：20MiB
    # max-concurrent-streams: 1024              # 对端可同时打开的流数．默认：1024
    # initial-packet-size: 1200                 # QUIC 初始包长（字节，最小 1200）．默认：1200
    # disable-path-mtu-discovery: false         # 不探测更大的包长．默认：false
    <!-- quote: yaml-dial -->

    # tls:
    #   <!-- quote: yaml-tls-client -->
    #   # disable-sni: false                        # 不发送域名．默认：false
    #   # pin-sha256: '<SHA-256 in hex>'            # 同时校验该证书指纹．默认：无
    #   # alpn: [h3]                                # 须与服务端一致．默认：不发送
```

TUIC v5 出站，基于 QUIC．不支持使用 token 认证的 TUIC v4．协议介绍见 [TUIC](/docs/protocols/tuic/)．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `tuic`．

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

前置节点必须支持 UDP．详见 [groups / 组](/docs/config/group/#dialer-proxy-yu-allowed-dialer-group)．

**`allowed-dialer-group`**: `字符串列表`

允许 `PUT /dialers/{name}` 切换到的 `dialer` 组白名单．可选，省略时允许全部 `dialer` 组．设为 `[]` 时禁止动态覆盖．不能填写 `null`．

**`uuid`**: `string`

用户的 UUID．必填，也可以改用 `user`．

**`password`**: `string`

用户的密码．可选，没有密码时省略此项，不能填写空字符串．

**`user`**: `string` | `object`

引用顶层 [`users`](/docs/config/users/) 中的用户，使用其 `uuid` 和 `password`．可选．不能与 `uuid` 同时使用．

**`tls`**: [`object`](#tls)

TLS 设置．可选．

**`allow-udp`**: `boolean`

是否支持转发 UDP．默认为 `true`．

**`udp-relay-mode`**: `string`

UDP 的转发方式．默认为 `native`．

- `native`：使用 QUIC Datagram，延迟低，丢包时不重传．
- `quic`：每个包使用一个单向流，丢包时会重传．

**`udp-over-stream`**: `boolean`

是否把 UDP 放进一个双向流中转发．默认为 `false`．服务端必须支持 sing-box 的 UDP over TCP，不能与 `udp-relay-mode` 同时使用．

**`udp-over-stream-version`**: `integer`

`udp-over-stream` 使用的协议版本．可选值为 `1` 和 `2`，默认为 `2`．

**`congestion-control`**: `string`

QUIC 拥塞控制算法．可选值为 `cubic`、`bbr` 和 `new_reno`，默认为 `cubic`．只影响本端发送的数据．

**`zero-rtt-handshake`**: `boolean`

为兼容其他 TUIC 客户端的配置而保留．默认为 `false`．TUIC 的认证依赖握手结果，单独开启并不会缩短首次响应的时间．需要 0-RTT 时使用 [`ext.send-earlydata`](#ext)．

**`ext`**: [`object`](#ext)

超出 TUIC 基本协议的参数．可选．

**`heartbeat`**: `integer` | `string`

保活间隔．默认为 `10s`．整数表示秒，也可以写成 `500ms`、`30s` 或 `1m`．

**`idle-timeout`**: `integer` | `string`

连接空闲多久后关闭．默认为 `30s`，不能小于 `1s`．

**`keep-alive-period`**: `integer` | `string`

QUIC 传输层保活间隔．可选，省略或设为 `0` 时关闭．整数表示秒，也可以写成 `500ms`、`30s` 或 `1m`．

**`stream-receive-window` / `connection-receive-window`**: `integer` | `string`

单个流和整个连接的接收窗口．默认为 `8MiB` 和 `20MiB`．可以填写字节数，也可以写成 `8MiB`．不能为 `0`．

**`max-concurrent-streams`**: `integer`

对端可以同时打开的流数．默认为 `1024`，不能为 `0`．

**`initial-packet-size`**: `integer`

QUIC 初始数据包大小（字节），小于 `1200` 时按 `1200` 处理．可选，省略时使用默认值 `1200`．

**`disable-path-mtu-discovery`**: `boolean`

是否关闭路径 MTU 探测．默认为 `false`．

## `tls`

```yaml typical
tls:
  server-name: tuic.example.org   # 与服务端证书一致
```

```yaml full
tls:
  <!-- quote: yaml-tls-client -->
  # disable-sni: false                        # 不发送域名．默认：false
  # pin-sha256: '<SHA-256 in hex>'            # 同时校验该证书指纹．默认：无
  # alpn: [h3]                                # 须与服务端一致．默认：不发送
```

**`server-name`**: `string`

证书校验使用的名称，也用于 SNI．可选，省略时使用 `server`．

**`ca-file` / `ca`**: `string` / `字符串列表`

自定义 CA，可以是文件路径或内联 PEM 行．填写后不再使用内置的根证书．可选，两者只能选择一项，且不能与 `disable-cert-verify: true` 同时使用．

**`disable-cert-verify`**: `boolean`

是否跳过服务端证书校验．默认为 `false`．

**`pin-sha256`**: `string` | `字符串列表`

服务端叶证书的 SHA-256 指纹，用十六进制表示．可选．设置后会额外校验，匹配其中一个即可．

**`disable-sni`**: `boolean`

是否不在握手中发送域名．默认为 `false`．证书仍按 `server-name` 校验．

**`alpn`**: `字符串列表`

TLS ALPN 列表．可选，省略时不发送 ALPN，须与服务端一致．

**`client-cert-file` / `client-key-file`**: `string`

mTLS 客户端证书和私钥的文件路径．可选，两者必须同时配置．也可以用 `client-cert` 和 `client-key` 填写 PEM 文本行的数组．

**`ech-config`**: `string`

Base64 编码的 ECHConfigList．可选．

## `ext`

```yaml
ext:
  send-earlydata: false                   # 重连时随首包发送数据．默认：false
```

超出 TUIC 基本协议的参数，只有 Calibox 支持．

**`send-earlydata`**: `boolean`

重新连接时是否随首包发送认证和数据．默认为 `false`．需要服务端也开启．第一次连接仍是普通握手，之后的连接约一次往返即可收到首次响应．服务端拒绝时，数据会在握手后自动重发．服务端不支持时按普通 TUIC 工作．
