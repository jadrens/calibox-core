---
title: TUIC 入站
sidebar_label: TUIC
sidebar_position: 14.071
description: TUIC v5 监听端．
tag: inbounds
---

# TUIC 入站

```yaml typical
inbounds:
  - name: local-tuic
    type: tuic
    listen: '0.0.0.0:443'
    users:
      - uuid: '<uuid>'
        password: '<password>'
    tls:
      alpn: [h3]
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
```

```yaml full
inbounds:
  - name: local-tuic                            # 名称，不能重复．必填
    type: tuic                                  # 必填
    listen: '0.0.0.0:443'                       # IP:port 或列表，UDP．必填
    # interface-name: eth0                      # 绑定网卡．默认：不绑定
    users:                                      # 至少一个
      - uuid: '<uuid>'                          # 必填
        password: '<password>'                  # 默认：空
      # - user: alice                           # 或引用顶层 users
    # allow-udp: true                           # 转发 UDP．默认：true
    # udp-idle-timeout: 60s                     # UDP 会话的空闲超时．默认：60s
    # auth-timeout: 3s                          # 必须在此时间内完成认证．默认：3s
    # congestion-control: cubic                 # cubic | bbr | new_reno．默认：cubic
    # zero-rtt-handshake: false                 # 使用 0-RTT．默认：false
    # ext:                                      # 超出 TUIC 基本协议的参数．默认：无
    #   send-earlydata: false                   # 接受首包中的数据．默认：false
    # heartbeat: 10s                            # 保活间隔．默认：10s
    # idle-timeout: 30s                         # 连接空闲多久后关闭．默认：30s
    # keep-alive-period: 0s                     # QUIC 传输层保活间隔（0 关闭）．默认：关闭
    # stream-receive-window: 8MiB               # 单个流的接收窗口．默认：8MiB
    # connection-receive-window: 20MiB          # 整个连接的接收窗口．默认：20MiB
    # max-concurrent-streams: 1024              # 对端可同时打开的流数．默认：1024
    # initial-packet-size: 1200                 # QUIC 初始包长（字节，最小 1200）．默认：1200
    # disable-path-mtu-discovery: false         # 不探测更大的包长．默认：false

    tls:                                          # 必填
      <!-- quote: yaml-tls-server -->
      # alpn: [h3]                                # 默认：不协商
```

TUIC v5 入站，基于 QUIC，监听 UDP 端口．客户端使用哪种 UDP 转发方式，服务端都会自动适应．协议介绍见 [TUIC](/docs/protocols/tuic/)．

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME` 和 `proxy.tun.inbound` 引用．

**`type`**: `string`

必填，填写 `tuic`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．可以写[多个端口](/docs/config/inbounds/#duo-ge-duan-kou)．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．绑定不同网卡的入站可以使用相同端口．

**`users`**: `对象列表`

用户列表．必填，不能为空．每一项填写 `uuid` 和可选的 `password`，或者用 `user` 引用顶层 [`users`](/docs/config/users/)．`uuid` 不能重复．没有密码时省略 `password`，不能填写空字符串．

**`allow-udp`**: `boolean`

是否支持转发 UDP．默认为 `true`．

**`udp-idle-timeout`**: `integer` | `string`

UDP 会话的空闲超时．默认为 `60s`．整数表示秒，也可以写成 `500ms`、`30s` 或 `1m`．

**`auth-timeout`**: `integer` | `string`

客户端必须在此时间内完成认证，否则断开连接．默认为 `3s`．

**`tls`**: [`object`](#tls)

服务端证书配置．必填．

**`congestion-control`**: `string`

QUIC 拥塞控制算法．可选值为 `cubic`、`bbr` 和 `new_reno`，默认为 `cubic`．只影响本端发送的数据．

**`zero-rtt-handshake`**: `boolean`

是否允许客户端使用 QUIC 0-RTT．默认为 `false`．首包数据可能被重放．需要避免重放时使用 [`ext.send-earlydata`](#ext)．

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
  certs:
    - cert-file: ./certs/fullchain.pem
      key-file: ./certs/key.pem
```

```yaml full
tls:
  <!-- quote: yaml-tls-server -->
  # alpn: [h3]                                # 默认：不协商
```

**`certs`**: `对象列表`

证书列表．必填，不能为空．

- 证书用 `cert-file` 指定文件，或用 `cert` 填写内联 PEM 行．
- 私钥用 `key-file` 或 `key` 指定．
- `server-names` 可选，省略时取证书中的 SAN / CN．

选择证书时，精确域名优先，其次是单级通配符，都不匹配时使用第一项．

**`alpn`**: `字符串列表`

TLS ALPN 列表．可选，省略时不协商 ALPN．

**`client-ca-file` / `client-ca`**: `string` / `字符串列表`

用于校验客户端证书的 CA．可选，两者只能选择一项．设置后启用 mTLS．

## `ext`

```yaml
ext:
  send-earlydata: false                   # 接受首包中的数据．默认：false
```

超出 TUIC 基本协议的参数，只有 Calibox 支持．

**`send-earlydata`**: `boolean`

是否接受客户端随首包发送的数据．默认为 `false`．开启后，服务端向已认证的客户端发放一次性凭据，客户端下次连接时凭它立即通过认证．每份凭据和 TLS 会话都只能使用一次，录下的首包无法重放．凭据保存在内存中，服务端重启后失效，客户端会改为普通握手．其他 TUIC 客户端不受影响．
