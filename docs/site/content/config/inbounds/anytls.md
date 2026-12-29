---
title: AnyTLS 入站
sidebar_label: AnyTLS
sidebar_position: 14.081
description: AnyTLS 监听端，以及填充规则和回落．
tag: inbounds
---

# AnyTLS 入站

```yaml typical
inbounds:
  - name: local-anytls
    type: anytls
    listen: '0.0.0.0:443'
    users:
      - password: '<password>'
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
```

```yaml full
inbounds:
  - name: local-anytls                          # 名称，不能重复．必填
    type: anytls                                # 必填
    listen: '0.0.0.0:443'                       # IP:port 或列表，TCP．必填
    # interface-name: eth0                      # 绑定网卡．默认：不绑定
    users:                                      # 至少一个
      - password: '<password>'                  # 必填
      # - user: alice                           # 或引用顶层 users
    # allow-udp: true                           # 转发 UDP．默认：true
    # tfo: false                                # TCP Fast Open（true / false / auto）．默认：false
    # fallback: '127.0.0.1:8080'                # 口令错误的连接转到这里．默认：断开
    # fallback-for-alpn:                        # 按 ALPN 选择回落地址，需要 tls
    #   h2: '127.0.0.1:8081'
    # padding-scheme: ['stop=8', '0=30-30']     # 填充规则，每行一条．默认：协议自带的规则

    tls:                                          # 省略时为明文
      <!-- quote: yaml-tls-server -->
      # alpn: [h2, http/1.1]                      # 默认：不协商
```

AnyTLS 入站，监听 TCP 端口．协议细节见 [AnyTLS](/docs/protocols/anytls/)．

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME` 和 `proxy.tun.inbound` 引用．

**`type`**: `string`

必填，填写 `anytls`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．可以写[多个端口](/docs/config/inbounds/#duo-ge-duan-kou)．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．绑定不同网卡的入站可以使用相同端口．

**`users`**: `对象列表`

用户列表．必填，不能为空．每一项填写 `password`，或者用 `user` 引用顶层 [`users`](/docs/config/users/)．`password` 不能重复．

**`allow-udp`**: `boolean`

是否支持转发 UDP．默认为 `true`．

**`tls`**: [`object`](#tls)

服务端证书配置．省略时连接不加密，只应在前面已有程序处理 TLS 时这样使用．

**`tfo`**: `boolean | 'auto'`

是否启用 TCP Fast Open．默认为 `false`．`auto` 在支持的平台上启用，是否使用由客户端决定．

**`tcp-congestion`**: [`object`](/docs/config/outbounds/vless/#transport-config-tcp-congestion)

TCP 拥塞控制．可选．省略时保持系统默认．

**`fallback`**: `string` | `object`

口令错误的连接会原样转到这个地址，访问者看到的是一个普通网站．可以写成 `host:port`，也可以写成 `{ server, port }`．可选，省略时断开连接．

**`fallback-for-alpn`**: `object`

按协商出的 ALPN 选择回落地址，格式与 `fallback` 相同．可选，需要 `tls`．协商出的 ALPN 不在其中时断开连接．

**`padding-scheme`**: `字符串列表`

填充规则，会自动下发给客户端．可选，省略时使用 AnyTLS 协议自带的规则．写法见 [AnyTLS](/docs/protocols/anytls/)，有无法识别、重复或范围颠倒的规则时，配置会被拒绝．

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
  # alpn: [h2]                                # 默认：不协商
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
