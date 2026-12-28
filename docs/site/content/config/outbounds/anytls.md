---
title: AnyTLS 出站
sidebar_label: AnyTLS
sidebar_position: 15.081
description: AnyTLS 客户端．
tag: outbounds
---

# AnyTLS 出站

```yaml typical
outbounds:
  - name: upstream-anytls
    type: anytls
    server: anytls.example.org
    port: 443
    password: '<password>'
```

```yaml full
outbounds:
  - name: upstream-anytls                       # 名称，不能重复．必填
    type: anytls                                # 必填
    server: anytls.example.org                  # 域名或 IP．必填
    port: 443                                   # 1-65535．必填
    password: '<password>'                      # 没有 user 时必填
    # user: alice                               # 代替 password，引用顶层 users
    # allow-udp: true                           # 默认：true
    # tfo: false                                # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
    # idle-session-check-interval: 30s          # 检查空闲连接的间隔．默认：30s
    # idle-session-timeout: 30s                 # 空闲多久后关闭．默认：30s
    # min-idle-session: 0                       # 至少保留的空闲连接数．默认：0
    # client-metadata: 'calibox/0.1.0'          # 发送给服务端的客户端标识．默认：calibox/<版本>
    # disable-reuse: false                      # 每个请求使用新连接．默认：false
    <!-- quote: yaml-happy-eyeballs -->
    <!-- quote: yaml-dial -->

    # tls:
    #   <!-- quote: yaml-tls-client -->
    #   # disable-sni: false                        # 不发送域名．默认：false
    #   # pin-sha256: '<SHA-256 in hex>'            # 同时校验该证书指纹．默认：无
    #   # alpn: [h2]                                # 须与服务端一致．默认：不发送
```

AnyTLS 出站，基于 TCP 和 TLS．多个请求共用连接，数据包按服务端下发的规则填充，以隐藏长度特征．协议细节见 [AnyTLS](/docs/protocols/anytls/)．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `anytls`．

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

认证口令．必填，也可以改用 `user`．

**`user`**: `string` | `object`

引用顶层 [`users`](/docs/config/users/) 中的用户，使用其 `password`．可选．不能与 `password` 同时使用．

**`tls`**: [`object`](#tls)

TLS 设置．可选．出站始终使用 TLS．

**`allow-udp`**: `boolean`

是否支持转发 UDP．默认为 `true`．

**`tfo`**: `boolean | 'auto'`

是否启用 TCP Fast Open．仅在 Linux 和 Android 上生效，其他平台警告一次并回退为普通 TCP．默认为 `false`．

`auto`：先尝试 TCP Fast Open．带数据的 SYN 丢失，或之后收不到回应时，暂停对该服务器使用，后续连接改用普通 TCP．暂停从 10 分钟开始，每次失败加倍，切换网络后重新尝试．有些网络会丢弃带数据的 SYN，此时 `true` 会使连接超时．

**`idle-session-check-interval`**: `integer` | `string`

检查空闲连接的间隔，必须大于 `0`．默认为 `30s`．整数表示秒，也可以写成 `500ms`、`30s` 或 `1m`．

**`idle-session-timeout`**: `integer` | `string`

连接空闲多久后关闭，必须大于 `0`．默认为 `30s`．

**`min-idle-session`**: `integer`

检查时至少保留的空闲连接数．默认为 `0`．

**`client-metadata`**: `string`

发送给服务端的客户端标识．可选，省略或为空时默认为 `calibox/<版本>`．

**`disable-reuse`**: `boolean`

是否为每个请求建立新连接．默认为 `false`．

**`happy-eyeballs`**: [`object`](/docs/config/outbounds/direct/#happy-eyeballs)

同时尝试服务器域名的多个地址．可选．

**`tcp-congestion`**: [`object`](/docs/config/outbounds/vless/#transport-config-tcp-congestion)

TCP 拥塞控制．可选．省略时保持系统默认．

## `tls`

```yaml typical
tls:
  server-name: anytls.example.org   # 与服务端证书一致
```

```yaml full
tls:
  <!-- quote: yaml-tls-client -->
  # disable-sni: false                        # 不发送域名．默认：false
  # pin-sha256: '<SHA-256 in hex>'            # 同时校验该证书指纹．默认：无
  # alpn: [h2]                                # 须与服务端一致．默认：不发送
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
