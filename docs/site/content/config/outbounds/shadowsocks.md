---
title: Shadowsocks 出站
sidebar_label: Shadowsocks
sidebar_position: 15.06
description: Shadowsocks 与 SS2022 客户端．
tag: outbounds
---

# Shadowsocks 出站

```yaml typical tcp
<!-- quote: yaml-ss-outbound-typical -->
    transport:      # 默认的传输，可以省略整个 transport
      type: tcp
```

```yaml full tcp
<!-- quote: yaml-ss-outbound -->

    transport:
      type: tcp
      config:
        tfo: false                            # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false

    # tcp-congestion:                         # 默认：系统设置
    #   <!-- quote: yaml-tcp-congestion -->
```

```yaml typical tcp-plug-obfs
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      type: tcp-plug-obfs
      config:
        mode: http
        host: cover.example.org
        uri: /
```

```yaml full tcp-plug-obfs
<!-- quote: yaml-ss-outbound -->

    transport:
      type: tcp-plug-obfs
      config:
        mode: http                            # http | tls．默认：http
        host: cover.example.org               # 伪装的域名．默认：server
        uri: /                                # 用于 http 的路径．默认：/
        # tfo: false                          # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false

    # tcp-congestion:                         # 默认：系统设置
    #   <!-- quote: yaml-tcp-congestion -->
```

```yaml typical ws-plug-v2ray
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      type: ws-plug-v2ray
      config:
        host: ws.example.org
        path: /ws
        tls: true
```

```yaml full ws-plug-v2ray
<!-- quote: yaml-ss-outbound -->

    transport:
      type: ws-plug-v2ray
      config:
        host: ws.example.org                  # Host 和 SNI．默认：server
        path: /ws                             # 与服务端相同．默认：/
        mode: websocket                       # 唯一可用的值．默认：websocket
        mux: false                            # 唯一可用的值．默认：false
        tls: false                            # 默认：false
        disable-cert-verify: false            # 接受任何证书．默认：false
        # headers: { X-Custom: value }        # 附加的 HTTP 头．默认：无
        # tfo: false                          # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false

    # tcp-congestion:                         # 默认：系统设置
    #   <!-- quote: yaml-tcp-congestion -->
```

```yaml typical tcp-plug-sip003
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      type: tcp-plug-sip003
      config:
        plugin: /usr/local/bin/my-plugin
```

```yaml full tcp-plug-sip003
<!-- quote: yaml-ss-outbound -->

    transport:
      type: tcp-plug-sip003
      config:
        plugin: /usr/local/bin/my-plugin      # 可执行文件．必填
        # opts: 'mode=example'                # 插件的参数．默认：无
```

```yaml typical adtp-udp
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-client-typical -->
```

```yaml full adtp-udp
<!-- quote: yaml-ss-outbound -->

    transport:                              # 不能与 dialer-proxy 同用
      <!-- quote: adtp/yaml-udp-client -->
```

```yaml typical adtp-udp-obfs
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-client-typical -->
```

```yaml full adtp-udp-obfs
<!-- quote: yaml-ss-outbound -->

    transport:                              # 不能与 dialer-proxy 同用
      <!-- quote: adtp/yaml-udp-obfs-client -->
```

```yaml typical adtp-udp-quic
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-client-typical -->
```

```yaml full adtp-udp-quic
<!-- quote: yaml-ss-outbound -->

    transport:                              # 不能与 dialer-proxy 同用
      <!-- quote: adtp/yaml-udp-quic-client -->
```

```yaml typical adtp-ftcp
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-client-typical -->
```

```yaml full adtp-ftcp
<!-- quote: yaml-ss-outbound -->

    transport:                              # 不能与 dialer-proxy 同用
      <!-- quote: adtp/yaml-ftcp-client -->
```

```yaml typical adtp-ftcp-tls
<!-- quote: yaml-ss-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tls-client-typical -->
```

```yaml full adtp-ftcp-tls
<!-- quote: yaml-ss-outbound -->

    transport:                              # 不能与 dialer-proxy 同用
      <!-- quote: adtp/yaml-ftcp-tls-client -->
```

`ss` 对应 SIP004 AEAD，`ss2022` 对应 SIP022，两者字段相同．协议细节见 [Shadowsocks](/docs/protocols/shadowsocks/)．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `ss` 或 `ss2022`．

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

使用 `adtp-*` 传输时不能设置该字段．详见 [groups / 组](/docs/config/group/#dialer-proxy-yu-allowed-dialer-group)．

**`allowed-dialer-group`**: `字符串列表`

允许 `PUT /dialers/{name}` 切换到的 `dialer` 组白名单．可选，省略时允许全部 `dialer` 组．设为 `[]` 时禁止动态覆盖．不能填写 `null`．使用 `adtp-*` 传输时不能设置该字段．

**`cipher`**: `string`

加密套件．必填．可选值与入站相同．

- `ss` 的标准套件为 `aes-128-gcm`、`aes-256-gcm` 和 `chacha20-ietf-poly1305`．
- `ss` 的 Calibox 专有套件为 `none`、`plain`、`chacha8-lite`、`chacha8-ietf-poly1305` 和 `chacha12-ietf-poly1305`．
- `ss2022` 的标准套件为 `2022-blake3-aes-128-gcm`（16B 密钥）、`2022-blake3-aes-256-gcm`（32B 密钥）和 `2022-blake3-chacha20-poly1305`（32B 密钥）．
- `ss2022` 的 Calibox 专有套件为 `2022-blake3-none`、`2022-blake3-chacha8-lite`、`2022-blake3-chacha8-poly1305` 和 `2022-blake3-chacha12-poly1305`，密钥可以为 16B 或 32B．

> 注意：Calibox 专有套件只能在两端都是 Calibox 时使用．`ss2022` 要求两端时钟同步．

**`password`**: `string`

共享口令或主密钥．`ss` 使用共享口令，`ss2022` 使用 Base64 编码的主密钥．不能与 `user` 同时使用．服务端使用身份密钥时，`ss2022` 也可以填写用 `:` 连接的多个密钥．

使用 `ss2022` 时，服务端与客户端的密钥相同，可以用以下命令生成（`aes-128` 方式用 `16`，其他方式用 `32`）：

```sh
openssl rand -base64 16
```

**`user`**: `string` | `object`

引用顶层 [`users`](/docs/config/users/) 中的用户，使用其 `password`．可选．不能与 `password` 同时使用．

**`allow-udp`**: `boolean`

是否支持转发 UDP．默认为 `true`．

**`udp-over-tcp`**: `boolean` | `integer` | `object`

是否通过 TCP 传输 UDP（UoT）．默认为 `false`．可以填写 `true`、版本号 `1` 或 `2`，也可以填写对象 `{ enabled: true, version: 2 }`．使用 `adtp-*` 传输时，默认（`false`）直接走带自动分片的原生 ADTP Datagram；显式设为 `true`、`1` 或 `2` 时仍走 ADTP 流内的 UoT．

**`udp-over-tcp-version`**: `integer`

UoT 版本，优先于 `udp-over-tcp` 中的版本．未启用 UoT 时不生效．可选值为 `1` 和 `2`．默认为 `2`．

**`transport`**: [`object`](#transport)

传输方式与插件．可选，省略时为 `tcp`．

**`tcp-congestion`**: [`object`](#tcp-congestion)

出站 TCP 连接的拥塞控制．可选，省略时保留系统默认值．仅影响本机 → 服务器方向，即上传，包含 UoT 连接，不影响原生 UDP．可用于 `tcp`、`tcp-plug-obfs` 和 `ws-plug-v2ray`，与 `tcp-plug-sip003` 或 `adtp-*` 同时配置会报错．通过 `dialer-proxy` 经其他出站拨号时，对外的物理 TCP 套接字由前置出站建立．

## `transport`

```yaml
transport:
  type: tcp-plug-obfs   # 选择一种传输
  config:               # 该传输的参数
    mode: http
```

先选 `type`，再按对应小节填写 `config`．两端的 `type` 必须一致．

| `type` | 用途 |
| --- | --- |
| `tcp` | 原生 TCP．默认值 |
| [`tcp-plug-obfs`](#type-tcp-plug-obfs) | 内置的 simple-obfs，伪装成 HTTP 或 TLS |
| [`ws-plug-v2ray`](#type-ws-plug-v2ray) | 内置的 v2ray-plugin，使用 WebSocket |
| [`tcp-plug-sip003`](#type-tcp-plug-sip003) | 外部 SIP003 插件 |
<!-- quote: adtp/table -->

以下字段可用于除 `adtp-*` 和 `tcp-plug-sip003` 以外所有类型的 `config`：

**`tfo`**: `boolean | 'auto'`

是否启用 TCP Fast Open．仅支持 Linux 和 Android．默认为 `false`．

`auto`：先尝试 TCP Fast Open．带数据的 SYN 丢失，或之后收不到回应时，暂停对该服务器使用，后续连接改用普通 TCP．暂停从 10 分钟开始，每次失败加倍，切换网络后重新尝试．有些网络会丢弃带数据的 SYN，此时 `true` 会使连接超时．

### `type: tcp-plug-obfs`

```yaml
transport:
  type: tcp-plug-obfs
  config:
    mode: http                            # http | tls．默认：http
    host: cover.example.org               # 伪装的域名．默认：server
    uri: /                                # 用于 http 的路径．默认：/
    # tfo: false                          # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
```

**`mode`**: `string`

伪装方式．可选值为 `http` 和 `tls`．默认为 `http`．

**`host`**: `string`

伪装使用的域名．省略时使用 `server`．

**`uri`**: `string`

`http` 方式的请求路径．默认为 `/`．

### `type: ws-plug-v2ray`

```yaml typical
transport:
  type: ws-plug-v2ray
  config:
    host: ws.example.org
    path: /ws
    tls: true
```

```yaml full
transport:
  type: ws-plug-v2ray
  config:
    host: ws.example.org                  # Host 和 SNI．默认：server
    path: /ws                             # 与服务端相同．默认：/
    mode: websocket                       # 唯一可用的值．默认：websocket
    mux: false                            # 唯一可用的值．默认：false
    tls: false                            # 默认：false
    disable-cert-verify: false            # 接受任何证书．默认：false
    # headers: { X-Custom: value }        # 附加的 HTTP 头．默认：无
    # tfo: false                          # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
```

**`host`**: `string`

WebSocket 请求的域名，同时用作 SNI．省略时使用 `server`．

**`path`**: `string`

WebSocket 路径，两端一致．默认为 `/`．

**`tls`**: `boolean`

是否使用 TLS．默认为 `false`．

**`headers`**: `object`

附加的 HTTP 头．可选．

**`disable-cert-verify`**: `boolean`

是否跳过证书校验．默认为 `false`．

**`mode`**: `string`

固定为 `websocket`，可以省略．

**`mux`**: `boolean`

只能为 `false`，可以省略．

### `type: tcp-plug-sip003`

```yaml
transport:
  type: tcp-plug-sip003
  config:
    plugin: /usr/local/bin/my-plugin      # 可执行文件．必填
    # opts: 'mode=example'                # 插件的参数．默认：无
```

**`plugin`**: `string`

插件的可执行文件．必填．

**`opts`**: `string` | `object`

插件参数，通过 `SS_PLUGIN_OPTIONS` 传给插件．可选．

> 注意：该传输不支持 `interface-name`、`bind-address`、`routing-mark`、`dialer-proxy` 和 `tcp-congestion`．

<!-- quote: adtp/sections-client -->

## `tcp-congestion`

在 Shadowsocks 出站中，该字段直接写在节点顶层，作用于本机发起的对外 TCP 套接字（`tcp`、`tcp-plug-obfs` 和 `ws-plug-v2ray`，含 UoT）．原生 UDP 不受影响．外部 `tcp-plug-sip003` 子进程与本机只走回环连接，`adtp-*` 不使用普通内核 TCP 套接字，因此均不能与 `tcp-congestion` 同时配置．

<!-- quote: tcp-congestion -->
