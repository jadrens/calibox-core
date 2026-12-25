---
title: Shadowsocks 出站
sidebar_label: Shadowsocks
sidebar_position: 15.06
description: Shadowsocks 与 SS2022 客户端．
tag: outbounds
---

# Shadowsocks 出站

```yaml
outbounds:
  - name: upstream-ss                           # 名称，不能重复．必填
    type: ss                                    # ss | ss2022．必填
    server: ss.example.org                      # 域名或 IP．必填
    port: 8388                                  # 1-65535．必填
    cipher: chacha20-ietf-poly1305              # 见下文 cipher．必填
    password: '<password>'                      # ss2022 填写 Base64 密钥
    # user: alice                               # 代替 password，引用顶层 users
    # enable-udp: true                          # 默认：true
    # udp-over-tcp: false                       # false | true | 1 | 2 | { enabled, version }．默认：false（adtp-* 默认走原生 ADTP Datagram）
    # udp-over-tcp-version: 2                   # 1 | 2，与 udp-over-tcp 同用．默认：2
    <!-- quote: yaml-dial -->

    # transport:                                # 默认：type 为 tcp
    #   type: tcp                               # 原生 TCP
    #   config:
    #     # enable-tfo: false                   # TCP Fast Open，仅 Linux 和 Android．默认：false

    # transport:                                # simple-obfs．transport 只能选择一种
    #   type: tcp-plug-obfs
    #   config:
    #     mode: http                            # http | tls．默认：http
    #     host: cover.example.org               # 伪装的域名．默认：server
    #     uri: /                                # 用于 http 的路径．默认：/
    #     # enable-tfo: false                   # TCP Fast Open，仅 Linux 和 Android．默认：false

    # transport:                                # v2ray-plugin
    #   type: ws-plug-v2ray
    #   config:
    #     host: ws.example.org                  # Host 和 SNI．默认：server
    #     path: /ws                             # 与服务端相同．默认：/
    #     mode: websocket                       # 唯一可用的值．默认：websocket
    #     mux: false                            # 唯一可用的值．默认：false
    #     tls: false                            # 默认：false
    #     disable-cert-verify: false            # 接受任何证书．默认：false
    #     # headers: { X-Custom: value }        # 附加的 HTTP 头．默认：无
    #     # enable-tfo: false                   # TCP Fast Open，仅 Linux 和 Android．默认：false

    # transport:                                # 外部 SIP003 插件
    #   type: tcp-plug-sip003
    #   config:
    #     plugin: /usr/local/bin/my-plugin      # 可执行文件．必填
    #     # opts: 'mode=example'                # 插件的参数．默认：无

    # transport:                                # ADTP，用于丢包的线路．不能与 dialer-proxy 同用
    #   type: adtp-udp                          # adtp-udp | adtp-udp-obfs | adtp-udp-quic | adtp-ftcp-driver | adtp-ftcp-tun | adtp-ftcp-raw
    #   config:
    #     cipher: none                          # none | auto | auto-fast | 其他套件．默认：none
    #     <!-- quote: yaml-adtp-common -->
    #     <!-- quote: yaml-adtp-client -->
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

**`enable-udp`**: `boolean`

是否支持转发 UDP．默认为 `true`．

**`udp-over-tcp`**: `boolean` | `integer` | `object`

是否通过 TCP 传输 UDP（UoT）．默认为 `false`．可以填写 `true`、版本号 `1` 或 `2`，也可以填写对象 `{ enabled: true, version: 2 }`．使用 `adtp-*` 传输时，默认（`false`）直接走带自动分片的原生 ADTP Datagram；显式设为 `true`、`1` 或 `2` 时仍走 ADTP 流内的 UoT．

**`udp-over-tcp-version`**: `integer`

UoT 版本，优先于 `udp-over-tcp` 中的版本．未启用 UoT 时不生效．可选值为 `1` 和 `2`．默认为 `2`．

**`transport`**: [`object`](#transport)

传输方式与插件．可选，省略时为 `tcp`．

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
| [`adtp-*`](#type-adtp) | ADTP，用于高丢包或 UDP 限速的线路 |

以下字段可用于除 `adtp-*` 和 `tcp-plug-sip003` 以外所有类型的 `config`：

**`enable-tfo`**: `boolean`

是否启用 TCP Fast Open．仅支持 Linux 和 Android．默认为 `false`．

### `type: tcp-plug-obfs`

```yaml
transport:
  type: tcp-plug-obfs
  config:
    mode: http
    host: cover.example.org
    uri: /
```

**`mode`**: `string`

伪装方式．可选值为 `http` 和 `tls`．默认为 `http`．

**`host`**: `string`

伪装使用的域名．省略时使用 `server`．

**`uri`**: `string`

`http` 方式的请求路径．默认为 `/`．

### `type: ws-plug-v2ray`

```yaml
transport:
  type: ws-plug-v2ray
  config:
    host: ws.example.org
    path: /ws
    tls: true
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
    plugin: /usr/local/bin/my-plugin
    opts: 'mode=example'
```

**`plugin`**: `string`

插件的可执行文件．必填．

**`opts`**: `string` | `object`

插件参数，通过 `SS_PLUGIN_OPTIONS` 传给插件．可选．

> 注意：该传输不支持 `interface-name`、`bind-address`、`routing-mark` 和 `dialer-proxy`．

### `type: adtp-*`

```yaml
transport:
  type: adtp-udp
  config:
    mode: fec
    startup: normal
```

- `adtp-udp`：标准 UDP，不需要特权．
- `adtp-udp-obfs`：同样是 UDP，但用 `obfs-password` 加扰整个报文，不需要特权．
- `adtp-udp-quic`：外形是 QUIC 的 UDP，不需要特权．必须设置 `sni` 和 `psk`，`cipher` 不能为 `none`．
- `adtp-ftcp-driver`：用 eBPF TCX/XDP 构造 Fake-TCP．需要 `CAP_BPF` 和 `CAP_NET_ADMIN`，以及 Linux 5.10+．
- `adtp-ftcp-tun`：用用户态 TUN 和 `nf_tables` NAT 构造 Fake-TCP．需要 `CAP_NET_ADMIN`．
- `adtp-ftcp-raw`：用原始套接字在用户态构造 Fake-TCP，支持 IPv4 和 IPv6．需要 `CAP_NET_RAW` 和 `CAP_NET_ADMIN`，以及 Linux 5.12+．

它们的 `config` 字段相同．协议细节见 [ADTP](/docs/protocols/adtp/)．不支持 `dialer-proxy` 和 `allowed-dialer-group`．

<!-- quote: adtp-common -->

<!-- quote: adtp-client -->
