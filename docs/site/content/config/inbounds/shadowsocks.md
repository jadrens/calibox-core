---
title: Shadowsocks 入站
sidebar_label: Shadowsocks
sidebar_position: 14.06
description: Shadowsocks 与 SS2022 监听端．
tag: inbounds
---

# Shadowsocks 入站

```yaml
inbounds:
  - name: local-ss                              # 名称，不能重复．必填
    type: ss                                    # ss | ss2022．必填
    listen: '127.0.0.1:17895'                   # IP:port 或列表．必填
    # interface-name: eth0                      # 绑定网卡．默认：不绑定
    cipher: aes-128-gcm                         # 见下文 cipher．必填
    password: '<password>'                      # ss2022 填写 Base64 密钥
    # user: alice                               # 代替 password，引用顶层 users
    # enable-udp: true                          # 原生 UDP 和 UoT．默认：true

    # transport:                                # 默认：type 为 tcp
    #   type: tcp                               # 原生 TCP
    #   config:
    #     # enable-tfo: false                   # TCP Fast Open，仅 Linux 和 Android．默认：false

    # transport:                                # simple-obfs．transport 只能选择一种
    #   type: tcp-plug-obfs
    #   config:
    #     mode: http                            # http | tls．默认：http
    #     # enable-tfo: false                   # TCP Fast Open，仅 Linux 和 Android．默认：false

    # transport:                                # v2ray-plugin
    #   type: ws-plug-v2ray
    #   config:
    #     host: ws.example.org                  # 只接受该 Host．默认：不限
    #     path: /ws                             # 与客户端相同．默认：/，不限路径
    #     mode: websocket                       # 唯一可用的值．默认：websocket
    #     mux: false                            # 唯一可用的值．默认：false
    #     tls: false                            # 默认：false
    #     # certificate: ./certs/fullchain.pem  # 文件或 PEM 文本．tls: true 时必填
    #     # private-key: ./certs/key.pem        # 文件或 PEM 文本．tls: true 时必填
    #     # enable-tfo: false                   # TCP Fast Open，仅 Linux 和 Android．默认：false

    # transport:                                # 外部 SIP003 插件
    #   type: tcp-plug-sip003
    #   config:
    #     plugin: /usr/local/bin/my-plugin      # 可执行文件．必填
    #     # opts: 'mode=example'                # 插件的参数．默认：无

    # transport:                                # ADTP，用于丢包的线路
    #   type: adtp-udp                          # adtp-udp | adtp-udp-obfs | adtp-udp-quic | adtp-ftcp-driver | adtp-ftcp-tun | adtp-ftcp-raw
    #   config:
    #     cipher: none                          # none | auto | auto-fast | 其他套件．默认：none
    #     <!-- quote: yaml-adtp-common -->
    #     <!-- quote: yaml-adtp-server -->
```

`ss` 对应 SIP004 AEAD，`ss2022` 对应 SIP022．两者字段相同，只有 `cipher` 的取值和 `password` 的格式不同．协议细节见 [Shadowsocks](/docs/protocols/shadowsocks/)．

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME` 和 `proxy.tun.inbound` 引用．

**`type`**: `string`

必填，填写 `ss` 或 `ss2022`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．可以写[多个端口](/docs/config/inbounds/#duo-ge-duan-kou)．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．绑定不同网卡的入站可以使用相同端口．使用 `adtp-ftcp-*` 时改用 `driver-iface` 或 `tun-name`．

**`cipher`**: `string`

加密套件．必填．可选值取决于入站类型．

- `ss` 的标准套件为 `aes-128-gcm`、`aes-256-gcm` 和 `chacha20-ietf-poly1305`．
- `ss` 的 Calibox 专有套件为 `none`、`plain`、`chacha8-lite`、`chacha8-ietf-poly1305` 和 `chacha12-ietf-poly1305`．
- `ss2022` 的标准套件为 `2022-blake3-aes-128-gcm`（16B 密钥）、`2022-blake3-aes-256-gcm`（32B 密钥）和 `2022-blake3-chacha20-poly1305`（32B 密钥）．
- `ss2022` 的 Calibox 专有套件为 `2022-blake3-none`、`2022-blake3-chacha8-lite`、`2022-blake3-chacha8-poly1305` 和 `2022-blake3-chacha12-poly1305`，密钥可以为 16B 或 32B．

> 注意：Calibox 专有套件不兼容标准客户端，只能在两端都是 Calibox 时使用．

**`password`**: `string`

共享口令或主密钥．不能与 `user` 同时使用．

- `ss` 使用预共享口令．套件为 `none` 或 `plain` 时可以留空．
- `ss2022` 使用 Base64 编码的主密钥，长度必须与 `cipher` 匹配．

使用 `ss2022` 时，服务端与客户端的密钥相同，可以用以下命令生成（`aes-128` 方式用 `16`，其他方式用 `32`）：

```sh
openssl rand -base64 16
```

**`user`**: `string` | `object`

引用顶层 [`users`](/docs/config/users/) 中的用户，使用其 `password`．可选．不能与 `password` 同时使用．

**`enable-udp`**: `boolean`

是否在同一端口监听原生 UDP，并接受 UoT（UDP-over-TCP）．默认为 `true`．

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

插件的 `config` 也可以写成以分号分隔的 SIP003 字符串．

以下字段可用于除 `adtp-*` 和 `tcp-plug-sip003` 以外所有类型的 `config`：

**`enable-tfo`**: `boolean`

是否启用 TCP Fast Open．仅支持 Linux 和 Android．默认为 `false`．

### `type: tcp-plug-obfs`

```yaml
transport:
  type: tcp-plug-obfs
  config:
    mode: http
```

**`mode`**: `string`

伪装方式，与客户端一致．可选值为 `http` 和 `tls`．默认为 `http`．

### `type: ws-plug-v2ray`

```yaml
transport:
  type: ws-plug-v2ray
  config:
    host: ws.example.org
    path: /ws
    tls: true
    certificate: ./certs/fullchain.pem
    private-key: ./certs/key.pem
```

**`host`**: `string`

只接受该 `Host` 的请求，其他请求返回 `404`．可选，省略时接受任意 `Host`．

**`path`**: `string`

WebSocket 路径，两端一致．默认为 `/`，接受任意路径．

**`tls`**: `boolean`

是否使用 TLS．默认为 `false`．

**`certificate` / `private-key`**: `string`

证书与私钥，填写文件路径或 PEM 文本．`tls: true` 时必填．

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

> 注意：该传输不支持 `interface-name`．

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
- `adtp-udp-quic`：外形是 QUIC 的 UDP，不需要特权．必须设置 `psks`，`cipher` 不能为 `none`．
- `adtp-ftcp-driver`：用 eBPF TCX/XDP 构造 Fake-TCP．需要 `CAP_BPF` 和 `CAP_NET_ADMIN`，以及 Linux 5.10+．
- `adtp-ftcp-tun`：用用户态 TUN 和 `nf_tables` NAT 构造 Fake-TCP．需要 `CAP_NET_ADMIN`．
- `adtp-ftcp-raw`：用原始套接字在用户态构造 Fake-TCP，支持 IPv4 和 IPv6．需要 `CAP_NET_RAW` 和 `CAP_NET_ADMIN`，以及 Linux 5.12+．

它们的 `config` 字段相同．协议细节见 [ADTP](/docs/protocols/adtp/)．

<!-- quote: adtp-common -->

<!-- quote: adtp-server -->
