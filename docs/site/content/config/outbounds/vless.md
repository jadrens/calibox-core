---
title: VLESS 出站
sidebar_label: VLESS
sidebar_position: 15.08
description: VLESS 客户端，以及 DirTLS、REALITY 等传输．
tag: outbounds
---

# VLESS 出站

```yaml
outbounds:
  - name: upstream-vless                        # 名称，不能重复．必填
    type: vless                                 # 必填
    server: vless.example.org                   # 域名或 IP．必填
    port: 443                                   # 1-65535．必填
    uuid: '<UUID>'                              # 没有 user 时必填
    # user: alice                               # 代替 uuid，引用顶层 users
    # encryption: none                          # none | mlkem768x25519plus 字符串．默认：none
    # enable-udp: true                          # 默认：true
    # xudp-reuse-mode: source                   # source | multi-session．默认：source
    # xudp-max-sessions: 16                     # 仅用于 multi-session，1-65535．默认：16
    <!-- quote: yaml-dial -->

    transport:                                  # 只能选择一种．默认：type 为 tcp
      type: dirtls-reality-vision               # 或 reality-vision，不填写 splice-secret
      config:
        server-name: cover.example.org          # 服务端 server-names 中的一项．必填
        public-key: '<X25519 public key>'       # 服务端的公钥．必填
        splice-secret: '<splice secret>'        # 与服务端相同
        short-id: '<short id>'                  # 服务端 short-ids 中的一项．默认：空
        # flow: xtls-rprx-vision-udp443         # 或 xtls-rprx-vision，拦截 UDP 443．默认：xtls-rprx-vision-udp443
        # enable-x25519mlkem768: true           # 后量子密钥交换．默认：true
        # mldsa65-verify: '<ML-DSA-65 key>'     # 校验后量子签名．默认：无
        # client-fingerprint: chrome            # 唯一可用的值．默认：chrome
        # client-ver: '26.3.27'                 # 供服务端的 ver-limit 检查．默认：26.3.27
        <!-- quote: yaml-vision-seed -->
        # enable-tfo: false                     # TCP Fast Open，仅 Linux 和 Android．默认：false
        # tcp-congestion:                       # 默认：dirtls-reality-vision 为以下值，否则为系统设置
        #   algorithm: bbr                      # bbr | brutal | system．默认：bbr
        <!-- quote: yaml-tcp-congestion -->

    # transport:                                      # TLS
    #   type: tls
    #   config:
    #     <!-- quote: yaml-tls-client -->
    #     # alpn: [h2, http/1.1]                      # 默认：无
    #     # enable-tfo: false                         # TCP Fast Open，仅 Linux 和 Android．默认：false

    # transport:                                        # WebSocket
    #   type: wss                                       # 或 ws，不填写 tls
    #   config:
    #     <!-- quote: yaml-ws -->
    #     # enable-tfo: false                           # TCP Fast Open，仅 Linux 和 Android．默认：false
    #     tls:                                          # 默认：{}
    #       <!-- quote: yaml-tls-client -->
    #       # alpn: [http/1.1]                          # 默认：无

    # transport:                                        # XHTTP
    #   type: xhttp
    #   config:
    #     <!-- quote: yaml-xhttp-common -->
    #     <!-- quote: yaml-xhttp-client -->
    #     # enable-tfo: false                           # TCP Fast Open，仅 Linux 和 Android．默认：false
    #     tls:                                          # 默认：无，使用明文 HTTP
    #       <!-- quote: yaml-tls-client -->
    #       alpn: [h2, http/1.1]                        # 默认：[h2, http/1.1]

    # transport:                                # ADTP，用于丢包的线路．不能与 dialer-proxy 同用
    #   type: adtp-udp                          # adtp-udp | adtp-udp-obfs | adtp-udp-quic | adtp-ftcp-driver | adtp-ftcp-tun | adtp-ftcp-raw
    #   config:
    #     cipher: none                          # none | auto | auto-fast | 其他套件．默认：none
    #     <!-- quote: yaml-adtp-common -->
    #     <!-- quote: yaml-adtp-client -->

    # transport:                                # 裸 TCP．默认值
    #   type: tcp
    #   config:
    #     # enable-tfo: false                   # TCP Fast Open，仅 Linux 和 Android．默认：false
```

VLESS 出站．协议细节见 [VLESS / DirTLS](/docs/protocols/dirtls/)．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `vless`．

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

**`uuid`**: `string`

VLESS 用户的 UUID．必填，也可以改用 `user` 引用用户．

**`user`**: `string` | `object`

引用顶层 [`users`](/docs/config/users/) 中的用户，使用其 `uuid`．可选．不能与 `uuid` 同时使用．

**`encryption`**: `string`

VLESS 内层加密方式．默认为 `none`．使用后量子加密时，格式为 `mlkem768x25519plus.<方式>.<RTT>.<密钥>`．

- `<方式>`：`native`、`xorpub` 或 `random`，与服务端一致．
- `<RTT>`：`1rtt`，或用 `0rtt` 以 0-RTT 恢复．
- `<密钥>`：服务端的 X25519 公钥或 ML-KEM-768 封装密钥，使用 Base64URL 编码．多个密钥用 `.` 分隔．

**`xudp-reuse-mode`**: `string`

XUDP 隧道的复用方式．可选值为 `source` 和 `multi-session`．默认为 `source`．`source` 按源复用，`multi-session` 将多个会话放入隧道池．

**`xudp-max-sessions`**: `integer`

`multi-session` 模式下的会话数上限．默认为 `16`，取值范围为 `1–65535`．仅用于 `multi-session`．

**`enable-udp`**: `boolean`

是否支持转发 UDP．默认为 `true`．

**`transport`**: [`object`](#transport)

传输方式及其参数．可选，省略时为裸 `tcp`．

## `transport`

```yaml
transport:
  type: ws       # 选择一种传输
  config: {}     # 该传输的参数
```

先选 `type`，再按对应小节填写 `config`．两端的 `type` 必须一致．

| `type` | 用途 |
| --- | --- |
| [`dirtls-reality-vision`](#type-dirtls-reality-vision) | 借用真实网站的 TLS 握手，不需要自己的证书．两端都用 Calibox 时选它 |
| [`reality-vision`](#type-reality-vision) | 标准 REALITY 与 Vision，与 Xray 互通 |
| [`tls`](#type-tls) | 普通 TLS |
| [`ws`](#type-ws) | WebSocket，不加密 |
| [`wss`](#type-wss) | WebSocket 加 TLS |
| [`xhttp`](#type-xhttp) | 用普通 HTTP 请求承载，与 Xray 的 XHTTP 对应 |
| `tcp` | 裸 TCP．省略 `transport` 时的默认值 |
| [`adtp-*`](#type-adtp) | ADTP，用于高丢包或 UDP 限速的线路 |

以下字段可用于除 `adtp-*` 以外所有类型的 `config`：

**`enable-tfo`**: `boolean`

是否启用 TCP Fast Open．仅支持 Linux 和 Android．默认为 `false`．

### `type: dirtls-reality-vision`

```yaml
transport:
  type: dirtls-reality-vision
  config:
    server-name: cover.example.org
    public-key: '<X25519 公钥>'
    splice-secret: '<共享拼接密钥>'
    short-id: '<短标识>'
```

**`server-name`**: `string`

借用的目标 SNI．必填．

**`public-key`**: `string`

服务端的 X25519 公钥，使用 Base64URL 编码．必填．

**`short-id`**: `string`

短标识．由偶数位十六进制字符组成，长度为 `0–16` 字符．默认为空．

**`splice-secret`**: `string`

DirTLS 的共享拼接密钥，与服务端一致．省略时使用普通的 REALITY 连接，不拼接．使用 `reality-vision` 时必须省略．

**`flow`**: `string`

VLESS 流控方式．默认为 `xtls-rprx-vision-udp443`，放行 UDP/443．设为 `xtls-rprx-vision` 时拦截 UDP/443．

**`enable-x25519mlkem768`**: `boolean`

是否在 ClientHello 中优先提供 X25519MLKEM768 混合密钥交换．默认为 `true`．

**`mldsa65-verify`**: `string`

ML-DSA-65 公钥，使用 Base64URL 编码，用于校验服务端的后量子签名．可选．

**`client-fingerprint`**: `string`

模拟的客户端 TLS 指纹．默认为 `chrome`，目前仅支持 `chrome`．

**`client-ver`**: `string`

写入 SessionId 的客户端版本，供服务端的 `ver-limit` 校验．默认为 `26.3.27`．

**`vision-seed`**: [`object`](#transport-config-vision-seed)

Vision 填充参数．可选．

**`tcp-congestion`**: [`object`](#transport-config-tcp-congestion)

该出站每条连接的 TCP 拥塞控制．可选．省略时，`dirtls-reality-vision` 使用 `algorithm: bbr`，`reality-vision` 保持系统默认．

### `type: reality-vision`

```yaml
transport:
  type: reality-vision
  config:
    server-name: cover.example.org
    public-key: '<X25519 公钥>'
    short-id: '<短标识>'
```

`config` 的字段与 [`dirtls-reality-vision`](#type-dirtls-reality-vision) 相同，有两处区别：

- 不能填写 `splice-secret`．
- 省略 `tcp-congestion` 时保持系统默认的拥塞控制．

### `type: tls`

```yaml
transport:
  type: tls
  config:
    server-name: vless.example.org
```

**`server-name`**: `string`

SNI，同时用于校验证书．省略时使用 `server`．

**`ca-file` / `ca`**: `string` / `字符串列表`

自定义 CA：文件路径，或 PEM 文本行的数组．可选．填写后不再使用内置的根证书．两者只能选择一项，不能与 `disable-cert-verify: true` 同时使用．

**`disable-cert-verify`**: `boolean`

是否跳过证书校验．默认为 `false`．

**`alpn`**: `字符串列表`

TLS ALPN 列表．可选．

**`client-cert-file` / `client-key-file`**: `string`

mTLS 使用的客户端证书与私钥．可选，必须同时填写．也可以用 `client-cert` 和 `client-key` 填写 PEM 文本行的数组．

**`ech-config`**: `string`

Base64 编码的 ECHConfigList．可选．

### `type: ws`

```yaml
transport:
  type: ws
  config:
    path: /ws
```

**`path`**: `string`

请求路径，必须以 `/` 开头，两端一致．默认为 `/`．

**`headers`**: `object`

附加的 HTTP 头．可选．

**`max-early-data`**: `integer`

随握手请求发送的早期数据上限，单位为字节．取值范围为 `1–65536`．省略时关闭．

**`early-data-header-name`**: `string`

携带早期数据的 HTTP 头．默认为 `Sec-WebSocket-Protocol`．设置 `max-early-data` 时，不能同时写在 `headers` 中．

### `type: wss`

```yaml
transport:
  type: wss
  config:
    path: /ws
    tls:
      server-name: vless.example.org
```

包含 [`ws`](#type-ws) 的全部字段，另加：

**`tls`**: [`object`](#type-tls)

TLS 参数．可选．字段与 [`type: tls`](#type-tls) 的 `config` 相同．

### `type: xhttp`

```yaml
transport:
  type: xhttp
  config:
    path: /xhttp
    mode: auto
    tls:
      server-name: vless.example.org
```

**`path`**: `string`

请求路径，两端一致．默认为 `/`．

**`host`**: `string`

请求的 `Host`．省略时使用 TLS 的 `server-name`，没有 TLS 时使用 `server`．

**`mode`**: `string`

上传方式．可选值为 `auto`、`packet-up`、`stream-up` 和 `stream-one`．默认为 `auto`，即 `packet-up`．

**`tls`**: [`object`](#type-tls)

TLS 参数．可选，字段与 [`type: tls`](#type-tls) 的 `config` 相同．`alpn` 默认为 `[h2, http/1.1]`．除非 `alpn` 只有 `[http/1.1]`，否则使用 HTTP/2．不支持 `h3`．省略 `tls` 时使用明文 HTTP/1.1．

<!-- quote: xhttp-common -->

<!-- quote: xhttp-client -->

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

<!-- quote: vision-seed -->

## `transport.config.tcp-congestion`

<!-- quote: tcp-congestion -->
