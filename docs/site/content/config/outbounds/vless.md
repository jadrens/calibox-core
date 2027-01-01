---
title: VLESS 出站
sidebar_label: VLESS
sidebar_position: 15.08
description: VLESS 客户端，以及 DirTLS、REALITY 等传输．
tag: outbounds
---

# VLESS 出站

```yaml typical dirtls
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      type: reality
      config:
        server-name: cover.example.org
        public-key: '<X25519 public key>'
        short-id: '<short id>'
        flow: xtls-rprx-vision
        ext:                                    # 启用 DirTLS，两端都要写．与 Xray 互通时删去 ext
          dirtls:
            enable: true
            secret: '<DirTLS secret>'           # 与服务端相同
```

```yaml full dirtls
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      type: reality
      config:
        # 其他参数同 reality
        server-name: cover.example.org
        public-key: '<X25519 public key>'
        short-id: '<short id>'
        flow: xtls-rprx-vision
        ext:                                    # 启用 DirTLS，两端都要写．与 Xray 互通时删去 ext
          dirtls:
            enable: true
            secret: '<DirTLS secret>'           # 与服务端相同
            max-ech: 240                        # 拼接后 ECH 载荷的最大字节数．默认：240
            ech-overflow: reality-chrome        # reality-chrome | side-channel | ignore．默认：reality-chrome
```

```yaml typical reality
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      type: reality
      config:
        server-name: cover.example.org
        public-key: '<X25519 public key>'
        short-id: '<short id>'
        flow: xtls-rprx-vision
```

```yaml full reality
<!-- quote: yaml-vless-outbound -->

    transport:
      type: reality
      config:
        <!-- quote: yaml-reality-client -->
```

```yaml typical tls
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      type: tls
      config:
        server-name: vless.example.org
```

```yaml full tls
<!-- quote: yaml-vless-outbound -->

    transport:
      type: tls
      config:
        <!-- quote: yaml-tls-client -->
        # alpn: [h2, http/1.1]                      # 默认：无
        # tfo: false                                # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
```

```yaml typical ws
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      type: ws
      config:
        path: /ws
```

```yaml full ws
<!-- quote: yaml-vless-outbound -->

    transport:
      type: ws
      config:
        <!-- quote: yaml-ws -->
        # tfo: false                                  # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
```

```yaml typical wss
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      type: wss
      config:
        path: /ws
        tls:
          server-name: vless.example.org
```

```yaml full wss
<!-- quote: yaml-vless-outbound -->

    transport:
      type: wss
      config:
        <!-- quote: yaml-ws -->
        # tfo: false                                  # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
        tls:                                          # 默认：{}
          <!-- quote: yaml-tls-client -->
          # alpn: [http/1.1]                          # 默认：无
```

```yaml typical xhttp
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      type: xhttp
      config:
        path: /xhttp
        tls:
          server-name: vless.example.org
```

```yaml full xhttp
<!-- quote: yaml-vless-outbound -->

    transport:
      type: xhttp
      config:
        <!-- quote: yaml-xhttp-common -->
        <!-- quote: yaml-xhttp-client -->
        # tfo: false                                  # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
        tls:                                          # 默认：无，使用明文 HTTP
          <!-- quote: yaml-tls-client -->
          alpn: [h2, http/1.1]                        # 默认：[h2, http/1.1]
```

```yaml typical adtp-udp
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-client-typical -->
```

```yaml full adtp-udp
<!-- quote: yaml-vless-outbound -->

    transport:                              # 不能与 dialer-proxy 同用
      <!-- quote: adtp/yaml-udp-client -->
```

```yaml typical adtp-udp-obfs
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-client-typical -->
```

```yaml full adtp-udp-obfs
<!-- quote: yaml-vless-outbound -->

    transport:                              # 不能与 dialer-proxy 同用
      <!-- quote: adtp/yaml-udp-obfs-client -->
```

```yaml typical adtp-udp-quic
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-client-typical -->
```

```yaml full adtp-udp-quic
<!-- quote: yaml-vless-outbound -->

    transport:                              # 不能与 dialer-proxy 同用
      <!-- quote: adtp/yaml-udp-quic-client -->
```

```yaml typical adtp-ftcp
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-client-typical -->
```

```yaml full adtp-ftcp
<!-- quote: yaml-vless-outbound -->

    transport:                              # 不能与 dialer-proxy 同用
      <!-- quote: adtp/yaml-ftcp-client -->
```

```yaml typical adtp-ftcp-tls
<!-- quote: yaml-vless-outbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tls-client-typical -->
```

```yaml full adtp-ftcp-tls
<!-- quote: yaml-vless-outbound -->

    transport:                              # 不能与 dialer-proxy 同用
      <!-- quote: adtp/yaml-ftcp-tls-client -->
```

```yaml typical tcp
<!-- quote: yaml-vless-outbound-typical -->
    transport:      # 默认的传输，可以省略整个 transport
      type: tcp
```

```yaml full tcp
<!-- quote: yaml-vless-outbound -->

    transport:
      type: tcp
      config:
        tfo: false                            # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
```

VLESS 出站．协议细节见 [VLESS](/docs/protocols/vless/) 和 [REALITY / Vision / DirTLS](/docs/protocols/dirtls/)．

> 提示：两端都使用 Calibox 时，建议启用 DirTLS：没有 TLS in TLS 特征，延迟和加密开销也更低．生成密钥和检查是否生效的方法见[启用 DirTLS](/docs/protocols/dirtls/#qi-yong-dirtls)．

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

**`allow-udp`**: `boolean`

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
| [`reality`](#type-reality) | 借用真实网站的 TLS 握手，不需要自己的证书．与 Xray 互通，两端都用 Calibox 时可以[启用 DirTLS](/docs/protocols/dirtls/#qi-yong-dirtls) |
| [`tls`](#type-tls) | 普通 TLS |
| [`ws`](#type-ws) | WebSocket，不加密 |
| [`wss`](#type-wss) | WebSocket 加 TLS |
| [`xhttp`](#type-xhttp) | 用普通 HTTP 请求承载，与 Xray 的 XHTTP 对应 |
| `tcp` | 裸 TCP．省略 `transport` 时的默认值 |
<!-- quote: adtp/table -->

以下字段可用于除 `adtp-*` 以外所有类型的 `config`：

**`tfo`**: `boolean | 'auto'`

是否启用 TCP Fast Open．仅在 Linux 和 Android 上生效，其他平台警告一次并回退为普通 TCP．默认为 `false`．

`auto`：先尝试 TCP Fast Open．带数据的 SYN 丢失，或之后收不到回应时，暂停对该服务器使用，后续连接改用普通 TCP．暂停从 10 分钟开始，每次失败加倍，切换网络后重新尝试．有些网络会丢弃带数据的 SYN，此时 `true` 会使连接超时．

### `type: reality`

```yaml typical
transport:
  type: reality
  config:
    server-name: cover.example.org
    public-key: '<X25519 public key>'
    short-id: '<short id>'
    flow: xtls-rprx-vision
    ext:                                # 启用 DirTLS，两端都要写．与 Xray 互通时删去 ext
      dirtls:
        enable: true
        secret: '<DirTLS secret>'           # 与服务端相同
```

```yaml full
transport:
  type: reality
  config:
    <!-- quote: yaml-reality-client -->
```

**`server-name`**: `string`

借用的目标 SNI．必填．

**`public-key`**: `string`

服务端的 X25519 公钥，使用 Base64URL 编码．必填．

**`short-id`**: `string`

短标识．由偶数位十六进制字符组成，长度为 `0–16` 字符．默认为空．

**`flow`**: `string`

VLESS 流控方式，必须与服务端为该用户设置的一致．可选．可选值：

- 省略：不使用 Vision．数据全程由 REALITY 加密，永不直传．
- `xtls-rprx-vision`：使用 Vision，拦截 UDP/443．
- `xtls-rprx-vision-udp443`：使用 Vision，放行 UDP/443．

**`x25519mlkem768`**: `boolean`

是否在 ClientHello 中优先提供 X25519MLKEM768 混合密钥交换．默认为 `true`．

**`mldsa65-verify`**: `string`

ML-DSA-65 公钥，使用 Base64URL 编码，用于校验服务端的后量子签名．可选．

**`client-fingerprint`**: `string`

模拟的客户端 TLS 指纹．默认为 `chrome`，目前仅支持 `chrome`．

**`client-ver`**: `string`

写入 SessionId 的客户端版本，供服务端的 `ver-limit` 校验．默认为 `26.3.27`．

**`tcp-congestion`**: [`object`](#transport-config-tcp-congestion)

每条连接的 TCP 拥塞控制．可选．省略时，DirTLS 使用 `algorithm: bbr`，否则保持系统默认．

**`ext`**: [`object`](#transport-config-ext)

其他实现不支持的参数．可选．

### `type: tls`

```yaml typical
transport:
  type: tls
  config:
    server-name: vless.example.org
```

```yaml full
transport:
  type: tls
  config:
    <!-- quote: yaml-tls-client -->
    # alpn: [h2, http/1.1]                      # 默认：无
    # tfo: false                                # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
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

```yaml typical
transport:
  type: ws
  config:
    path: /ws
```

```yaml full
transport:
  type: ws
  config:
    <!-- quote: yaml-ws -->
    # tfo: false                                  # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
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

```yaml typical
transport:
  type: wss
  config:
    path: /ws
    tls:
      server-name: vless.example.org
```

```yaml full
transport:
  type: wss
  config:
    <!-- quote: yaml-ws -->
    # tfo: false                                  # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
    tls:                                          # 默认：{}
      <!-- quote: yaml-tls-client -->
      # alpn: [http/1.1]                          # 默认：无
```

包含 [`ws`](#type-ws) 的全部字段，另加：

**`tls`**: [`object`](#type-tls)

TLS 参数．可选．字段与 [`type: tls`](#type-tls) 的 `config` 相同．

### `type: xhttp`

```yaml typical
transport:
  type: xhttp
  config:
    path: /xhttp
    tls:
      server-name: vless.example.org
```

```yaml full
transport:
  type: xhttp
  config:
    <!-- quote: yaml-xhttp-common -->
    <!-- quote: yaml-xhttp-client -->
    # tfo: false                                  # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
    tls:                                          # 默认：无，使用明文 HTTP
      <!-- quote: yaml-tls-client -->
      alpn: [h2, http/1.1]                        # 默认：[h2, http/1.1]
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

<!-- quote: adtp/sections-client -->

## `transport.config.ext`

```yaml
flow: xtls-rprx-vision
ext:
  dirtls:
    enable: true                        # 启用 DirTLS
    secret: '<DirTLS secret>'           # 两端相同
    max-ech: 240                        # ECH 载荷上限
    ech-overflow: reality-chrome        # 超过上限时的处理
  # <!-- quote: yaml-vision-seed -->
```

`type: reality` 中不与主流协议兼容的参数．DirTLS 与 `vision-seed` 都需要用 `flow` 启用 Vision．

**`dirtls.enable`**: `boolean`

是否启用 DirTLS．默认为 `false`，此时为标准 REALITY，与 Xray 互通．启用时两端都必须是 Calibox，并设置 `dirtls.secret`．

**`dirtls.secret`**: `string`

DirTLS 的共享密钥，两端必须一致．`dirtls.enable: true` 时必填．关闭 DirTLS 时可以保留，不起作用．

**`dirtls.max-ech`**: `integer`

拼接后 ECH 载荷的最大字节数．DirTLS 会让应用的 ECH 载荷增加 `32` 字节．默认为 `240`，即 Chrome 使用的最大长度．范围为 `144–16000`．

**`dirtls.ech-overflow`**: `string`

超过 `max-ech` 时的处理．默认为 `reality-chrome`．

- `reality-chrome`：改用 REALITY 连接，外观与 Chrome 相同，ECH 载荷为 Chrome 的最小长度 `144`．应用不是 Chrome（例如 Firefox），或 ECH 载荷不是 Chrome 的长度时，也改用 REALITY，载荷为 Chrome 四种长度中随机的一种．
- `side-channel`：照常拼接，载荷同样为 `144` 字节，不多一次往返．放不下的部分经另一条 REALITY 连接发送．该连接由客户端对每个节点保持一条，丢包时增加到最多四条以发送冗余包，节点 5 分钟没有流量时关闭．连接尚未建立或已断开时，按 `reality-chrome` 处理．需要服务端支持．见[专用连接](/docs/protocols/dirtls/#zhuan-yong-lian-jie-side-channel)．
- `ignore`：照常拼接，不受 `max-ech` 限制．少一次往返，但会出现 Chrome 没有的长度．

这两项只用于出站．无论如何设置，放不进 `32` 字节的目标都改用 REALITY，例如很长的域名．

**`vision-seed`**: [`object`](#transport-config-ext-vision-seed)

Vision 填充参数．可选．

<!-- quote: vision-seed -->

## `transport.config.tcp-congestion`

<!-- quote: tcp-congestion -->
