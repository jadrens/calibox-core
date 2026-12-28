---
title: VLESS 入站
sidebar_label: VLESS
sidebar_position: 14.08
description: VLESS 监听端，以及 DirTLS、REALITY 等传输．
tag: inbounds
---

# VLESS 入站

```yaml typical dirtls
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      type: reality
      config:
        server-names: [cover.example.org]
        target: 'cover.example.org:443'       # 其他访问者看到的网站
        private-key: '<X25519 private key>'
        short-ids: ['<short id>']
        flow: xtls-rprx-vision
        ext:                                    # 启用 DirTLS，两端都要写．与 Xray 互通时删去 ext
          dirtls:
            enable: true
            secret: '<DirTLS secret>'           # 与客户端相同
```

```yaml full dirtls
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      type: reality
      config:
        # 其他参数同 reality
        server-names: [cover.example.org]
        target: 'cover.example.org:443'       # 其他访问者看到的网站
        private-key: '<X25519 private key>'
        short-ids: ['<short id>']
        flow: xtls-rprx-vision
        ext:                                    # 启用 DirTLS，两端都要写．与 Xray 互通时删去 ext
          dirtls:
            enable: true
            secret: '<DirTLS secret>'           # 与客户端相同
```

```yaml typical reality
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      type: reality
      config:
        server-names: [cover.example.org]
        target: 'cover.example.org:443'       # 其他访问者看到的网站
        private-key: '<X25519 private key>'
        short-ids: ['<short id>']
        flow: xtls-rprx-vision
```

```yaml full reality
<!-- quote: yaml-vless-inbound -->

    transport:
      type: reality
      config:
        <!-- quote: yaml-reality-server -->
```

```yaml typical tls
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      type: tls
      config:
        certs:
          - cert-file: ./certs/fullchain.pem
            key-file: ./certs/key.pem
```

```yaml full tls
<!-- quote: yaml-vless-inbound -->

    transport:
      type: tls
      config:
        <!-- quote: yaml-tls-server -->
        # alpn: [h2, http/1.1]                      # 默认：无
        # tfo: false                                # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
```

```yaml typical ws
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      type: ws
      config:
        path: /ws
```

```yaml full ws
<!-- quote: yaml-vless-inbound -->

    transport:
      type: ws
      config:
        <!-- quote: yaml-ws -->
        # tfo: false                                  # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
```

```yaml typical wss
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      type: wss
      config:
        path: /ws
        tls:
          certs:
            - cert-file: ./certs/fullchain.pem
              key-file: ./certs/key.pem
```

```yaml full wss
<!-- quote: yaml-vless-inbound -->

    transport:
      type: wss
      config:
        <!-- quote: yaml-ws -->
        # tfo: false                                  # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
        tls:                                          # wss 必填
          <!-- quote: yaml-tls-server -->
          # alpn: [http/1.1]                          # 默认：无
```

```yaml typical xhttp
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      type: xhttp
      config:
        path: /xhttp
        tls:
          certs:
            - cert-file: ./certs/fullchain.pem
              key-file: ./certs/key.pem
```

```yaml full xhttp
<!-- quote: yaml-vless-inbound -->

    transport:
      type: xhttp
      config:
        <!-- quote: yaml-xhttp-common -->
        <!-- quote: yaml-xhttp-server -->
        # tfo: false                                  # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
        tls:                                          # 默认：无，使用明文 HTTP
          <!-- quote: yaml-tls-server -->
          alpn: [h2, http/1.1]                        # 默认：[h2, http/1.1]
```

```yaml typical adtp-udp
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-server-typical -->
```

```yaml full adtp-udp
<!-- quote: yaml-vless-inbound -->

    transport:
      <!-- quote: adtp/yaml-udp-server -->
```

```yaml typical adtp-udp-obfs
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-server-typical -->
```

```yaml full adtp-udp-obfs
<!-- quote: yaml-vless-inbound -->

    transport:
      <!-- quote: adtp/yaml-udp-obfs-server -->
```

```yaml typical adtp-udp-quic
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-server-typical -->
```

```yaml full adtp-udp-quic
<!-- quote: yaml-vless-inbound -->

    transport:
      <!-- quote: adtp/yaml-udp-quic-server -->
```

```yaml typical adtp-ftcp
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-server-typical -->
```

```yaml full adtp-ftcp
<!-- quote: yaml-vless-inbound -->

    transport:
      <!-- quote: adtp/yaml-ftcp-server -->
```

```yaml typical adtp-ftcp-tls
<!-- quote: yaml-vless-inbound-typical -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tls-server-typical -->
```

```yaml full adtp-ftcp-tls
<!-- quote: yaml-vless-inbound -->

    transport:
      <!-- quote: adtp/yaml-ftcp-tls-server -->
```

```yaml typical tcp
<!-- quote: yaml-vless-inbound-typical -->
    transport:      # 默认的传输，可以省略整个 transport
      type: tcp
```

```yaml full tcp
<!-- quote: yaml-vless-inbound -->

    transport:
      type: tcp
      config:
        tfo: false                            # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
```

VLESS 入站，支持 DirTLS、标准 REALITY、TLS、WS、WSS、XHTTP、裸 TCP 与 ADTP 传输．协议细节见 [VLESS](/docs/protocols/vless/) 和 [REALITY / Vision / DirTLS](/docs/protocols/dirtls/)．

> 提示：两端都使用 Calibox 时，建议启用 DirTLS：没有 TLS in TLS 特征，延迟和加密开销也更低．生成密钥和检查是否生效的方法见[启用 DirTLS](/docs/protocols/dirtls/#qi-yong-dirtls)．

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME` 和 `proxy.tun.inbound` 引用．

**`type`**: `string`

必填，填写 `vless`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．可以写[多个端口](/docs/config/inbounds/#duo-ge-duan-kou)．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．绑定不同网卡的入站可以使用相同端口．使用 `adtp-ftcp` 或 `adtp-ftcp-tls` 时只有 `raw` 支持该字段．

**`users`**: `对象列表`

用户列表．必填，不能为空．每一项填写 `uuid`，或者用 `user` 引用顶层 [`users`](/docs/config/users/)，使用其 `uuid`．

`transconf-override` 可选，用于按用户覆盖 `flow` 与 `ext.vision-seed`，仅对 `reality` 有效．`flow: ''` 对该用户关闭 Vision．

**`decryption`**: `string`

VLESS 内层加密方式．默认为 `none`．

使用后量子加密时，格式为 `mlkem768x25519plus.<方式>.<票据>.<密钥>`．启用后不再使用 DirTLS 拼接与 `splice(2)`．

- `<方式>`：`native`、`xorpub` 或 `random`，与客户端一致．
- `<票据>`：客户端可以用 0-RTT 恢复的时长，如 `600s` 或 `100-500s`．
- `<密钥>`：X25519 私钥或 ML-KEM-768 种子，使用 Base64URL 编码．多个密钥用 `.` 分隔．

**`allow-udp`**: `boolean`

是否允许通过 XUDP 转发 UDP．默认为 `true`．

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
| [`tls`](#type-tls) | 使用自己的证书 |
| [`ws`](#type-ws) | WebSocket，不加密．用于反向代理或 CDN 之后 |
| [`wss`](#type-wss) | WebSocket 加 TLS |
| [`xhttp`](#type-xhttp) | 用普通 HTTP 请求承载，与 Xray 的 XHTTP 对应 |
| `tcp` | 裸 TCP．省略 `transport` 时的默认值 |
<!-- quote: adtp/table -->

以下字段可用于除 `adtp-*` 以外所有类型的 `config`：

**`tfo`**: `boolean | 'auto'`

是否启用 TCP Fast Open．仅在 Linux 和 Android 上生效，其他平台警告一次并回退为普通 TCP．默认为 `false`．`auto` 在支持的平台上启用，是否使用由客户端决定．

### `type: reality`

```yaml typical
transport:
  type: reality
  config:
    server-names: [cover.example.org]
    target: 'cover.example.org:443'       # 其他访问者看到的网站
    private-key: '<X25519 private key>'
    short-ids: ['<short id>']
    flow: xtls-rprx-vision
    ext:                                # 启用 DirTLS，两端都要写．与 Xray 互通时删去 ext
      dirtls:
        enable: true
        secret: '<DirTLS secret>'           # 与客户端相同
```

```yaml full
transport:
  type: reality
  config:
    <!-- quote: yaml-reality-server -->
```

**`server-name` / `server-names`**: `string` / `字符串列表`

允许客户端使用的借用 SNI．必填，两者只能选择一项．

**`target`**: `string`

回落目标，同时用作证书模板的来源．可以填写 `host:port`、本地端口或 Unix 套接字．与 [`ext.http-target`](#transport-config-ext) 二选一，必须填写其中一项．

**`private-key`**: `string`

X25519 私钥，使用 Base64URL 编码．必填．

**`short-id` / `short-ids`**: `string` / `字符串列表`

允许的短标识，两者只能选择一项．由偶数位十六进制字符组成，长度为 `0–16` 字符．默认为一个空标识．两者都省略时，自动加入所引用用户的 `short-id`，否则该 `short-id` 必须在列表中．

**`flow`**: `string`

VLESS 流控方式，必须与客户端一致．可选．`xtls-rprx-vision` 表示使用 Vision．省略时不使用 Vision，数据全程由 REALITY 加密，永不直传．

**`mldsa65-seed`**: `string`

32 字节的 ML-DSA-65 种子，使用 Base64URL 编码．可选．不能与 `private-key` 相同．

**`max-time-diff`**: `integer`

允许的客户端时间戳最大偏差，单位为 ms．默认为 `60000`，`0` 表示不检查．

**`ver-limit`**: `{ enable, min, max }`

允许接入的客户端版本范围．可选．版本的格式如 `26.3.27`．`enable` 默认为 `true`．不满足要求的连接回落到 `target`．

**`xver`**: `integer`

回落到 `target` 或 `ext.http-target` 的网站时使用的 PROXY protocol 版本．可选值为 `0`、`1` 和 `2`．默认为 `0`．

**`fallbacks`**: `对象列表`

非合法客户端连接的回落目标．可选．匹配最具体的一项优先，都不匹配时使用 `target`．每一项的字段如下：

- `name`、`alpn` 和 `path`：匹配 SNI、ALPN 和 HTTP 路径的开头．可选．`path` 必须以 `/` 开头．
- `dest`：回落目标，写法与 `target` 相同．必填．
- `xver`：PROXY protocol 版本．默认为 `0`．
- `rxcap` 和 `txcap`：对来自访问者和发往访问者的数据限速．可选．字段为 `after`（传输多少数据后开始限速）、`rate` 和 `burst-rate`（默认与 `rate` 相同）．速率写成 `10 Mbps` 或 `1 MiB/s`，纯整数的单位为字节每秒．

**`tcp-congestion`**: [`object`](#transport-config-tcp-congestion)

每条连接的 TCP 拥塞控制．可选．省略时，DirTLS 使用 `algorithm: bbr`，否则保持系统默认．

**`ext`**: [`object`](#transport-config-ext)

其他实现不支持的参数．可选．

### `type: tls`

```yaml typical
transport:
  type: tls
  config:
    certs:
      - cert-file: ./certs/fullchain.pem
        key-file: ./certs/key.pem
```

```yaml full
transport:
  type: tls
  config:
    <!-- quote: yaml-tls-server -->
    # alpn: [h2, http/1.1]                      # 默认：无
    # tfo: false                                # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
```

**`certs`**: `对象列表`

服务端证书列表．必填，不能为空．每一项的字段如下：

- `cert-file`：证书文件．也可以用 `cert` 填写 PEM 文本行的数组．
- `key-file`：私钥文件．也可以用 `key` 填写 PEM 文本行的数组．
- `server-names`：该证书用于哪些域名．可选，省略时读取证书的 SAN 或 CN．

**`alpn`**: `字符串列表`

TLS ALPN 列表．可选，省略时不协商 ALPN．

**`client-ca-file` / `client-ca`**: `string` / `字符串列表`

校验客户端证书的 CA．可选，两者只能选择一项．填写后启用 mTLS．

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

请求必须携带的 HTTP 头．缺少时返回 `400`，值不同时返回 `403`．可选．

**`max-early-data`**: `integer`

随握手请求接受的早期数据上限，单位为字节．取值范围为 `1–65536`．默认为 `65536`．

**`early-data-header-name`**: `string`

携带早期数据的 HTTP 头．默认为 `Sec-WebSocket-Protocol`．设置 `max-early-data` 时，不能同时写在 `headers` 中．

### `type: wss`

```yaml typical
transport:
  type: wss
  config:
    path: /ws
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
```

```yaml full
transport:
  type: wss
  config:
    <!-- quote: yaml-ws -->
    # tfo: false                                  # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
    tls:                                          # wss 必填
      <!-- quote: yaml-tls-server -->
      # alpn: [http/1.1]                          # 默认：无
```

包含 [`ws`](#type-ws) 的全部字段，另加：

**`tls`**: [`object`](#type-tls)

TLS 参数，必填．字段与 [`type: tls`](#type-tls) 的 `config` 相同．

### `type: xhttp`

```yaml typical
transport:
  type: xhttp
  config:
    path: /xhttp
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
```

```yaml full
transport:
  type: xhttp
  config:
    <!-- quote: yaml-xhttp-common -->
    <!-- quote: yaml-xhttp-server -->
    # tfo: false                                  # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
    tls:                                          # 默认：无，使用明文 HTTP
      <!-- quote: yaml-tls-server -->
      alpn: [h2, http/1.1]                        # 默认：[h2, http/1.1]
```

**`path`**: `string`

请求路径，两端一致．默认为 `/`．

**`host`**: `string`

只接受该 `Host` 的请求，其他请求返回 `404`．可选．

**`mode`**: `string`

上传方式．可选值为 `auto`、`packet-up`、`stream-up` 和 `stream-one`．默认为 `auto`，接受客户端使用的任意方式．

**`tls`**: [`object`](#type-tls)

TLS 参数．可选，字段与 [`type: tls`](#type-tls) 的 `config` 相同．`alpn` 默认为 `[h2, http/1.1]`，不支持 `h3`．省略 `tls` 时使用明文 HTTP，可以放在反向代理之后．

<!-- quote: xhttp-common -->

<!-- quote: xhttp-server -->

<!-- quote: adtp/sections-server -->

## `transport.config.ext`

```yaml
flow: xtls-rprx-vision
ext:
  dirtls:
    enable: true                        # 启用 DirTLS
    secret: '<DirTLS secret>'           # 两端相同
  # <!-- quote: yaml-vision-seed -->
  http-target:                          # 代替 target
    dest: '127.0.0.1:8080'              # HTTP 网站
    cert-file: /etc/ssl/cover.crt       # 自己的证书
    key-file: /etc/ssl/cover.key
```

`type: reality` 中不与主流协议兼容的参数．DirTLS 与 `vision-seed` 都需要用 `flow` 启用 Vision，`http-target` 不需要．

**`dirtls.enable`**: `boolean`

是否启用 DirTLS．默认为 `false`，此时为标准 REALITY，与 Xray 互通．启用时两端都必须是 Calibox，并设置 `dirtls.secret`．

**`dirtls.secret`**: `string`

DirTLS 的共享密钥，两端必须一致．`dirtls.enable: true` 时必填．关闭 DirTLS 时可以保留，不起作用．

**`vision-seed`**: [`object`](#transport-config-ext-vision-seed)

Vision 填充参数．可选．

<!-- quote: vision-seed -->

**`http-target`**: `object`

代替 `target` 接待非合法客户端，只用于服务端，两者只能选择一项．`target` 只能借用别人的 TLS 网站及其证书；`http-target` 由服务端自己用 `cert-file` 和 `key-file` 完成 TLS 握手，再把解密后的请求反向代理到一个 HTTP 网站．合法客户端的握手仍按这张证书的记录长度伪装．客户端不需要任何改动，也可以与 Xray 客户端互通．

- `dest`：HTTP 网站，写法与 `target` 相同．必填．
- `cert-file` / `cert`：证书链．`cert-file` 是 PEM 文件路径，`cert` 是内联 PEM 的行列表．必填，两者只能选择一项．
- `key-file` / `key`：私钥，写法同上．必填，两者只能选择一项．
- `host`：改写每个请求的 `Host`，用于只认自己域名的网站．可选．默认保留访问者的 `Host`（HTTP/2 的 `:authority`）．
- `alpn`：TLS 握手提供的 ALPN．只能是 `h2` 和 `http/1.1`．默认为 `[h2, http/1.1]`．无论访问者使用哪种协议，发往网站的都是 HTTP/1.1．

`server-names` 应当是证书覆盖的域名．`fallbacks` 中按 SNI 匹配的项仍然优先．不以 TLS 开头的连接按明文 HTTP 处理，同样转发到该网站．`xver` 决定发往网站的 PROXY protocol 版本．网站无法连接时，访问者收到 `502`．

## `transport.config.tcp-congestion`

<!-- quote: tcp-congestion -->
