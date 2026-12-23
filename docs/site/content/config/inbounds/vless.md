---
title: VLESS 入站
sidebar_label: VLESS
sidebar_position: 14.08
description: VLESS 监听端，以及 DirTLS、REALITY 等传输．
tag: inbounds
---

# VLESS 入站

```yaml
inbounds:
  - name: local-vless
    type: vless
    listen: '0.0.0.0:443'
    # interface-name: eth0                 # 绑定网卡
    users:
      - uuid: '<UUID>'
        # transconf-override:              # 仅用于 REALITY
        #   flow: xtls-rprx-vision
        #   vision-seed: { packets: 2 }
      # - user: alice                      # 或引用顶层 users
    decryption: none                       # 或 mlkem768x25519plus...
    enable-udp: true
    enable-tfo: false

    # --- 以下传输方式任选其一 ---
    transport:
      type: dirtls-reality-vision          # 或 reality-vision，此时删除 splice-secret
      config:
        server-names: [cover.example.org]  # 或 server-name
        target: 'cover.example.org:443'
        private-key: '<X25519 private key>'
        splice-secret: '<shared splice secret>'
        short-ids: ['<short id>']          # 或 short-id
        flow: xtls-rprx-vision
        # mldsa65-seed: '<ML-DSA-65 seed>'
        # max-time-diff: 60000
        # ver-limit: { enable: true, min: '1.8.0', max: '26.3.27' }
        xver: 0                            # 0 | 1 | 2
        # fallbacks:
        #   - name: cover.example.org
        #     alpn: h2
        #     path: /
        #     dest: '127.0.0.1:8443'
        #     xver: 0
        #     rxcap: { after: 64 KiB, rate: 1 MiB/s, burst-rate: 2 MiB/s }
        #     txcap: { after: 64 KiB, rate: 16 Mbps, burst-rate: 32 Mbps }
        <!-- quote: yaml-vision-tcp -->


    # --- 或 TLS ---
    # transport:
    #   type: tls
    #   config:
    #     <!-- quote: yaml-tls-server -->

    # --- 或 WebSocket ---
    # transport:
    #   type: wss                          # 或 ws，此时删除 tls
    #   config:
    #     <!-- quote: yaml-ws -->
    #     tls:
    #       <!-- quote: yaml-tls-server -->

    # --- 或 XHTTP ---
    # transport:
    #   type: xhttp
    #   config:
    #     <!-- quote: yaml-xhttp-common -->
    #     <!-- quote: yaml-xhttp-server -->
    #     tls:                             # 省略则使用明文 HTTP
    #       <!-- quote: yaml-tls-server -->

    # --- 或 ADTP ---
    # transport:
    #   type: adtp-udp                     # adtp-udp | adtp-ftcp-mimic | adtp-ftcp-tun
    #   config:
    #     <!-- quote: yaml-adtp-common -->
    #     <!-- quote: yaml-adtp-server -->

    # --- 或原始 TCP ---
    # transport:
    #   type: tcp
```

VLESS 入站，支持 DirTLS、标准 REALITY、TLS、WS、WSS、XHTTP、裸 TCP 与 ADTP 传输．协议细节见 [VLESS / DirTLS](/docs/protocols/dirtls/)．

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME`、`proxy.tun.inbound` 和 `proxy.system-proxy.inbound` 引用．

**`type`**: `string`

必填，填写 `vless`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．可以写[多个端口](/docs/config/inbounds/#duo-ge-duan-kou)．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．绑定不同网卡的入站可以使用相同端口．

**`users`**: `对象列表`

用户列表．必填，不能为空．每一项填写 `uuid`，或者用 `user` 引用顶层用户．

`transconf-override` 可选，用于按用户覆盖 `flow` 与 `vision-seed`，仅对 REALITY 类传输有效．

**`decryption`**: `string`

VLESS 内层加密方式．默认为 `none`．

使用后量子内层加密时，格式为 `mlkem768x25519plus.<native|xorpub|random>....`．启用后不再使用 DirTLS 拼接与 `splice(2)`．

**`enable-udp`**: `boolean`

是否允许通过 XUDP 转发 UDP．默认为 `true`．

**`enable-tfo`**: `boolean`

是否启用 TCP Fast Open．默认为 `false`．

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
| [`tls`](#type-tls) | 使用自己的证书 |
| [`ws`](#type-ws) | WebSocket，不加密．用于反向代理或 CDN 之后 |
| [`wss`](#type-wss) | WebSocket 加 TLS |
| [`xhttp`](#type-xhttp) | 用普通 HTTP 请求承载，与 Xray 的 XHTTP 对应 |
| `tcp` | 裸 TCP，没有 `config`．省略 `transport` 时的默认值 |
| [`adtp-*`](#type-adtp) | ADTP，用于高丢包或 UDP 限速的线路 |

### `type: dirtls-reality-vision`

```yaml
transport:
  type: dirtls-reality-vision
  config:
    server-names: [cover.example.org]
    target: 'cover.example.org:443'
    private-key: '<X25519 私钥>'
    splice-secret: '<共享拼接密钥>'
    short-ids: ['<短标识>']
```

**`server-name` / `server-names`**: `string` / `字符串列表`

允许客户端使用的借用 SNI．必填，两者只能选择一项．

**`target`**: `string`

回落目标，同时用作证书模板的来源．必填．可以填写 `host:port`、本地端口或 Unix 套接字．

**`private-key`**: `string`

X25519 私钥，使用 Base64URL 编码．必填．

**`splice-secret`**: `string`

DirTLS 的共享拼接密钥．使用 `dirtls-reality-vision` 时必填，使用 `reality-vision` 时必须省略．

**`short-id` / `short-ids`**: `string` / `字符串列表`

允许的短标识，两者只能选择一项．由偶数位十六进制字符组成，长度为 `0–16` 字符，最多 `16` 项．

**`flow`**: `string`

VLESS 流控方式．可选，只能为 `xtls-rprx-vision`．

**`mldsa65-seed`**: `string`

32 字节的 ML-DSA-65 种子，使用 Base64URL 编码．可选．不能与 `private-key` 相同．

**`max-time-diff`**: `integer`

允许的客户端时间戳最大偏差，单位为 ms．可选．

**`ver-limit`**: `{ enable, min, max }`

允许接入的客户端版本范围．可选．不满足要求的连接回落到 `target`．

**`xver`**: `integer`

回落到 `target` 时使用的 PROXY protocol 版本．可选值为 `0`、`1` 和 `2`．默认为 `0`．

**`fallbacks`**: `对象列表`

按条件选择的回落目标列表．可选．匹配条件为 `name`（SNI）、`alpn` 和 `path`，目标由 `dest` 和 `xver` 指定．

`rxcap` 和 `txcap` 可选，用于限速，字段为 `after`、`rate` 和 `burst-rate`．

**`vision-seed`**: [`object`](#transport-config-vision-seed)

Vision 填充参数．可选．支持 `dirtls-reality-vision` 与 `reality-vision`．

**`tcp-congestion`**: [`object`](#transport-config-tcp-congestion)

逐连接的 TCP 拥塞控制．可选．支持 `dirtls-reality-vision` 与 `reality-vision`．

省略时，`dirtls-reality-vision` 等同于 `algorithm: bbr`，`reality-vision` 保持系统默认．

### `type: reality-vision`

```yaml
transport:
  type: reality-vision
  config:
    server-names: [cover.example.org]
    target: 'cover.example.org:443'
    private-key: '<X25519 私钥>'
    short-ids: ['<短标识>']
```

`config` 的字段与 [`dirtls-reality-vision`](#type-dirtls-reality-vision) 相同，有两处区别：

- 不能填写 `splice-secret`．
- 省略 `tcp-congestion` 时保持系统默认的拥塞控制．

### `type: tls`

```yaml
transport:
  type: tls
  config:
    certs:
      - cert-file: ./certs/fullchain.pem
        key-file: ./certs/key.pem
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

携带早期数据的 HTTP 头．默认为 `Sec-WebSocket-Protocol`．

### `type: wss`

```yaml
transport:
  type: wss
  config:
    path: /ws
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
```

包含 [`ws`](#type-ws) 的全部字段，另加：

**`tls`**: [`object`](#type-tls)

TLS 参数，必填．字段与 [`type: tls`](#type-tls) 的 `config` 相同．

### `type: xhttp`

```yaml
transport:
  type: xhttp
  config:
    path: /xhttp
    mode: auto
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
```

**`path`**: `string`

请求路径，两端一致．默认为 `/`．

**`host`**: `string`

只接受该 `Host` 的请求，其他请求返回 `404`．可选．

**`mode`**: `string`

上传方式．可选值为 `auto`、`packet-up`、`stream-up` 和 `stream-one`．默认为 `auto`，接受客户端使用的任意方式．

**`tls`**: [`object`](#type-tls)

TLS 参数．可选，字段与 [`type: tls`](#type-tls) 的 `config` 相同．`alpn` 默认为 `[h2, http/1.1]`．省略 `tls` 时使用明文 HTTP，可以放在反向代理之后．

<!-- quote: xhttp-common -->

<!-- quote: xhttp-server -->

### `type: adtp-*`

```yaml
transport:
  type: adtp-udp
  config:
    mode: fec
    startup: normal
```

- `adtp-udp`：标准 UDP，不需要特权．
- `adtp-ftcp-mimic`：用 eBPF TCX/XDP 构造 Fake-TCP．需要 `CAP_BPF` 和 `CAP_NET_ADMIN`，以及 Linux 5.10+．
- `adtp-ftcp-tun`：用用户态 TUN 和 `nf_tables` NAT 构造 Fake-TCP．需要 `CAP_NET_ADMIN`．

三者的 `config` 字段相同．协议细节见 [ADTP](/docs/protocols/adtp/)．

<!-- quote: adtp-common -->

<!-- quote: adtp-server -->

<!-- quote: vision-seed -->

## `transport.config.tcp-congestion`

<!-- quote: tcp-congestion -->
