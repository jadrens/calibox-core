---
title: inbounds / 入站
sidebar_position: 14
---

# inbounds / 入站

```yaml
inbounds:
  - name: local-mixed
    type: mixed
    listen: '127.0.0.1:17897'
    interface-name: eth0
    users:
      - username: my-username
        password: my-password
```

`inbounds` 是必填的非空数组，定义所有入站监听器．所有入站都启用了 `deny_unknown_fields`，并且不接受 `bind-address`．

| `type` | 文档 |
| --- | --- |
| `http` / `https` / `socks5` / `mixed` / `tproxy` | 本页下方各节 |
| `ss` / `ss2022` | [Shadowsocks](#shadowsocks) |
| `hy2` | [Hysteria 2](#hysteria-2) |
| `vless` | [VLESS](#vless) |

## 公共字段

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME`、`proxy.tun.inbound` 和 `proxy.system-proxy.inbound` 引用．

**`type`**: `string`

入站协议类型．必填．可选值为 `http`、`https`、`socks5`、`mixed`、`tproxy`、`ss`、`ss2022`、`hy2` 和 `vless`．

**`listen`**: `string`

监听地址，格式为 `IP:port`．必填．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1..=15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．绑定不同网卡的入站可以使用相同端口．

**`users`**: \[[UserObject](#userobject)\]

入站认证用户列表．可选，省略时不认证．

### UserObject

```yaml
inbounds:
  - # ...
    users:
      - username: my-username
        password: my-password
      # 或引用全局 users
      - user: alice
      - user: { id: 7 }
```

**`username`**: `string`

内联认证的用户名．不能与 `user` 同时使用．

**`password`**: `string`

内联认证的口令．不能与 `user` 同时使用．

**`user`**: `string` | `{ name: string }` | `{ id: string | uint64 }`

引用顶层 `users` 中已定义的用户．

## HTTP

```yaml
inbounds:
  - name: local-http
    type: http
    listen: '127.0.0.1:17890'
    users:
      - username: my-username
        password: my-password
```

HTTP/1.1 与 `CONNECT` 代理，不支持 UDP．普通 HTTP 请求逐个选路．认证失败时返回 `407`．拨号失败时返回 `502`，不会改为直连．

**`users`**: \[[UserObject](#userobject)\]

Basic 认证用户列表．可选．内联的 `username` 不能包含 `:`，`password` 不能为空．

## HTTPS

```yaml
inbounds:
  - name: local-https
    type: https
    listen: '127.0.0.1:17892'
    tls:
      cert: ./certs/fullchain.pem
      key: ./certs/key.pem
    users:
      - username: my-username
        password: my-password
```

经 TLS 加密的 HTTP/1.1 与 `CONNECT` 代理，不支持 UDP．在 HTTP、SOCKS5 和 Mixed 等本地代理入站中，只有 `type: https` 可以使用 `tls` 字段．

**`tls`**: [TlsObject](#tlsobject)

服务端证书与私钥配置．必填．

**`users`**: \[[UserObject](#userobject)\]

Basic 认证用户列表．可选．内联的 `username` 不能包含 `:`，`password` 不能为空．

### TlsObject

```yaml
tls:
  cert: ./certs/fullchain.pem
  key: ./certs/key.pem
```

**`cert`**: `string`

服务端证书链的 PEM 文件路径．必填．相对路径以 YAML 文件所在目录为基准．

**`key`**: `string`

服务端私钥的 PEM 文件路径．必填．相对路径以 YAML 文件所在目录为基准．

## SOCKS5

```yaml
inbounds:
  - name: local-socks
    type: socks5
    listen: '127.0.0.1:17891'
    users:
      - username: my-username
        password: my-password
```

SOCKS5 代理，支持 TCP `CONNECT` 与 `UDP ASSOCIATE`．握手超时为 `30s`．每个控制连接最多有 `64` 个 UDP 目标会话，会话空闲 `60s` 后回收．

**`users`**: \[[UserObject](#userobject)\]

RFC 1929 认证用户列表．可选．内联的 `username` 与 `password` 长度均为 `1..=255` 字节．

## Mixed

```yaml
inbounds:
  - name: local-mixed
    type: mixed
    listen: '127.0.0.1:17897'
    users:
      - username: my-username
        password: my-password
```

在同一端口上同时提供 SOCKS5 和 HTTP 代理．首字节为 `0x05` 时按 SOCKS5 处理，支持 `UDP ASSOCIATE`．其余连接按 HTTP/1.1 处理．

**`users`**: `[UserObject]`

认证用户列表．可选．内联的 `username` 不能包含 `:`．`username` 与 `password` 的长度均为 `1..=255` 字节．

## TPROXY

```yaml
inbounds:
  - name: local-tproxy
    type: tproxy
    listen: '127.0.0.1:17899'
    enable-tcp: true
    enable-udp: true
    max-udp-sessions: 2048
    enable-endpoint-independent-nat: false
```

TCP 和 UDP 透明代理，仅支持 Linux 和 Android，需要 `CAP_NET_ADMIN`．在其他平台上，`--check` 会直接报错．

该入站会启用套接字选项 `IP_TRANSPARENT`、`IPV6_TRANSPARENT`、`IP_RECVORIGDSTADDR` 和 `IPV6_RECVORIGDSTADDR`．

> 注意：配合 `nftables` 使用时，需要自行维护 `ip rule`、`ip route local 0.0.0.0/0 dev lo` 和 `tproxy` 规则，并放行匹配 `routing-mark` 的出站流量．

**`enable-tcp`**: `bool`

是否启用 TCP 透明代理．默认为 `true`．`enable-tcp` 与 `enable-udp` 至少要开启一项．

**`enable-udp`**: `bool`

是否启用 UDP 透明代理．默认为 `true`．回包套接字会自动设置 `SO_MARK`，套接字池上限为 `256`．

**`max-udp-sessions`**: `usize`

并发 UDP 会话数上限．默认为 `2048`，必须 `>= 1`．

**`enable-endpoint-independent-nat`**: `bool`

是否为直连 IP 目标的 UDP 会话启用 Fullcone NAT．默认为 `false`．

目标端口等于监听端口，且目标 IP 为监听地址、回环地址、未指定地址或本机地址时，连接会被判为自环并拒绝．

命中 `DIRECT` 或 `dirtls-reality-vision`，且没有配额和 `dialer-proxy` 时，使用 Linux `splice(2)` 零拷贝转发．

## Shadowsocks

```yaml
inbounds:
  - name: local-ss
    type: ss
    listen: '127.0.0.1:17895'
    cipher: aes-128-gcm
    password: 'passwd'
    enable-udp: true
    enable-tfo: false

  - name: local-ss2022
    type: ss2022
    listen: '127.0.0.1:17896'
    cipher: 2022-blake3-aes-128-gcm
    password: '<Base64 密钥>'
```

`ss` 对应 SIP004 AEAD，`ss2022` 对应 SIP022．两者字段相同，只有 `cipher` 的取值和 `password` 的格式不同．协议细节见 [Shadowsocks](/docs/protocols/shadowsocks/)．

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

**`user`**: `string` | `object`

引用顶层 `users` 中的用户口令．可选．不能与 `password` 同时使用．

**`enable-udp`**: `bool`

是否在同一端口监听原生 UDP，并接受 UoT（UDP-over-TCP）．默认为 `true`．

**`enable-tfo`**: `bool`

是否启用 TCP Fast Open．默认为 `false`．

**`transport`**: [SsTransportObject](#sstransportobject)

传输层与插件配置．可选，省略时为 `tcp`．

### SsTransportObject

```yaml
transport:
  type: tcp-plug-obfs
  config:
    mode: http
    host: cover.example.org
    uri: /
```

**`type`**: `string`

传输类型．默认为 `tcp`．

- `tcp`：原生 TCP．
- `tcp-plug-obfs`：内置的 simple-obfs．`config` 的字段为 `mode`（可选值为 `http` 和 `tls`，默认为 `http`）、`host` 和 `uri`（默认为 `/`）．
- `ws-plug-v2ray`：内置的 v2ray-plugin．`config` 的字段为 `mode`（固定为 `websocket`）、`host`、`path`（默认为 `/`）、`tls`（默认为 `false`）、`certificate` 和 `private-key`．`tls: true` 时必须填写证书和私钥．
- `tcp-plug-sip003`：外部 SIP003 插件进程．`config` 的字段为 `plugin`（可执行文件）和 `opts`（传给 `SS_PLUGIN_OPTIONS`）．不支持 `interface-name`．
- `adtp-udp`、`adtp-ftcp-mimic` 和 `adtp-ftcp-tun`：由 ADTP 承载，`config` 见 [ADTP](#adtp)．

**`config`**: `object` | `string`

传输配置，内容取决于 `type`．插件类传输也接受以分号分隔的 SIP003 字符串．`type` 为 `tcp` 时必须省略．

## Hysteria 2

```yaml
inbounds:
  - name: local-hy2
    type: hy2
    listen: '0.0.0.0:443'
    users:
      - auth: 'user_1'
    enable-udp: true
    enable-zero-rtt: false
    hop-ports: '20000-20010'
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
    security:
      type: masque
      config:
        type: '404'
    quic:
      congestion: bbr
      bbr-profile: standard
```

Hysteria 2 入站，基于 QUIC / HTTP3，监听 UDP 端口．协议细节见 [Hysteria 2](/docs/protocols/hysteria2/)．

**`users`**: `[object]`

认证用户列表．必填，不能为空．每一项填写内联的 `auth: string`，或者用 `user` 引用顶层 `users`．

**`enable-udp`**: `bool`

是否允许通过 QUIC Datagram 转发 UDP．默认为 `true`．

**`udp-idle-timeout`**: `u64`

UDP 会话的空闲超时，单位为秒．默认为 `60`，取值范围为 `2..=600`．设为 `0` 时使用默认值．

**`enable-zero-rtt`**: `bool`

是否允许客户端使用 0-RTT．默认为 `false`．开启后，持有会话票据的客户端可以随 `ClientHello` 发送认证请求和首包数据．

**`hop-ports`**: `string`

端口跳跃使用的附加监听端口，如 `'20000-20010'`．可选．最多展开为 `256` 个套接字．

**`tls`**: [Hy2TlsObject](#hy2tlsobject)

服务端证书配置．必填．

**`security`**: [Hy2SecurityObject](#hy2securityobject)

混淆或伪装配置．默认为 `{ type: none }`．

**`quic`**: [QuicObject](#quicobject)

QUIC 拥塞控制与窗口参数．可选．

### Hy2TlsObject

```yaml
tls:
  alpn: [h3]
  client-ca-file: ./certs/client-ca.pem
  certs:
    - cert-file: ./certs/fullchain.pem
      key-file: ./certs/key.pem
      server-names: [a.example.org, '*.a.example.org']
```

**`certs`**: `[object]`

证书列表．必填，不能为空．

- 证书用 `cert-file` 指定文件，或用 `cert` 填写内联 PEM 行．
- 私钥用 `key-file` 或 `key` 指定．
- `server-names` 可选，省略时取证书中的 SAN / CN．

选择证书时，精确域名优先，其次是单级通配符，都不匹配时使用第一项．

**`alpn`**: `[string]`

TLS ALPN 列表．默认为 `[h3]`．

**`client-ca-file` / `client-ca`**: `string` / `[string]`

用于校验客户端证书的 CA．可选，两者只能选择一项．设置后启用 mTLS．

### Hy2SecurityObject

```yaml
security:
  type: obfs
  config:
    type: salamander
    password: '<混淆口令>'
```

**`type`**: `string`

混淆或伪装类型．可选值为 `none`、`obfs` 和 `masque`．默认为 `none`．

- `obfs`：混淆数据包，客户端必须使用相同的配置．`config.type` 固定为 `salamander`．`config.password` 为 `4..=4096` 字节的口令．`max-packet-size` 可选，取值范围为 `1208..=65507`．
- `masque`：对未认证的 HTTP/3 请求返回伪装响应．`config.type` 的可选值如下：
  - `'404'`：固定返回 404．
  - `string`：返回固定文本．字段为 `status-code`（默认为 `200`）、`headers` 和 `content`．
  - `file`：托管静态目录．字段为 `dir`．
  - `proxy`：反向代理到上游．字段为 `url`、`enable-rewrite-host`、`enable-x-forwarded` 和 `disable-cert-verify`．`url` 支持 `http://`、`https://` 和 `unix:`．

### QuicObject

```yaml
quic:
  congestion: bbr
  bbr-profile: standard
  max-idle-timeout: 30
  keep-alive-period: 10
```

**`congestion`**: `string`

拥塞控制算法．可选值为 `bbr`、`cubic`、`reno`、`brutal` 和 `force-brutal`．默认为 `bbr`．

**`bbr-profile`**: `string`

BBR 档位．可选值为 `standard`、`aggressive` 和 `conservative`．默认为 `standard`．仅当拥塞控制算法为 `bbr` 时有效．

**`brutal`**: `object`

Brutal 参数．仅当拥塞控制算法为 `brutal` 或 `force-brutal` 时有效．

- `up` 和 `down`：上下行速率，如 `64 Mbps`．使用 `force-brutal` 时必须填写 `up`．
- `disable-loss-compensation`：是否关闭丢包补偿．默认为 `false`．

**`cwnd`**: `u32`

初始拥塞窗口的包数．可选，取值范围为 `4..=20000`．不能与 `brutal` 或 `force-brutal` 同时使用．

**`udp-mtu`**: `u16`

UDP MTU．可选，取值范围为 `1200..=1452`．启用 Salamander 时上限减少 8．

**`init-stream-receive-window` / `max-stream-receive-window` / `init-connection-receive-window` / `max-connection-receive-window`**: `u64`

流级与连接级接收窗口的字节数．可选．设为 `0` 时使用默认值，非零时必须 `>= 16384`．

**`max-idle-timeout`**: `u64`

连接空闲超时，单位为秒．默认为 `30`，取值范围为 `4..=120`．

**`keep-alive-period`**: `u64`

心跳间隔，单位为秒．默认为 `10`，取值范围为 `2..=60`，`0` 表示关闭．

**`max-incoming-streams`**: `u64`

对端可以同时打开的双向流上限．默认为 `128`．

**`disable-path-mtu-discovery` / `disable-gso`**: `bool`

是否关闭路径 MTU 发现和 GSO．两项默认均为 `false`．

**`disable-chrome-parrot`**: `bool`

是否关闭 Chrome 指纹模拟．该功能只能在客户端使用，因此服务端必须设为 `true` 或省略．

## VLESS

```yaml
inbounds:
  - name: local-vless
    type: vless
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID>'
    transport:
      type: dirtls-reality-vision
      config:
        server-name: cover.example.org
        target: 'cover.example.org:443'
        private-key: '<X25519 私钥>'
        splice-secret: '<共享拼接密钥>'
        short-ids: ['<短标识>', '']
```

VLESS 入站，支持 DirTLS、标准 REALITY、TLS、WS、WSS、XHTTP、裸 TCP 与 ADTP 传输．协议细节见 [VLESS / DirTLS](/docs/protocols/dirtls/)．

**`users`**: `[object]`

用户列表．必填，不能为空．每一项填写 `uuid`，或者用 `user` 引用顶层用户．

`transconf-override` 可选，用于按用户覆盖 `flow` 与 `vision-seed`，仅对 REALITY 类传输有效．

**`decryption`**: `string`

VLESS 内层加密方式．默认为 `none`．

使用后量子内层加密时，格式为 `mlkem768x25519plus.<native|xorpub|random>....`．启用后不再使用 DirTLS 拼接与 `splice(2)`．

**`enable-udp`**: `bool`

是否允许通过 XUDP 转发 UDP．默认为 `true`．

**`enable-tfo`**: `bool`

是否启用 TCP Fast Open．默认为 `false`．

**`transport`**: [VlessServerTransportObject](#vlessservertransportobject)

传输层配置．可选，省略时为裸 `tcp`．

### VlessServerTransportObject

**`type`**: `string`

传输类型．

- `dirtls-reality-vision`：REALITY、DirTLS 拼接与 Vision，必须填写 `splice-secret`．
- `reality-vision`：标准 Xray REALITY 与 Vision，必须删除 `splice-secret`．
- `tls`、`ws`、`wss`、`xhttp` 和 `tcp`：标准传输．
- `adtp-udp`、`adtp-ftcp-mimic` 和 `adtp-ftcp-tun`：见 [ADTP](#adtp)．

**`config`**: [RealityServerObject](#realityserverobject) | `object`

传输配置，内容取决于 `type`．REALITY 类传输的字段见 [RealityServerObject](#realityserverobject)．

- `tls`：与 [Hy2TlsObject](#hy2tlsobject) 相同．
- `ws`：字段为 `path`（默认为 `/`）、`headers`、`max-early-data`（取值范围为 `1..=65536`）和 `early-data-header-name`．
- `wss`：包含 `ws` 的全部字段，并且必须填写 `tls`．
- `xhttp`：字段与 Xray 的 `xhttpSettings` 对齐，包括 `host`、`path`、`mode`、`x-padding-*`、`session-id-*`、`sc-*`、`h2-params` 和 `tls`．`mode` 的可选值为 `auto`、`packet-up`、`stream-up` 和 `stream-one`．`tls` 可选，省略时为明文 h2c，可以放在反向代理之后．

### RealityServerObject

```yaml
config:
  flow: xtls-rprx-vision
  server-names: [cover.example.org]
  target: 'cover.example.org:443'
  private-key: '<X25519 私钥>'
  splice-secret: '<共享拼接密钥>'
  short-ids: ['<短标识>', '']
  max-time-diff: 60000
  xver: 0
  fallbacks:
    - name: cover.example.org
      dest: '127.0.0.1:8443'
  vision-seed:
    packets: 2
    scheme: ['0=128-256', 'stop=2']
  tcp-congestion:
    algorithm: bbr
    prefer: ebpf
    bbr-profile: standard
    warm-start: true
```

**`server-name` / `server-names`**: `string` / `[string]`

允许客户端使用的借用 SNI．必填，两者只能选择一项．

**`target`**: `string`

回落目标，同时用作证书模板的来源．必填．可以填写 `host:port`、本地端口或 Unix 套接字．

**`private-key`**: `string`

X25519 私钥，使用 Base64URL 编码．必填．

**`splice-secret`**: `string`

DirTLS 的共享拼接密钥．使用 `dirtls-reality-vision` 时必填，使用 `reality-vision` 时必须省略．

**`short-id` / `short-ids`**: `string` / `[string]`

允许的短标识，两者只能选择一项．由偶数位十六进制字符组成，长度为 `0..=16` 字符，最多 `16` 项．

**`flow`**: `string`

VLESS 流控方式．可选，只能为 `xtls-rprx-vision`．

**`mldsa65-seed`**: `string`

32 字节的 ML-DSA-65 种子，使用 Base64URL 编码．可选．不能与 `private-key` 相同．

**`max-time-diff`**: `u64`

允许的客户端时间戳最大偏差，单位为 ms．可选．

**`ver-limit`**: `{ enable, min, max }`

允许接入的客户端版本范围．可选．不满足要求的连接回落到 `target`．

**`xver`**: `u8`

回落到 `target` 时使用的 PROXY protocol 版本．可选值为 `0`、`1` 和 `2`．默认为 `0`．

**`fallbacks`**: `[object]`

按条件选择的回落目标列表．可选．匹配条件为 `name`（SNI）、`alpn` 和 `path`，目标由 `dest` 和 `xver` 指定．

`rxcap` 和 `txcap` 可选，用于限速，字段为 `after`、`rate` 和 `burst-rate`．

**`vision-seed`**: [VisionSeedObject](#visionseedobject)

Vision 填充参数．可选．支持 `dirtls-reality-vision` 与 `reality-vision`．

**`tcp-congestion`**: [TcpCongestionObject](#tcpcongestionobject)

逐连接的 TCP 拥塞控制．可选．支持 `dirtls-reality-vision` 与 `reality-vision`．

省略时，`dirtls-reality-vision` 等同于 `algorithm: bbr`，`reality-vision` 保持系统默认．

### VisionSeedObject

```yaml
vision-seed:
  packets: 2
  regular-min: 8
  regular-max: 16
  long-min: 16
  long-max: 32
  delay-min-ms: 0
  delay-max-ms: 1
  interval-ms: 1
  scheme: ['0=128-256', '1=256', 'stop=2']
```

设置 Vision 握手阶段的填充长度与发送时序．该对象必须放在 `transport.config` 或 `users[].transconf-override` 下．

**`packets`**: `u8`

填充阶段处理的包数，上限为 `64`．

**`regular-min` / `regular-max`**: `u16`

常规包随机填充的字节范围，上限为 `2048`．`regular-max` 默认为 `256`．

**`long-min` / `long-max`**: `u16`

长包随机填充的字节范围，上限为 `2048`．`long-max` 默认为 `512`．

**`delay-min-ms` / `delay-max-ms`**: `u16`

随机延迟的范围，上限为 `100` ms．

**`interval-ms`**: `u16`

分片的发送间隔，上限为 `100` ms．

**`scheme`**: `[string]`

按包序号指定帧长度．格式为 `'<索引>=<长度>'` 或 `'<索引>=<最小>-<最大>'`．`'stop=<N>'` 指定在第几个包停止．

### TcpCongestionObject

```yaml
tcp-congestion:
  algorithm: bbr
  prefer: ebpf
  bbr-profile: standard
  warm-start: true
  bbr-overrides:
    warm-cwnd-cap: 768
    warm-rounds: 1

# 或 fixed-rate Brutal
tcp-congestion:
  algorithm: brutal
  prefer: ebpf
  brutal-rate: 100 Mbps
  brutal-cwnd-gain: 2.0
```

只对当前 TCP 连接的套接字生效，不修改全局 `sysctl`．两端各自独立配置．eBPF 模块的构建和运行参数见 `tools/tcp-cc/README.md`．

**`algorithm`**: `string`

拥塞控制算法．可选值为 `bbr`、`brutal` 和 `system`．使用 `dirtls-reality-vision` 时默认为 `bbr`．`system` 表示不覆盖系统设置，此时不接受其他字段．

**`prefer`**: `string`

优先使用的实现．可选值为 `ebpf` 和 `kernel`．默认为 `ebpf`．首选实现不可用时尝试另一种，两者都不可用时保留系统默认．

| `algorithm` | `prefer: ebpf` | `prefer: kernel` |
| --- | :---: | :---: |
| `bbr` | `cb_bbr*` → `bbr` | `bbr` → `cb_bbr*` |
| `brutal` | `cb_brutal` → `brutal` | `brutal` → `cb_brutal` |

**`bbr-profile`**: `string`

BBR 档位．可选值为 `conservative`、`standard`、`aggressive` 和 `insane`．默认为 `standard`．仅当 `algorithm: bbr` 时有效．内核自带的 `bbr` 不区分档位．

| 档位 | TCP 名称 | Startup pacing / cwnd | 退出轮数 | 发送历史上限（包） | 仅接收历史上限（包） | 热启动 pacing / BDP | 最多维持轮数 |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `conservative` | `cb_bbr_cons` | `2.25 / 2` | `2` | `96` | `16` | `75% / 75%` | `3` |
| `standard` | `cb_bbr` | `2.77 / 2` | `3` | `384` | `32` | `100% / 100%` | `4` |
| `aggressive` | `cb_bbr_aggr` | `3.5 / 2.5` | `4` | `1536` | `64` | `100% / 100%` | `6` |
| `insane` | `cb_bbr_insane` | `5 / 3` | `5` | 无档位上限 | `96` | `125% / 125%` | `8` |

**`warm-start`**: `bool`

是否根据学习到的历史峰值热启动．默认为 `true`．仅当使用 `algorithm: bbr` 和 eBPF 实现时有效．历史峰值按节点作用域、网络代次和对端 IP 分别记录．

**`brutal-rate`**: `string` | `u64`

目标发送速率．使用 `algorithm: brutal` 时必填，其他算法不可用．取值范围为 `500 Kbps..=1 Tbps`．

**`brutal-cwnd-gain`**: `f64`

Brutal 的窗口增益．默认为 `2.0`，取值范围为 `0.5..=8.0`．仅当 `algorithm: brutal` 时可用．

**`bbr-overrides`**: `object`

逐项覆盖 BBR 档位中的参数．可选．仅当使用 `algorithm: bbr` 和 eBPF 实现时有效．

- 省略的字段沿用所选的 `bbr-profile`，显式填写的 `0` 会生效．出现未知或重复字段时报错．
- 参数以快照形式保存在每个套接字上．它不修改共享的档位表，也不受之后的 `ctl.py set` 影响．
- 倍率字段的上限为 `16`，按 `1/256` 舍入．除 `extra-acked-gain` 外，舍入结果必须 `> 0`．

| 分类 | 字段 | 约束 / 说明 |
| --- | --- | --- |
| 增益倍率（8 项） | `startup-pacing-gain`, `startup-cwnd-gain`, `drain-gain`, `cwnd-gain`, `probe-up-gain`, `probe-down-gain`, `full-bw-thresh` | `0 < gain <= 16`（1/256 舍入后 `> 0`） |
| 增益倍率 | `extra-acked-gain` | `0 <= gain <= 16`（允许舍入为 `0`） |
| 模型阈值（6 项） | `full-bw-cnt` | `1..=255`（连续无显著增长轮数） |
| | `startup-loss-pct`, `loss-thresh-pct` | `0..=100`（丢包百分比阈值） |
| | `min-rtt-win-ms` | `1..=3600000`（最小 RTT 过滤窗口 ms） |
| | `probe-rtt-ms` | `0..=60000`（ProbeRTT 维持时长 ms） |
| | `cwnd-min-target` | `1..=65535`（最小拥塞窗口包数） |
| 热启动（6 项） | `warm-cwnd-cap` | `0..=4294967295`（发送历史上限包数，`0` 取消档位上限） |
| | `warm-rx-cwnd-cap` | `0..=4294967295`（仅接收历史上限包数，`0` 禁止放大） |
| | `warm-pacing-pct`, `warm-bdp-pct` | `0..=1000`（热启动 pacing / BDP 百分比） |
| | `warm-rounds` | `0..=255`（热启动最大维持轮数） |
| | `downgrade-pct` | `0..=100`（历史峰值降档百分比阈值） |

## ADTP

```yaml
inbounds:
  - name: vless-adtp
    type: vless
    listen: '0.0.0.0:8443'
    users:
      - uuid: '<UUID>'
    transport:
      type: adtp-ftcp-mimic
      config:
        cipher: none
        mode: fec
        dial: 0
        startup: normal
```

ADTP 不是独立的入站类型，而是 `ss`、`ss2022` 和 `vless` 的一种 `transport`．本节介绍服务端的 `transport.config`．协议细节见 [ADTP](/docs/protocols/adtp/)．

**`transport.type`**: `string`

ADTP 的承载方式．

- `adtp-udp`：标准 UDP，不需要特权．
- `adtp-ftcp-mimic`：用 eBPF TCX/XDP 构造 Fake-TCP．需要 `CAP_BPF` 和 `CAP_NET_ADMIN`，以及 Linux 5.10+．
- `adtp-ftcp-tun`：用用户态 TUN 和 `nf_tables` NAT 构造 Fake-TCP．需要 `CAP_NET_ADMIN`．

**`cipher`**: `string`

ADTP 层的加密套件．默认为 `none`，以免与上层协议重复加密．

可选值为 `none`、`auto`、`auto-fast`、`chacha20-poly1305`、`aes-128-gcm`、`chacha8-poly1305`、`chacha12-poly1305` 和 `chacha8-lite`．

**`psks`**: `[string]`

32 字节预共享密钥的列表，使用 64 位十六进制或 Base64 编码．`cipher` 不为 `none` 时至少填写一项．`cipher` 为 `none` 时可选，用于握手认证．

**`mode`**: `string`

丢包恢复方式．可选值为 `fec`（前向纠错）和 `retransmit`（纯重传）．默认为 `fec`．

**`dial`**: `i8`

在残余丢包与吞吐之间调节．默认为 `0`，取值范围为 `-100..=100`．`< 0` 时降低残余丢包，`> 0` 时偏向吞吐．只有 `fec` 模式可以使用非 `0` 值．

**`startup`**: `string`

发送端的启动档位．可选值为 `conservative`、`normal`、`aggressive` 和 `insane`．默认为 `normal`．

该设置只在本地生效，不与对端协商．客户端的设置控制上传，服务端的设置控制下载．使用非 `normal` 档位时，`congestion.algo` 必须为 `auto` 或 `bbr3`，并且 `ml-startup: false`．该限制在 `fec` 和 `retransmit` 模式下都有效．

| 档位 | 初始 `cwnd` | 初始 `pacing` | 每 4B 确认增长（%） | 发送热启动上限 |
| --- | :---: | :---: | :---: | :---: |
| `conservative` | `12 KiB` | `32 MiB/s` | `50%` | `128 KiB` |
| `normal` | `24 KiB` | `64 MiB/s` | `175%` | `512 KiB` |
| `aggressive` | `48 KiB` | `128 MiB/s` | `250%` | `2 MiB` |
| `insane` | `96 KiB` | `256 MiB/s` | `400%` | 传输上限 |

**`startup-overrides`**: `object`

逐项覆盖发送端的启动参数，共 22 项．可选．`congestion.algo` 必须为 `auto` 或 `bbr3`，并且 `ml-startup: false`．

省略的字段沿用 `startup` 档位，未知字段会报错．`warm-cap-kib` 不能小于最终的初始窗口．

以下 5 项在 FEC 和 Retransmit 模式下都可以使用：

- `initial-cwnd-kib`：`6..=1024`．
- `initial-pacing-mib-s`：`1..=1024`．
- `ack-growth-percent`：`1..=800`．
- `warm-cap-kib`：`6..=32768`．
- `probe-limit-percent`：`0..=400`，`0` 表示关闭限速．

以下 8 项仅用于 `mode: fec`：

- `fec-warm-percent`：`1..=100`．
- `fec-reopen-percent`：`100..=400`．
- `fec-slow-percent`：`1..=100`．
- `fec-slow-delay-us`：`1..=15000`．
- `fec-max-rounds`：`1..=64`．
- `fec-validation-rounds`：`1..=8`．
- `fec-validation-growth-percent`：`0..=100`．
- `fec-validation-cap-percent`：`100..=200`．

以下 9 项仅用于 `mode: retransmit`：

- `retx-warm-percent`：`1..=100`．
- `retx-warm-bdp-percent`：`1..=200`．
- `retx-warm-cap-mb-s`：`1..=1024`．
- `retx-pacing-gain-percent`：`100..=800`．
- `retx-cwnd-gain-percent`：`100..=800`．
- `retx-progress-percent`：`101..=200`．
- `retx-stall-rounds`：`1..=32`．
- `retx-flight-limit-percent`：`0..=800`，`0` 表示不额外限制．
- `retx-early-brake`：类型为 `bool`．

**`fec`**: `object`

FEC 参数．可选．仅用于 `fec` 模式．

- `codec`：编码方式．可选值为 `rlc-gf256`、`rs-block`、`xor-tail` 和 `none`．默认为 `rlc-gf256`．
- `policy`：冗余策略．可选值为 `auto`、`fixed` 和 `off`．默认为 `auto`．
- `max-window`：窗口上限．默认为 `32`，取值范围为 `1..=64`．
- `fixed-redundancy-bps`：默认为 `2000`．
- `fixed-k` 和 `fixed-m`：与 `rs-block` 和 `fixed` 搭配使用．
- `recovery`：`policy` 为 `auto` 时的冗余决策方式．默认为 `analytic`．可选值：
  - `analytic`：发送端有积压时只用重传，其他情况下沿用 `legacy` 的规则．
  - `legacy`：根据 `dial` 和实测丢包率计算冗余．
  - `delay-model`：发送端有积压时只用重传，其他情况下按时延与开销的代价模型计算冗余．
  - `online`：在 `delay-model` 的基础上，运行时自动调整冗余的价格．
  - `neural`：在 `delay-model` 的基础上，用内置的神经网络修正冗余．
- `overhead-price-milli`：代价模型中冗余的价格，单位为千分之一．值越大，冗余越少．默认为 `250`．用于 `delay-model`、`online` 和 `neural`．
- `exogenous-delay-filter`：估计排队时延时，是否排除不随发送速率变化的时延，例如 Wi-Fi 抖动．默认为 `true`．

**`congestion`**: `object`

拥塞控制参数．可选．仅用于 `retransmit` 模式．

- `algo`：拥塞控制算法．可选值为 `auto`、`bbr3`、`copa`、`brutal-guarded` 和 `brutal`．默认为 `auto`．
- `warm-start`：是否用本端的发送历史热启动．默认为 `true`．
- `rx-warm-start`：是否用反向的接收历史提示热启动．默认为 `true`．
- `ml-startup`：是否用 ML 动态选择启动档位．默认为 `false`．仅支持 `auto`/`bbr3`，开启时不能使用 `startup-overrides`．
- `up-bps` 和 `down-bps`：上下行速率．
- `guard-delay-ms`：默认为 `45`，取值范围为 `1..=5000`．

**`mtu`**: `{ initial, max }`

ADTP 的初始 MTU 与最大 MTU．默认为 `{ initial: 1380, max: 1460 }`．

**`allow-zero-rtt`**: `bool`

是否允许客户端发送 0-RTT 首包．默认为 `true`．

**`replay-window-ms` / `replay-cache-capacity`**: `u64`

握手防重放的时间窗口与缓存容量．默认分别为 `30000` 和 `65536`．

**`allow-udp-fallback`**: `bool`

是否在同一端口上兼收原生 `adtp-udp` 报文．默认为 `false`．仅用于 `adtp-ftcp-*`．

**`ebpf-iface` / `ebpf-object`**: `string`

eBPF 挂载的网卡与 eBPF 对象．可选．仅用于 `adtp-ftcp-mimic`．省略网卡时按路由探测，eBPF 对象默认为 `built-in`．

**`tun-name` / `tun-ip`**: `string`

专用 TUN 的网卡名与点对点 CIDR．可选．仅用于 `adtp-ftcp-tun`．省略时自动分配 `100.127.x.1/30`．

**`max-streams`**: `u32`

单个连接的并发流上限．默认为 `256`．

**`max-datagram-size`**: `u16`

数据报的大小上限．默认为 `1200`．

**`keepalive-interval-sec` / `idle-timeout-sec`**: `u64`

保活间隔与空闲超时，单位为秒．默认分别为 `15` 和 `120`．

**`path-cache-capacity` / `path-cache-ttl-secs`**: `u64`

路径画像缓存的容量与 TTL．默认分别为 `256` 和 `1800`，TTL 的单位为秒．路径画像按对端 IP 缓存，其中 FEC 路径缓存按 TTL 过期．

**`algo-switch-caps`**: `u8`

动态算法协商的能力位掩码．默认为 `7`．

**`supported-versions`**: `[u16]`

允许协商的 ADTP 协议版本号列表．默认为 `[1]`．

**`perf`**: `object`

为单个节点覆盖由全局 `perf` 得出的窗口与内存池参数．可选．
