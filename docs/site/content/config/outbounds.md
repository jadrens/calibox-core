---
title: outbounds / 出站
sidebar_position: 15
---

# outbounds / 出站

```yaml
outbounds:
  - name: corp-socks
    type: socks5
    server: proxy.example.org
    port: 1080
    interface-name: eth0
    bind-address: ['198.51.100.2', '2001:db8::2']
    routing-mark: 2026
    dialer-proxy: DIRECT
    allowed-dialer-group: [pool]
```

`outbounds` 定义出站节点列表．`DIRECT` 与 `REJECT` 始终内置，省略时仍可以被规则、策略组或 `dialer-proxy` 引用，也可以用同名节点覆盖．

| `type` | 文档 |
| --- | --- |
| `direct` / `reject` / `http` / `https` / `socks5` | 本页下方各节 |
| `ss` / `ss2022` | [Shadowsocks](#shadowsocks) |
| `hy2` | [Hysteria 2](#hysteria-2) |
| `vless` | [VLESS](#vless) |
| `adtp-*` | [ADTP](#adtp) |

## 公共字段

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

出站协议类型．必填．可选值为 `direct`、`reject`、`http`、`https`、`socks5`、`ss`、`ss2022`、`hy2` 和 `vless`．

**`server`**: `string`

上游服务器的域名或 IP．代理出站必填．IPv6 地址不加方括号．

**`port`**: `u16`

上游服务器的端口．代理出站必填．取值范围为 `1..=65535`．

**`interface-name`**: `string`

出站套接字绑定的网卡名，长度为 `1..=15` 字节．可选，`reject` 不支持．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．

**`bind-address`**: `string` | `[string]`

出站使用的源地址．可选，`reject` 不支持．可以填写一个单播 IP，也可以用 `[ipv4, ipv6]` 数组指定双栈地址．

只填写一个地址族时，会过滤掉其他地址族的目标地址．没有同族地址时返回 `AddrNotAvailable`．

**`routing-mark`**: `u32`

覆盖进程级的 `SO_MARK`．可选，`reject` 不支持．取值范围为 `1..=2147483647`．

**`dialer-proxy`**: `string`

前置出站名或 `dialer` 组名．可选，省略时由本机直接拨号．不能填写 `null`．

`direct`、`reject` 与 `adtp-*` 出站不能设置该字段．详见 [groups / 组](/docs/config/group/#dialer-proxy-与-allowed-dialer-group)．

**`allowed-dialer-group`**: `[string]`

允许 `PUT /dialers/{name}` 切换到的 `dialer` 组白名单．可选，省略时允许全部 `dialer` 组．设为 `[]` 时禁止动态覆盖．不能填写 `null`．

> 注意：使用外部 `tcp-plug-sip003` 的出站不支持 `interface-name`、`bind-address` 与 `dialer-proxy`．

## Direct

```yaml
outbounds:
  - name: DIRECT
    type: direct
    enable-tfo: false
    happy-eyeballs:
      enable: true
      try-delay-ms: 250
      enable-prioritize-ipv6: true
      interleave: 1
      max-concurrent-try: 4
```

使用物理套接字直接连接目标．解析域名时先查 `dns.hosts`，再查 `dns.ns`．`dns.ns` 为空时使用系统解析器．解析结果中的 Fake-IP 网段地址会被过滤．

用代理节点覆盖 `DIRECT` 时，没有设置 `dialer-proxy` 的其他出站仍然直接拨号，不会形成环路．

**`enable-tfo`**: `bool`

是否启用 TCP Fast Open．默认为 `false`．在 Linux 和 Android 上使用 `TCP_FASTOPEN_CONNECT`．

**`happy-eyeballs`**: [HappyEyeballsObject](#happyeyeballsobject)

RFC 8305 双栈并发拨号参数．可选，默认启用．

### HappyEyeballsObject

```yaml
happy-eyeballs:
  enable: true
  try-delay-ms: 250
  enable-prioritize-ipv6: true
  interleave: 1
  max-concurrent-try: 4
```

**`enable`**: `bool`

是否启用双栈并发拨号．默认为 `true`．设为 `false` 时逐个拨号，并忽略其余子字段．

**`try-delay-ms`**: `u64`

相邻两次并发尝试的间隔，单位为 ms．默认为 `250`，取值范围为 `10..=5000`．

**`enable-prioritize-ipv6`**: `bool`

是否优先使用 IPv6，设为 `false` 时优先使用 IPv4．可选，省略时跟随 `dns.prefer`．

**`interleave`**: `usize`

每尝试一个另一地址族的地址之前，连续尝试的首选地址族的地址数．默认为 `1`，取值范围为 `1..=8`．

**`max-concurrent-try`**: `usize`

建立单个连接时的并发尝试数上限．默认为 `4`，取值范围为 `1..=16`．

## Reject

```yaml
outbounds:
  - name: REJECT
    type: reject
```

拒绝连接．TCP 和 UDP 都直接返回 `route rejected`．不接受任何私有字段或绑定字段．

## HTTP

```yaml
outbounds:
  - name: corp-http
    type: http
    server: proxy.example.org
    port: 8080
    auth:
      username: app
      password: '<password>'
```

通过上游 HTTP/1.1 `CONNECT` 代理转发，不支持 UDP．

**`auth`**: [AuthObject](#authobject)

Basic 认证凭据．可选．不能与 `user` 同时使用．

**`user`**: `string` | `object`

引用顶层 `users` 中的用户．可选．不能与 `auth` 同时使用．

### AuthObject

```yaml
auth:
  username: app
  password: '<password>'
```

**`username`**: `string`

认证用户名．必填．

**`password`**: `string`

认证口令．必填．

## HTTPS

```yaml
outbounds:
  - name: corp-https
    type: https
    server: proxy.example.org
    port: 8443
    auth:
      username: app
      password: '<password>'
    tls:
      server-name: proxy.example.org
      ca-file: ./certs/ca.pem
```

通过上游 HTTP/1.1 `CONNECT` 代理转发，与代理之间使用 TLS 加密．不支持 UDP．

**`auth`**: [AuthObject](#authobject)

Basic 认证凭据．可选．不能与 `user` 同时使用．

**`user`**: `string` | `object`

引用顶层 `users` 中的用户．可选．不能与 `auth` 同时使用．

**`tls`**: [TlsObject](#tlsobject)

客户端 TLS 参数．可选．

### TlsObject

```yaml
tls:
  server-name: proxy.example.org
  ca-file: ./certs/ca.pem
```

**`server-name`**: `string`

TLS SNI 与证书校验使用的主机名．可选，省略时使用 `server`．

**`ca-file`**: `string`

自定义根证书的 PEM 文件路径．可选．相对路径以 YAML 文件所在目录为基准．该证书会追加到内置的 WebPKI 根证书中．

## SOCKS5

```yaml
outbounds:
  - name: corp-socks
    type: socks5
    server: proxy.example.org
    port: 1080
    auth:
      username: app
      password: '<password>'
```

通过上游 SOCKS5 代理转发，支持 TCP `CONNECT` 与 `UDP ASSOCIATE`．通过 `dialer-proxy` 转发 UDP 时，前置节点必须支持 UDP．

**`auth`**: [AuthObject](#authobject)

RFC 1929 认证凭据．可选．不能与 `user` 同时使用．

**`user`**: `string` | `object`

引用顶层 `users` 中的用户．可选．不能与 `auth` 同时使用．

## Shadowsocks

```yaml
outbounds:
  - name: upstream-ss
    type: ss
    server: ss.example.org
    port: 8388
    cipher: chacha20-ietf-poly1305
    password: '<口令>'
    enable-udp: true
    udp-over-tcp: false

  - name: upstream-ss2022
    type: ss2022
    server: ss2022.example.org
    port: 8389
    cipher: 2022-blake3-aes-256-gcm
    password: '<Base64 密钥>'
```

`ss` 对应 SIP004 AEAD，`ss2022` 对应 SIP022，两者字段相同．协议细节见 [Shadowsocks](/docs/protocols/shadowsocks/)．

**`cipher`**: `string`

加密套件．必填．可选值与入站相同．

- `ss` 的标准套件为 `aes-128-gcm`、`aes-256-gcm` 和 `chacha20-ietf-poly1305`．
- `ss` 的 Calibox 专有套件为 `none`、`plain`、`chacha8-lite`、`chacha8-ietf-poly1305` 和 `chacha12-ietf-poly1305`．
- `ss2022` 的标准套件为 `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm` 和 `2022-blake3-chacha20-poly1305`．
- `ss2022` 的 Calibox 专有套件为 `2022-blake3-none`、`2022-blake3-chacha8-lite`、`2022-blake3-chacha8-poly1305` 和 `2022-blake3-chacha12-poly1305`．

> 注意：Calibox 专有套件只能在两端都是 Calibox 时使用．`ss2022` 要求两端时钟同步．

**`password`**: `string`

共享口令或主密钥．`ss` 使用共享口令，`ss2022` 使用 Base64 编码的主密钥．不能与 `user` 同时使用．

**`user`**: `string` | `object`

引用顶层 `users` 中的用户．可选．不能与 `password` 同时使用．

**`enable-udp`**: `bool`

是否支持转发 UDP．默认为 `true`．

**`enable-tfo`**: `bool`

是否启用 TCP Fast Open．默认为 `false`．

**`udp-over-tcp`**: `bool` | `u8` | `object`

是否通过 TCP 传输 UDP（UoT）．默认为 `false`．可以填写 `true`、版本号 `1` 或 `2`，也可以填写对象 `{ enabled: true, version: 2 }`．使用 `adtp-*` 传输时自动采用 UoT v2．

**`udp-over-tcp-version`**: `u8`

UoT 版本，与 `udp-over-tcp: true` 搭配使用．可选值为 `1` 和 `2`．默认为 `2`．

**`transport`**: [SsClientTransportObject](#ssclienttransportobject)

传输层与插件配置．可选，省略时为 `tcp`．

### SsClientTransportObject

```yaml
transport:
  type: ws-plug-v2ray
  config:
    host: ws.example.org
    path: /ws
    tls: true
```

**`type`**: `string`

传输类型．默认为 `tcp`．

- `tcp`：原生 TCP．
- `tcp-plug-obfs`：simple-obfs．`config` 的字段为 `mode`（可选值为 `http` 和 `tls`）、`host` 和 `uri`．
- `ws-plug-v2ray`：v2ray-plugin．`config` 的字段为 `host`、`path`、`tls`、`headers`、`skip-cert-verify` 和 `mux`．`mux` 只能为 `false`．
- `tcp-plug-sip003`：外部插件．`config` 的字段为 `plugin` 和 `opts`．不支持 `interface-name`、`bind-address` 和 `dialer-proxy`．
- `adtp-udp`、`adtp-ftcp-mimic` 和 `adtp-ftcp-tun`：见 [ADTP](#adtp)．不支持 `dialer-proxy`．

## Hysteria 2

```yaml
outbounds:
  - name: upstream-hy2
    type: hy2
    server: hy2.example.org
    port: 443
    password: '<认证口令>'
    sni: hy2.example.org
    ports: '443,20000-20010'
    hop-interval: 30
    enable-zero-rtt: false
    quic:
      congestion: bbr
      bbr-profile: aggressive
```

Hysteria 2 出站．协议细节见 [Hysteria 2](/docs/protocols/hysteria2/)．

**`password`**: `string`

认证口令．必填，也可以改用 `user` 引用用户．

**`sni`**: `string`

TLS SNI．可选，省略时使用 `server`．

**`alpn`**: `[string]`

TLS ALPN 列表．默认为 `[h3]`．

**`ca`**: `string`

自定义根证书的 PEM 文件路径．可选．不能与 `disable-cert-verify: true` 同时使用．

**`disable-cert-verify`**: `bool`

是否跳过服务端证书校验．默认为 `false`．

**`pin-sha256`**: `string`

服务端叶证书的 SHA-256 指纹，用十六进制表示．可选．设置后会额外校验该指纹．

**`client-cert-file` / `client-key-file`**: `string`

mTLS 客户端证书和私钥的文件路径．可选，两者必须同时配置．也可以使用内联的 `client-cert` 和 `client-key`．

**`ech-config`**: `string`

Base64 编码的 ECHConfigList．可选．启用后停用 Chrome Parrot．

**`security`**: `object`

混淆配置，必须与服务端一致．默认为 `{ type: none }`．启用混淆时使用 `{ type: obfs, config: { type: salamander, password, max-packet-size } }`．

**`ports`**: `string`

端口跳跃的目标端口集合，如 `'443,20000-20010'`．可选．

**`hop-interval`**: `u64`

端口跳跃的间隔，单位为秒．默认为 `30`，必须 `>= 5`．需要与 `ports` 搭配使用．

**`enable-udp`**: `bool`

是否支持转发 UDP．默认为 `true`．

**`enable-zero-rtt`**: `bool`

是否使用 0-RTT．默认为 `false`．开启后，持有会话票据时，认证请求与首包数据会随 `ClientHello` 发出．

早期数据被拒绝时，会在完整握手后自动重发一次，上限为 `64 KiB`．开启该字段会自动停用 Chrome Parrot．

**`quic`**: `object`

QUIC 参数．可选．字段与入站的 [QuicObject](/docs/config/inbounds/#quicobject) 相同．客户端的 `disable-chrome-parrot` 默认为 `false`，即开启 Chrome QUIC 指纹模拟．

## VLESS

```yaml
outbounds:
  - name: upstream-vless
    type: vless
    server: vless.example.org
    port: 443
    uuid: '<UUID>'
    transport:
      type: dirtls-reality-vision
      config:
        server-name: cover.example.org
        public-key: '<X25519 公钥>'
        short-id: '<短标识>'
        splice-secret: '<共享拼接密钥>'
```

VLESS 出站．协议细节见 [VLESS / DirTLS](/docs/protocols/dirtls/)．

**`uuid`**: `string`

VLESS 用户的 UUID．必填，也可以改用 `user` 引用用户．

**`encryption`**: `string`

VLESS 内层加密方式．默认为 `none`．使用后量子内层加密时，格式为 `mlkem768x25519plus.<native|xorpub|random>....`．

**`xudp-reuse-mode`**: `string`

XUDP 隧道的复用方式．可选值为 `source` 和 `multi-session`．默认为 `source`．`source` 按源复用，`multi-session` 将多个会话放入隧道池．

**`xudp-max-sessions`**: `u16`

`multi-session` 模式下的会话数上限．默认为 `16`，取值范围为 `1..=65535`．仅用于 `multi-session`．

**`enable-udp`**: `bool`

是否支持转发 UDP．默认为 `true`．

**`enable-tfo`**: `bool`

是否启用 TCP Fast Open．默认为 `false`．

**`transport`**: `object`

传输层配置．可选，省略时为裸 `tcp`．`type` 的可选值与入站相同：`dirtls-reality-vision`、`reality-vision`、`tls`、`ws`、`wss`、`xhttp`、`tcp` 和 `adtp-*`．

- `dirtls-reality-vision` 和 `reality-vision`：见 [RealityClientObject](#realityclientobject)．
- `tls`：字段为 `server-name`、`ca-file` / `ca`、`alpn`、`ech-config`、`client-cert-file`、`client-key-file` 和 `disable-cert-verify`．
- `ws` 和 `wss`：字段为 `path`、`headers`、`max-early-data` 和 `early-data-header-name`．`wss` 还有 `tls` 字段，内容与上一项相同．
- `xhttp`：字段为 `host`、`path`、`mode`、`x-padding-bytes`、`xmux`、`download-settings` 和 `tls`．`download-settings` 用于分离上下行．
- `adtp-*`：见 [ADTP](#adtp)．

### RealityClientObject

```yaml
config:
  flow: xtls-rprx-vision-udp443
  server-name: cover.example.org
  public-key: '<X25519 公钥>'
  short-id: '<短标识>'
  splice-secret: '<共享拼接密钥>'
  enable-x25519mlkem768: true
  vision-seed:
    packets: 2
    scheme: ['0=128-256', 'stop=2']
  tcp-congestion:
    algorithm: bbr
    prefer: ebpf
    bbr-profile: standard
    warm-start: true
```

`dirtls-reality-vision` 和 `reality-vision` 的 `transport.config`．

**`server-name`**: `string`

借用的目标 SNI．必填．

**`public-key`**: `string`

服务端的 X25519 公钥，使用 Base64URL 编码．必填．

**`short-id`**: `string`

短标识．由偶数位十六进制字符组成，长度为 `0..=16` 字符．

**`splice-secret`**: `string`

DirTLS 的共享拼接密钥．使用 `dirtls-reality-vision` 时必填，使用 `reality-vision` 时必须省略．

**`flow`**: `string`

VLESS 流控方式．默认为 `xtls-rprx-vision-udp443`，放行 UDP/443．设为 `xtls-rprx-vision` 时拦截 UDP/443．

**`enable-x25519mlkem768`**: `bool`

是否在 ClientHello 中优先提供 X25519MLKEM768 混合密钥交换．默认为 `false`．

**`mldsa65-verify`**: `string`

ML-DSA-65 公钥，使用 Base64URL 编码，用于校验服务端的后量子签名．可选．

**`client-fingerprint`**: `string`

模拟的客户端 TLS 指纹．默认为 `chrome`，目前仅支持 `chrome`．

**`client-ver`**: `string`

写入 SessionId 的客户端版本，供服务端的 `ver-limit` 校验．可选．

**`vision-seed`**: `object`

Vision 填充参数．可选．字段与入站的 [VisionSeedObject](/docs/config/inbounds/#visionseedobject) 相同．

**`tcp-congestion`**: [TcpCongestionObject](/docs/config/inbounds/#tcpcongestionobject)

出站逐连接的 TCP 拥塞控制．可选．支持 `dirtls-reality-vision` 与 `reality-vision`．字段与入站相同，包括 20 项 `bbr-overrides`．

省略时，`dirtls-reality-vision` 等同于 `algorithm: bbr`，`reality-vision` 保持系统默认．

## ADTP

```yaml
outbounds:
  - name: vless-adtp
    type: vless
    server: relay.example.org
    port: 8443
    uuid: '<UUID>'
    transport:
      type: adtp-ftcp-mimic
      config:
        cipher: none
        mode: fec
        dial: 0
        startup: normal
```

ADTP 是 `ss`、`ss2022` 和 `vless` 出站的一种 `transport`，不支持 `dialer-proxy`．本节介绍客户端的 `transport.config`．协议细节见 [ADTP](/docs/protocols/adtp/)．

以下字段与服务端相同，说明见入站 [ADTP](/docs/config/inbounds/#adtp)：

- 加密与模式：`cipher`、`mode`、`dial`、`startup`、`startup-overrides` 和 `fec`．
- 拥塞控制：`congestion`，包括 `warm-start`、`rx-warm-start` 和 `ml-startup`．
- 链路与设备：`mtu`、`ebpf-*` 和 `tun-*`．
- 连接与缓存：`max-streams`、`keepalive-interval-sec`、`idle-timeout-sec`、`path-cache-capacity` 和 `path-cache-ttl-secs`．
- 协商与性能：`algo-switch-caps`、`supported-versions` 和 `perf` 等．

**`psk`**: `string`

32 字节的预共享密钥．`cipher` 不为 `none` 时必填，其余情况可选．

**`bind-addr`**: `string`

本地绑定的地址与源端口．可选．

**`enable-zero-rtt`**: `bool`

客户端是否发送 0-RTT 首包．默认为 `true`．

**`max-pool-connections`**: `u32`

底层 ADTP 连接池的并发连接数．默认为 `1`．

**`handshake-timeout-ms`**: `u64`

握手超时，单位为毫秒．默认为 `5000`，必须 `>= 100`．

**`protocol-version`**: `u8`

ADTP 协议版本号．默认为 `1`．

> 提示：客户端没有特权时，可以通过 [`config.on-unprivileged`](/docs/config/config/#onunprivilegedobject) 选择报错、回落到 `adtp-udp`、回落到 TCP 或禁用该节点．
