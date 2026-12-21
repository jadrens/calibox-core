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

`outbounds` 定义出站节点列表。`DIRECT` 与 `REJECT` 始终内置（省略时仍可被规则、策略组或 `dialer-proxy` 引用），也允许同名覆盖。

| `type` | 文档 |
| --- | --- |
| `direct` / `reject` / `http` / `https` / `socks5` | 本页下方各节 |
| `ss` / `ss2022` | [Shadowsocks](#shadowsocks) |
| `hy2` | [Hysteria 2](#hysteria-2) |
| `vless` | [VLESS](#vless) |
| `adtp-*` | [ADTP](#adtp) |

## 公共字段

**`name`**: `string`

必填。唯一节点名称。

**`type`**: `string`

必填。出站协议类型：`direct` | `reject` | `http` | `https` | `socks5` | `ss` | `ss2022` | `hy2` | `vless`。

**`server`**: `string`

代理出站必填。上游服务器域名或无方括号 IP。

**`port`**: `u16`

代理出站必填。范围 `1..=65535`。

**`interface-name`**: `string`

可选（除 `reject`）。`1..=15` 字节网卡名，`SO_BINDTODEVICE`（需 `CAP_NET_RAW`）。

**`bind-address`**: `string` | `[string]`

可选（除 `reject`）。单播源 IP 或 `[ipv4, ipv6]` 双栈数组；单栈时严格过滤目标地址族，无同族地址返回 `AddrNotAvailable`。

**`routing-mark`**: `u32`

可选（除 `reject`）。覆盖进程级 `SO_MARK`（`1..=2147483647`）。

**`dialer-proxy`**: `string`

可选。前置出站名或 `dialer` 组名；省略则本机直拨。禁填 `null`；`direct`、`reject` 与 `adtp-*` 出站禁设。详见 [groups / 组](/docs/config/group/#dialer-proxy-与-allowed-dialer-group)。

**`allowed-dialer-group`**: `[string]`

可选。限定 `PUT /dialers/{name}` 可切换的 `dialer` 组白名单；`[]` 禁止动态覆盖；省略则允许全部 `dialer` 组。禁填 `null`。

> 注意：外部 `tcp-plug-sip003` 出站不支持 `interface-name`、`bind-address` 与 `dialer-proxy`。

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

直连物理套接字。解析顺序：`dns.hosts` → `dns.ns`（空则系统解析器），自动过滤 Fake-IP 网段。同名覆盖 `DIRECT` 为代理节点时，未设 `dialer-proxy` 的其他出站仍直拨物理套接字，不产生环路。

**`enable-tfo`**: `bool`

默认 `false`。Linux / Android 启用 `TCP_FASTOPEN_CONNECT`。

**`happy-eyeballs`**: [HappyEyeballsObject](#happyeyeballsobject)

可选。RFC 8305 双栈并发拨号参数，默认启用。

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

默认 `true`。设为 `false` 时改为串行拨号并忽略其余子字段。

**`try-delay-ms`**: `u64`

默认 `250`。范围 `10..=5000`，并发尝试间隔（ms）。

**`enable-prioritize-ipv6`**: `bool`

可选。显式指定优先 IPv6 或 IPv4；省略时跟随 `dns.prefer`。

**`interleave`**: `usize`

默认 `1`。范围 `1..=8`，首轮连续交错的同族地址数。

**`max-concurrent-try`**: `usize`

默认 `4`。范围 `1..=16`，单次建连最大并发尝试数。

## Reject

```yaml
outbounds:
  - name: REJECT
    type: reject
```

丢弃连接，TCP / UDP 均直接返回 `route rejected`。不接受任何私有或绑定字段。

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

上游 HTTP/1.1 `CONNECT` 代理出站，不支持 UDP。

**`auth`**: [AuthObject](#authobject)

可选。Basic 认证凭据，与 `user` 互斥。

**`user`**: `string` | `object`

可选。引用顶层 `users`，与 `auth` 互斥。

### AuthObject

```yaml
auth:
  username: app
  password: '<password>'
```

**`username`**: `string`

必填。认证用户名。

**`password`**: `string`

必填。认证口令。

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

TLS 封装的上游 HTTP/1.1 `CONNECT` 代理出站，不支持 UDP。

**`auth`**: [AuthObject](#authobject)

可选。Basic 认证凭据，与 `user` 互斥。

**`user`**: `string` | `object`

可选。引用顶层 `users`，与 `auth` 互斥。

**`tls`**: [TlsObject](#tlsobject)

可选。客户端 TLS 参数。

### TlsObject

```yaml
tls:
  server-name: proxy.example.org
  ca-file: ./certs/ca.pem
```

**`server-name`**: `string`

可选。TLS SNI 与证书校验主机名；省略时取 `server`。

**`ca-file`**: `string`

可选。自定义根证书 PEM 路径（相对 YAML 目录），追加到内置 WebPKI 根证书。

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

上游 SOCKS5 代理出站，支持 TCP `CONNECT` 与 `UDP ASSOCIATE`。经 `dialer-proxy` 使用 UDP 时，前置节点须支持 UDP。

**`auth`**: [AuthObject](#authobject)

可选。RFC 1929 认证凭据，与 `user` 互斥。

**`user`**: `string` | `object`

可选。引用顶层 `users`，与 `auth` 互斥。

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

`ss` 为 SIP004 AEAD，`ss2022` 为 SIP022，字段相同。协议细节见 [Shadowsocks](/docs/protocols/shadowsocks/)。

**`cipher`**: `string`

必填。取值同入站：

- `ss`：标准 `aes-128-gcm` | `aes-256-gcm` | `chacha20-ietf-poly1305`；Calibox 专有 `none` | `plain` | `chacha8-lite` | `chacha8-ietf-poly1305` | `chacha12-ietf-poly1305`。
- `ss2022`：标准 `2022-blake3-aes-128-gcm` | `2022-blake3-aes-256-gcm` | `2022-blake3-chacha20-poly1305`；Calibox 专有 `2022-blake3-none` | `2022-blake3-chacha8-lite` | `2022-blake3-chacha8-poly1305` | `2022-blake3-chacha12-poly1305`。

> 注意：Calibox 专有套件仅限 Calibox 两端互通；`ss2022` 需两端时钟同步。

**`password`**: `string`

`ss` 为共享口令；`ss2022` 为 Base64 主密钥。与 `user` 互斥。

**`user`**: `string` | `object`

可选。引用顶层 `users`，与 `password` 互斥。

**`enable-udp`**: `bool`

默认 `true`。

**`enable-tfo`**: `bool`

默认 `false`。

**`udp-over-tcp`**: `bool` | `u8` | `object`

默认 `false`。`true` | `1` | `2` | `{ enabled: true, version: 2 }`。使用 `adtp-*` 传输时自动走 UoT v2。

**`udp-over-tcp-version`**: `u8`

可选。配合 `udp-over-tcp: true`，`1` | `2`（默认 `2`）。

**`transport`**: [SsClientTransportObject](#ssclienttransportobject)

可选。省略时为 `tcp`。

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

- `tcp`：默认。
- `tcp-plug-obfs`：simple-obfs，`config`：`mode`（`http` | `tls`）、`host`、`uri`。
- `ws-plug-v2ray`：v2ray-plugin，`config`：`host`、`path`、`tls`、`headers`、`skip-cert-verify`、`mux`（仅 `false`）。
- `tcp-plug-sip003`：外部插件，`config`：`plugin`、`opts`。不支持 `interface-name`、`bind-address`、`dialer-proxy`。
- `adtp-udp` | `adtp-ftcp-mimic` | `adtp-ftcp-tun`：见 [ADTP](#adtp)，不支持 `dialer-proxy`。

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

Hysteria 2 出站。协议细节见 [Hysteria 2](/docs/protocols/hysteria2/)。

**`password`**: `string`

必填（或用 `user`）。认证口令。

**`sni`**: `string`

可选。TLS SNI，省略取 `server`。

**`alpn`**: `[string]`

默认 `[h3]`。

**`ca`**: `string`

可选。自定义根证书 PEM 路径，与 `disable-cert-verify: true` 互斥。

**`disable-cert-verify`**: `bool`

默认 `false`。

**`pin-sha256`**: `string`

可选。附加校验服务端叶证书 SHA-256 指纹（十六进制）。

**`client-cert-file` / `client-key-file`**: `string`

可选，成对出现。mTLS 客户端证书；也可用内联 `client-cert` / `client-key`。

**`ech-config`**: `string`

可选。Base64 ECHConfigList，启用后停用 Chrome Parrot。

**`security`**: `object`

默认 `{ type: none }`。或 `{ type: obfs, config: { type: salamander, password, max-packet-size } }`，须与服务端一致。

**`ports`**: `string`

可选。端口跳跃目标端口集合，如 `'443,20000-20010'`。

**`hop-interval`**: `u64`

默认 `30`。跳跃间隔秒数（`>= 5`），须配合 `ports`。

**`enable-udp`**: `bool`

默认 `true`。

**`enable-zero-rtt`**: `bool`

默认 `false`。持有会话票据时，认证请求与首包数据随 `ClientHello` 发出；早期数据被拒时在完整握手后自动重发（单次，上限 `64 KiB`）。开启后自动停用 Chrome Parrot。

**`quic`**: `object`

可选。字段同入站 [QuicObject](/docs/config/inbounds/#quicobject)。客户端 `disable-chrome-parrot` 默认 `false`（即开启 Chrome QUIC 指纹模拟）。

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

VLESS 出站。协议细节见 [VLESS / DirTLS](/docs/protocols/dirtls/)。

**`uuid`**: `string`

必填（或用 `user`）。

**`encryption`**: `string`

默认 `none`。或 `mlkem768x25519plus.<native|xorpub|random>....` 后量子内层加密。

**`xudp-reuse-mode`**: `string`

默认 `source`。`source`（按源复用）| `multi-session`（多会话池化）。

**`xudp-max-sessions`**: `u16`

默认 `16`。仅 `multi-session`，`1..=65535`。

**`enable-udp`**: `bool`

默认 `true`。

**`enable-tfo`**: `bool`

默认 `false`。

**`transport`**: `object`

可选，省略时为裸 `tcp`。`type` 取值同入站：`dirtls-reality-vision` | `reality-vision` | `tls` | `ws` | `wss` | `xhttp` | `tcp` | `adtp-*`。

- `dirtls-reality-vision` / `reality-vision`：见 [RealityClientObject](#realityclientobject)。
- `tls`：`server-name`、`ca-file` / `ca`、`alpn`、`ech-config`、`client-cert-file`、`client-key-file`、`disable-cert-verify`。
- `ws` / `wss`：`path`、`headers`、`max-early-data`、`early-data-header-name`；`wss` 另有 `tls`（字段同上）。
- `xhttp`：`host`、`path`、`mode`、`x-padding-bytes`、`xmux`、`download-settings`（上下行分离）、`tls`。
- `adtp-*`：见 [ADTP](#adtp)。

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

`dirtls-reality-vision` / `reality-vision` 的 `transport.config`。

**`server-name`**: `string`

必填。借用的目标 SNI。

**`public-key`**: `string`

必填。服务端 X25519 公钥（Base64URL）。

**`short-id`**: `string`

偶数位十六进制，`0..=16` 字符。

**`splice-secret`**: `string`

`dirtls-reality-vision` 必填；`reality-vision` 须省略。

**`flow`**: `string`

默认 `xtls-rprx-vision-udp443`（放行 UDP/443）| `xtls-rprx-vision`（拦截 UDP/443）。

**`enable-x25519mlkem768`**: `bool`

默认 `false`。ClientHello 优先提供 X25519MLKEM768 混合密钥交换。

**`mldsa65-verify`**: `string`

可选。ML-DSA-65 公钥（Base64URL），校验服务端后量子签名。

**`client-fingerprint`**: `string`

默认 `chrome`（目前仅支持 `chrome`）。

**`client-ver`**: `string`

可选。写入 SessionId 供服务端 `ver-limit` 校验。

**`vision-seed`**: `object`

可选。字段同入站 [VisionSeedObject](/docs/config/inbounds/#visionseedobject)。

**`tcp-congestion`**: [TcpCongestionObject](/docs/config/inbounds/#tcpcongestionobject)

可选。出站逐连接 TCP 拥塞控制（支持 `dirtls-reality-vision` 与 `reality-vision`，字段与 20 项 `bbr-overrides` 同入站）：`dirtls-reality-vision` 省略时等同 `algorithm: bbr`，`reality-vision` 省略时保持系统默认。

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

ADTP 是 `ss` / `ss2022` / `vless` 出站的 `transport`，不支持 `dialer-proxy`。本节为客户端 `transport.config`，与服务端相同的字段（`cipher`、`mode`、`dial`、`startup`、`startup-overrides`、`fec`、`congestion`（含 `warm-start`、`rx-warm-start`、`ml-startup`）、`mtu`、`ebpf-*`、`tun-*`、`max-streams`、`keepalive-interval-sec`、`idle-timeout-sec`、`path-cache-capacity`、`path-cache-ttl-secs`、`algo-switch-caps`、`supported-versions`、`perf` 等）见入站 [ADTP](/docs/config/inbounds/#adtp)。协议细节见 [ADTP](/docs/protocols/adtp/)。

**`psk`**: `string`

可选。32 字节预共享密钥；`cipher` 非 `none` 时必填。

**`bind-addr`**: `string`

可选。本地绑定地址与源端口。

**`enable-zero-rtt`**: `bool`

默认 `true`。客户端 0-RTT 首包发送。

**`max-pool-connections`**: `u32`

默认 `1`。底层 ADTP 连接池并发连接数。

**`handshake-timeout-ms`**: `u64`

默认 `5000`（`>= 100`）。

**`protocol-version`**: `u8`

默认 `1`。

> 提示：客户端无特权时，可通过 [`config.on-unprivileged`](/docs/config/config/#onunprivilegedobject) 选择报错、回落 `adtp-udp`、回落 TCP 或禁用该节点。
