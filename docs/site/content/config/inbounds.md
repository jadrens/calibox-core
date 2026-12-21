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

`inbounds` 为必填非空数组，定义所有入站监听器。所有入站均启用 `deny_unknown_fields` 且禁止 `bind-address`。

| `type` | 文档 |
| --- | --- |
| `http` / `https` / `socks5` / `mixed` / `tproxy` | 本页下方各节 |
| `ss` / `ss2022` | [Shadowsocks](#shadowsocks) |
| `hy2` | [Hysteria 2](#hysteria-2) |
| `vless` | [VLESS](#vless) |
| `adtp-*` | [ADTP](#adtp) |

## 公共字段

**`name`**: `string`

必填。唯一入站名称，供 `IN-NAME`、`proxy.tun.inbound`、`proxy.system-proxy.inbound` 引用。

**`type`**: `string`

必填。协议类型：`http` | `https` | `socks5` | `mixed` | `tproxy` | `ss` | `ss2022` | `hy2` | `vless`。

**`listen`**: `string`

必填。监听 `IP:port`。端口 `< 1024` 需 `CAP_NET_BIND_SERVICE`。

**`interface-name`**: `string`

可选。`1..=15` 字节网卡名，调用 `SO_BINDTODEVICE`（需 `CAP_NET_RAW`）；不同网卡可复用同端口。

**`users`**: \[[UserObject](#userobject)\]

可选。入站认证列表；省略则免认证。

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

内联认证用户名（与 `user` 互斥）。

**`password`**: `string`

内联认证口令（与 `user` 互斥）。

**`user`**: `string` | `{ name: string }` | `{ id: string | uint64 }`

引用顶层 `users` 中已定义的用户。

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

HTTP/1.1 与 `CONNECT` 代理，不支持 UDP。普通请求逐请求独立选路；认证失败返回 `407`，拨号失败返回 `502`（不回退直连）。

**`users`**: \[[UserObject](#userobject)\]

可选。Basic 认证用户列表。内联 `username` 禁含 `:`，`password` 非空。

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

TLS 封装的 HTTP/1.1 与 `CONNECT` 代理，不支持 UDP。仅 `type: https` 允许 `tls` 字段。

**`tls`**: [TlsObject](#tlsobject)

必填。服务端证书与私钥配置。

**`users`**: \[[UserObject](#userobject)\]

可选。Basic 认证用户列表。内联 `username` 禁含 `:`，`password` 非空。

### TlsObject

```yaml
tls:
  cert: ./certs/fullchain.pem
  key: ./certs/key.pem
```

**`cert`**: `string`

必填。服务端证书链 PEM 文件路径，相对 YAML 目录解析。

**`key`**: `string`

必填。服务端私钥 PEM 文件路径，相对 YAML 目录解析。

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

支持 TCP `CONNECT` 与 `UDP ASSOCIATE`。握手超时 `30s`；单控制连接最多 `64` 个 UDP 目标会话，空闲 `60s` 回收。

**`users`**: \[[UserObject](#userobject)\]

可选。RFC 1929 认证用户列表。内联 `username` 与 `password` 均限 `1..=255` 字节。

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

单端口按首字节 `0x05` 识别 SOCKS5（含 `UDP ASSOCIATE`），其余按 HTTP/1.1 处理。

**`users`**: `[UserObject]`

可选。内联 `username` 禁含 `:` 且限 `1..=255` 字节，`password` 限 `1..=255` 字节。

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

仅 Linux / Android 支持，启用 `IP_TRANSPARENT` / `IPV6_TRANSPARENT` 与 `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR`。需 `CAP_NET_ADMIN`，其他平台 `--check` 直接报错。

> 注意：配合 `nftables` 需自行维护 `ip rule`、`ip route local 0.0.0.0/0 dev lo` 与 `tproxy` 规则，并放行匹配 `routing-mark` 的出站流量。

**`enable-tcp`**: `bool`

默认 `true`。TCP 透明代理开关，与 `enable-udp` 至少开启一项。

**`enable-udp`**: `bool`

默认 `true`。UDP 透明代理开关。回包套接字自动设置 `SO_MARK`（套接字池上限 `256`）。

**`max-udp-sessions`**: `usize`

默认 `2048`。最大并发 UDP 会话数（`>= 1`）。

**`enable-endpoint-independent-nat`**: `bool`

默认 `false`。直连 IP 目标的 UDP 会话是否启用 Fullcone NAT。

目标端口等于监听端口且 IP 为监听/回环/未指定/本机地址时判为自环拒绝。命中无配额、无 `dialer-proxy` 的 `DIRECT` 或 `dirtls-reality-vision` 时走 Linux `splice(2)` 零拷贝。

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

`ss` 为 SIP004 AEAD，`ss2022` 为 SIP022。两者字段相同，仅 `cipher` 取值与 `password` 格式不同。协议细节见 [Shadowsocks](/docs/protocols/shadowsocks/)。

**`cipher`**: `string`

必填。

- `ss`：标准 `aes-128-gcm` | `aes-256-gcm` | `chacha20-ietf-poly1305`；Calibox 专有 `none` | `plain` | `chacha8-lite` | `chacha8-ietf-poly1305` | `chacha12-ietf-poly1305`。
- `ss2022`：标准 `2022-blake3-aes-128-gcm`（16B 密钥）| `2022-blake3-aes-256-gcm`（32B）| `2022-blake3-chacha20-poly1305`（32B）；Calibox 专有 `2022-blake3-none` | `2022-blake3-chacha8-lite` | `2022-blake3-chacha8-poly1305` | `2022-blake3-chacha12-poly1305`（16B / 32B 均可）。

> 注意：Calibox 专有套件不兼容标准客户端，仅限 Calibox 两端互通。

**`password`**: `string`

`ss` 为预共享口令（`none` / `plain` 可留空）；`ss2022` 为 Base64 编码主密钥，长度须与 `cipher` 匹配。与 `user` 互斥。

**`user`**: `string` | `object`

可选。引用顶层 `users` 中的用户口令，与 `password` 互斥。

**`enable-udp`**: `bool`

默认 `true`。同时监听同端口原生 UDP，并接受 UoT（UDP-over-TCP）。

**`enable-tfo`**: `bool`

默认 `false`。启用 TCP Fast Open。

**`transport`**: [SsTransportObject](#sstransportobject)

可选。传输层与插件封装，省略时为 `tcp`。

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

默认 `tcp`。可选值：

- `tcp`：原生 TCP。
- `tcp-plug-obfs`：内置 simple-obfs。`config`：`mode`（`http` 默认 | `tls`）、`host`、`uri`（默认 `/`）。
- `ws-plug-v2ray`：内置 v2ray-plugin。`config`：`mode`（固定 `websocket`）、`host`、`path`（默认 `/`）、`tls`（默认 `false`）、`certificate`、`private-key`（`tls: true` 时必填）。
- `tcp-plug-sip003`：外部 SIP003 插件进程。`config`：`plugin`（可执行文件）、`opts`（传给 `SS_PLUGIN_OPTIONS`）。不支持 `interface-name`。
- `adtp-udp` | `adtp-ftcp-mimic` | `adtp-ftcp-tun`：承载于 ADTP，`config` 见 [ADTP](#adtp)。

**`config`**: `object` | `string`

随 `type` 变化；插件类传输也接受 SIP003 分号字符串。`tcp` 时须省略。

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

Hysteria 2（QUIC / HTTP3）入站，监听 UDP。协议细节见 [Hysteria 2](/docs/protocols/hysteria2/)。

**`users`**: `[object]`

必填非空。每项为内联 `auth: string` 或 `user` 引用顶层 `users`。

**`enable-udp`**: `bool`

默认 `true`。允许通过 QUIC Datagram 转发 UDP。

**`udp-idle-timeout`**: `u64`

默认 `60`。UDP 会话空闲超时秒数（`2..=600`，`0` 取默认）。

**`enable-zero-rtt`**: `bool`

默认 `false`。允许客户端 0-RTT：持有会话票据的客户端可随 `ClientHello` 发送认证与首包数据。

**`hop-ports`**: `string`

可选。端口跳跃附加监听端口，如 `'20000-20010'`，最多展开 `256` 个套接字。

**`tls`**: [Hy2TlsObject](#hy2tlsobject)

必填。服务端证书。

**`security`**: [Hy2SecurityObject](#hy2securityobject)

默认 `{ type: none }`。混淆或伪装。

**`quic`**: [QuicObject](#quicobject)

可选。QUIC 拥塞控制与窗口参数。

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

必填非空。每项提供 `cert-file` / `cert`（内联 PEM 行）与 `key-file` / `key`，可选 `server-names`（省略时取证书 SAN / CN）。按精确域名 > 单级通配符 > 首项匹配。

**`alpn`**: `[string]`

默认 `[h3]`。

**`client-ca-file` / `client-ca`**: `string` / `[string]`

可选，二选一。启用 mTLS 客户端证书校验。

### Hy2SecurityObject

```yaml
security:
  type: obfs
  config:
    type: salamander
    password: '<混淆口令>'
```

**`type`**: `string`

`none`（默认）| `obfs` | `masque`。

- `obfs`：`config.type` 固定 `salamander`，`config.password` 为 `4..=4096` 字节口令，可选 `max-packet-size`（`1208..=65507`）。客户端须一致配置。
- `masque`：未认证的 HTTP/3 请求返回伪装响应。`config.type` 可选：
  - `'404'`：固定返回 404。
  - `string`：固定文本，字段 `status-code`（默认 `200`）、`headers`、`content`。
  - `file`：托管静态目录，字段 `dir`。
  - `proxy`：反向代理到上游，字段 `url`（`http://` / `https://` / `unix:`）、`enable-rewrite-host`、`enable-x-forwarded`、`disable-cert-verify`。

### QuicObject

```yaml
quic:
  congestion: bbr
  bbr-profile: standard
  max-idle-timeout: 30
  keep-alive-period: 10
```

**`congestion`**: `string`

默认 `bbr`。`bbr` | `cubic` | `reno` | `brutal` | `force-brutal`。

**`bbr-profile`**: `string`

默认 `standard`。仅 `bbr` 有效：`standard` | `aggressive` | `conservative`。

**`brutal`**: `object`

仅 `brutal` / `force-brutal` 有效。`up`、`down`（如 `64 Mbps`）、`disable-loss-compensation`（默认 `false`）。`force-brutal` 必填 `up`。

**`cwnd`**: `u32`

可选。初始拥塞窗口包数（`4..=20000`），不可与 `brutal` / `force-brutal` 同用。

**`udp-mtu`**: `u16`

可选。`1200..=1452`；启用 Salamander 时上限减 8。

**`init-stream-receive-window` / `max-stream-receive-window` / `init-connection-receive-window` / `max-connection-receive-window`**: `u64`

可选。流级与连接级接收窗口字节数（`0` 取默认，非零 `>= 16384`）。

**`max-idle-timeout`**: `u64`

默认 `30`。空闲超时秒数（`4..=120`）。

**`keep-alive-period`**: `u64`

默认 `10`。心跳间隔秒数（`2..=60`，`0` 关闭）。

**`max-incoming-streams`**: `u64`

默认 `128`。对端可并发打开的双向流上限。

**`disable-path-mtu-discovery` / `disable-gso`**: `bool`

默认 `false`。

**`disable-chrome-parrot`**: `bool`

服务端须为 `true` 或省略；Chrome 指纹模拟仅客户端可用。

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

VLESS 入站，支持 DirTLS、标准 REALITY、TLS、WS、WSS、XHTTP、裸 TCP 与 ADTP 传输。协议细节见 [VLESS / DirTLS](/docs/protocols/dirtls/)。

**`users`**: `[object]`

必填非空。每项为 `uuid` 或 `user` 引用；可选 `transconf-override` 按用户覆盖 `flow` 与 `vision-seed`（仅 REALITY 类传输）。

**`decryption`**: `string`

默认 `none`。或 `mlkem768x25519plus.<native|xorpub|random>....` 后量子内层加密，启用后绕过 DirTLS 拼接与 `splice(2)`。

**`enable-udp`**: `bool`

默认 `true`。允许 XUDP 转发 UDP。

**`enable-tfo`**: `bool`

默认 `false`。

**`transport`**: [VlessServerTransportObject](#vlessservertransportobject)

可选。省略时为裸 `tcp`。

### VlessServerTransportObject

**`type`**: `string`

- `dirtls-reality-vision`：REALITY + DirTLS 拼接 + Vision，需 `splice-secret`。
- `reality-vision`：标准 Xray REALITY + Vision，须删除 `splice-secret`。
- `tls` / `ws` / `wss` / `xhttp` / `tcp`：标准传输。
- `adtp-udp` / `adtp-ftcp-mimic` / `adtp-ftcp-tun`：见 [ADTP](#adtp)。

**`config`**: [RealityServerObject](#realityserverobject) | `object`

随 `type` 变化：

- `tls`：同 [Hy2TlsObject](#hy2tlsobject)。
- `ws`：`path`（默认 `/`）、`headers`、`max-early-data`（`1..=65536`）、`early-data-header-name`。
- `wss`：`ws` 字段 + 必填 `tls`。
- `xhttp`：`host`、`path`、`mode`（`auto` | `packet-up` | `stream-up` | `stream-one`）、`x-padding-*`、`session-id-*`、`sc-*`、`h2-params`、可选 `tls`（省略为明文 h2c，可置于反代之后），字段与 Xray `xhttpSettings` 对齐。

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

必填，二选一。允许的借用 SNI。

**`target`**: `string`

必填。回落与证书模板目标（`host:port`、本地端口或 Unix 套接字）。

**`private-key`**: `string`

必填。X25519 私钥（Base64URL）。

**`splice-secret`**: `string`

`dirtls-reality-vision` 必填；`reality-vision` 须省略。

**`short-id` / `short-ids`**: `string` / `[string]`

二选一。偶数位十六进制，`0..=16` 字符，最多 `16` 项。

**`flow`**: `string`

可选，仅 `xtls-rprx-vision`。

**`mldsa65-seed`**: `string`

可选。32 字节 ML-DSA-65 种子（Base64URL），不得与 `private-key` 相同。

**`max-time-diff`**: `u64`

可选。客户端时间戳最大偏差（ms）。

**`ver-limit`**: `{ enable, min, max }`

可选。客户端版本准入，不满足时回落 `target`。

**`xver`**: `u8`

默认 `0`。回落 `target` 时的 PROXY protocol 版本：`0` | `1` | `2`。

**`fallbacks`**: `[object]`

可选。按 `name`（SNI）/ `alpn` / `path` 匹配的回落目标，字段 `dest`、`xver`，可选 `rxcap` / `txcap` 限速（`after`、`rate`、`burst-rate`）。

**`vision-seed`**: [VisionSeedObject](#visionseedobject)

可选。仅 `dirtls-reality-vision`。

**`tcp-congestion`**: [TcpCongestionObject](#tcpcongestionobject)

可选。逐连接 TCP 拥塞控制（支持 `dirtls-reality-vision` 与 `reality-vision`）：`dirtls-reality-vision` 省略时等同 `algorithm: bbr`，`reality-vision` 省略时保持系统默认。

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

自定义 Vision 握手阶段的填充长度与时序。须放在 `transport.config` 或 `users[].transconf-override` 下。

**`packets`**: `u8`

填充阶段处理的包数（上限 `64`）。

**`regular-min` / `regular-max`**: `u16`

常规包随机填充字节范围（上限 `2048`，`regular-max` 默认 `256`）。

**`long-min` / `long-max`**: `u16`

长包随机填充字节范围（上限 `2048`，`long-max` 默认 `512`）。

**`delay-min-ms` / `delay-max-ms`**: `u16`

随机延迟范围（上限 `100` ms）。

**`interval-ms`**: `u16`

分片发送间隔（上限 `100` ms）。

**`scheme`**: `[string]`

按包序号指定帧尺寸：`'<索引>=<长度>'`、`'<索引>=<最小>-<最大>'`，`'stop=<N>'` 指定停止包数。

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

仅作用于当前 TCP 连接套接字（不修改全局 `sysctl`），两端各自独立。eBPF 模块构建与运行调参详见 `tools/tcp-cc/README.md`。

**`algorithm`**: `string`

`bbr`（`dirtls-reality-vision` 默认）| `brutal` | `system`（禁用覆写，不接受其他字段）。

**`prefer`**: `string`

默认 `ebpf`（eBPF 优先，失败回退内核）| `kernel`（内核优先，失败回退 eBPF）。均不可用时保留系统默认：

| `algorithm` | `prefer: ebpf` | `prefer: kernel` |
| --- | :---: | :---: |
| `bbr` | `cb_bbr*` → `bbr` | `bbr` → `cb_bbr*` |
| `brutal` | `cb_brutal` → `brutal` | `brutal` → `cb_brutal` |

**`bbr-profile`**: `string`

默认 `standard`，仅 `algorithm: bbr` 有效：`conservative` | `standard` | `aggressive` | `insane`（内核 `bbr` 不区分档位）。

| 档位 | TCP 名称 | Startup pacing / cwnd | 退出轮数 | 发送历史上限（包） | 仅接收历史上限（包） | 热启动 pacing / BDP | 最多维持轮数 |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `conservative` | `cb_bbr_cons` | `2.25 / 2` | `2` | `96` | `16` | `75% / 75%` | `3` |
| `standard` | `cb_bbr` | `2.77 / 2` | `3` | `384` | `32` | `100% / 100%` | `4` |
| `aggressive` | `cb_bbr_aggr` | `3.5 / 2.5` | `4` | `1536` | `64` | `100% / 100%` | `6` |
| `insane` | `cb_bbr_insane` | `5 / 3` | `5` | 无档位上限 | `96` | `125% / 125%` | `8` |

**`warm-start`**: `bool`

默认 `true`，仅 `algorithm: bbr` + eBPF 生效。启用按（节点作用域、网络代次、对端 IP）学习的历史峰值热启动。

**`brutal-rate`**: `string` | `u64`

仅 `algorithm: brutal` 必填。目标发送速率，范围 `500 Kbps..=1 Tbps`。

**`brutal-cwnd-gain`**: `f64`

默认 `2.0`，仅 `algorithm: brutal` 可选。窗口增益，范围 `0.5..=8.0`。

**`bbr-overrides`**: `object`

可选，仅 `algorithm: bbr` + eBPF 生效。按套接字固化快照覆盖单项参数：省略字段沿用所选 `bbr-profile`，显式 `0` 生效；不修改共享档位表，也不受后续 `ctl.py set` 影响（未知或重复字段报错）。倍率字段上限 `16`、按 `1/256` 舍入，除 `extra-acked-gain` 外舍入结果须 `> 0`。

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

ADTP 不是独立入站类型，而是 `ss` / `ss2022` / `vless` 的 `transport`。本节为服务端 `transport.config`。协议细节见 [ADTP](/docs/protocols/adtp/)。

**`transport.type`**: `string`

- `adtp-udp`：标准 UDP，无需特权。
- `adtp-ftcp-mimic`：eBPF TCX/XDP Fake-TCP，需 `CAP_BPF` + `CAP_NET_ADMIN`，Linux 5.10+。
- `adtp-ftcp-tun`：用户态 TUN + `nf_tables` NAT Fake-TCP，需 `CAP_NET_ADMIN`。

**`cipher`**: `string`

默认 `none`（上层已加密时避免双重加密）。`auto` | `auto-fast` | `chacha20-poly1305` | `aes-128-gcm` | `chacha8-poly1305` | `chacha12-poly1305` | `chacha8-lite`。

**`psks`**: `[string]`

32 字节预共享密钥列表（64 位十六进制或 Base64）。`cipher` 非 `none` 时至少一项；`none` 时可选，用于握手认证。

**`mode`**: `string`

默认 `fec`。`fec`（前向纠错）| `retransmit`（纯重传）。

**`dial`**: `i8`

默认 `0`。`-100..=100`，仅 `fec` 允许非 `0`：`< 0` 压低残余丢包，`> 0` 偏向吞吐。

**`startup`**: `string`

默认 `normal`。发送端本地启动档位（无协议协商：客户端控上传、服务端控下载）：`conservative` | `normal` | `aggressive` | `insane`。非 `normal` 档位要求处于 `fec` 或 `retransmit` 的 `auto`/`bbr3` 且 `ml-startup: false`。

| 档位 | 初始 `cwnd` | 初始 `pacing` | 每 4B 确认增长（%） | 发送热启动上限 |
| --- | :---: | :---: | :---: | :---: |
| `conservative` | `12 KiB` | `32 MiB/s` | `50%` | `128 KiB` |
| `normal` | `24 KiB` | `64 MiB/s` | `175%` | `512 KiB` |
| `aggressive` | `48 KiB` | `128 MiB/s` | `250%` | `2 MiB` |
| `insane` | `96 KiB` | `256 MiB/s` | `400%` | 传输上限 |

**`startup-overrides`**: `object`

可选，共 **22** 项。按发送端覆盖单项启动参数（要求 `auto`/`bbr3` 且 `ml-startup: false`；省略沿用 `startup` 档位，未知字段报错，`warm-cap-kib` 须覆盖最终初始窗口）：

- **通用（5 项，FEC / Retransmit 均可用）**：`initial-cwnd-kib`（`6..=1024`）、`initial-pacing-mib-s`（`1..=1024`）、`ack-growth-percent`（`1..=800`）、`warm-cap-kib`（`6..=32768`）、`probe-limit-percent`（`0..=400`，`0` 关闭限速）。
- **仅 `mode: fec`（8 项）**：`fec-warm-percent`（`1..=100`）、`fec-reopen-percent`（`100..=400`）、`fec-slow-percent`（`1..=100`）、`fec-slow-delay-us`（`1..=15000`）、`fec-max-rounds`（`1..=64`）、`fec-validation-rounds`（`1..=8`）、`fec-validation-growth-percent`（`0..=100`）、`fec-validation-cap-percent`（`100..=200`）。
- **仅 `mode: retransmit`（9 项）**：`retx-warm-percent`（`1..=100`）、`retx-warm-bdp-percent`（`1..=200`）、`retx-warm-cap-mb-s`（`1..=1024`）、`retx-pacing-gain-percent`（`100..=800`）、`retx-cwnd-gain-percent`（`100..=800`）、`retx-progress-percent`（`101..=200`）、`retx-stall-rounds`（`1..=32`）、`retx-flight-limit-percent`（`0..=800`，`0` 不额外限制）、`retx-early-brake`（`bool`）。

**`fec`**: `object`

可选，仅 `fec` 模式。`codec`（`rlc-gf256` 默认 | `rs-block` | `xor-tail` | `none`）、`policy`（`auto` 默认 | `fixed` | `off`）、`max-window`（`1..=64`，默认 `32`）、`fixed-redundancy-bps`（默认 `2000`）、`fixed-k` / `fixed-m`（`rs-block` + `fixed`）。

**`congestion`**: `object`

可选，仅 `retransmit` 模式。`algo`（`auto` 默认 | `bbr3` | `copa` | `brutal-guarded` | `brutal`）、`warm-start`（默认 `true`，本端发送历史热启动）、`rx-warm-start`（默认 `true`，反向接收历史热启动提示）、`ml-startup`（默认 `false`，ML 动态启动选档，仅 `auto`/`bbr3`，开启时禁用 `startup-overrides`）、`up-bps`、`down-bps`、`guard-delay-ms`（`1..=5000`，默认 `45`）。

**`mtu`**: `{ initial, max }`

默认 `{ initial: 1380, max: 1460 }`。

**`allow-zero-rtt`**: `bool`

默认 `true`。允许客户端 0-RTT 首包。

**`replay-window-ms` / `replay-cache-capacity`**: `u64`

默认 `30000` / `65536`。握手防重放窗口与缓存容量。

**`allow-udp-fallback`**: `bool`

默认 `false`。仅 `adtp-ftcp-*`：同端口兼收原生 `adtp-udp` 报文。

**`ebpf-iface` / `ebpf-object`**: `string`

可选，仅 `adtp-ftcp-mimic`。挂载网卡（省略按路由探测）与 eBPF 对象（默认 `built-in`）。

**`tun-name` / `tun-ip`**: `string`

可选，仅 `adtp-ftcp-tun`。专用 TUN 网卡名与点对点 CIDR（省略自动分配 `100.127.x.1/30`）。

**`max-streams`**: `u32`

默认 `256`。单连接最大并发流。

**`max-datagram-size`**: `u16`

默认 `1200`。

**`keepalive-interval-sec` / `idle-timeout-sec`**: `u64`

默认 `15` / `120`。

**`path-cache-capacity` / `path-cache-ttl-secs`**: `u64`

默认 `256` / `1800`。按对端 IP 缓存路径画像（FEC 路径缓存按 TTL 过期）。

**`algo-switch-caps`**: `u8`

默认 `7`。动态算法协商能力位掩码。

**`supported-versions`**: `[u16]`

默认 `[1]`。允许协商的 ADTP 协议版本号列表。

**`perf`**: `object`

可选。按节点覆盖全局 `perf` 派生的窗口与内存池参数。
