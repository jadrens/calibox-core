---
title: VLESS / DirTLS
sidebar_position: 2
---

# VLESS / DirTLS

```yaml
# 服务端
inbounds:
  - name: vless-dirtls-in
    type: vless
    listen: '0.0.0.0:443'
    enable-tfo: true
    enable-udp: true
    decryption: none
    users:
      - uuid: '<vless-uuid>'
    transport:
      type: dirtls-reality-vision
      config:
        flow: xtls-rprx-vision
        server-names: [cover.example]
        target: 'cover.example:443'
        private-key: '<x25519-private-key>'
        splice-secret: '<shared-splice-secret>'
        short-ids: ['0123456789abcdef', '']

# 客户端
outbounds:
  - name: edge-dirtls
    type: vless
    server: edge.example.org
    port: 443
    uuid: '<vless-uuid>'
    enable-tfo: true
    enable-udp: true
    encryption: none
    xudp-reuse-mode: multi-session
    xudp-max-sessions: 16
    transport:
      type: dirtls-reality-vision
      config:
        flow: xtls-rprx-vision-udp443
        server-name: cover.example
        public-key: '<x25519-public-key>'
        splice-secret: '<shared-splice-secret>'
        short-id: '0123456789abcdef'
        client-ver: '26.3.27'
        client-fingerprint: chrome
        enable-x25519mlkem768: true
```

VLESS（`calibox-dirtls`、`calibox-reality`）统一通过 `transport.type` 选择传输模式，对应参数收口于 `transport.config`（`deny_unknown_fields`）。

**`listen` / `server` / `port`**: `SocketAddr` / `string` / `u16`

必填。入站监听地址 / 出站目标（直拨域名经 `dns.proxy-ns` 解析）。

**`users`**: `[object]`

入站必填。每项 `{ uuid, transconf-override? }` 或引用全局 `user`；`transconf-override` 仅用于 `dirtls-reality-vision` / `reality-vision`，覆盖 `flow` 与 `vision-seed`。

**`uuid`**: `string`

出站必填。标准 UUID（也可改用全局 `user`）。

**`enable-udp`**: `bool`

默认 `true`。开关 XUDP / UDP 转发。

**`enable-tfo`**: `bool`

默认 `false`。Linux / Android TCP Fast Open。

**`encryption` / `decryption`**: `string`

默认 `none`。VLESS PQ 加密：`mlkem768x25519plus.<native|xorpub|random>.<...>`；启用后绕过 DirTLS 拼接与 `splice(2)`。

**`xudp-reuse-mode`**: `string`

仅出站，默认 `source`。可选 `source` | `multi-session`。

**`xudp-max-sessions`**: `usize`

仅出站，默认 `16`。范围 `1..=65535`，仅 `multi-session` 允许设置。

**`transport`**: `TransportObject`

可选，省略时默认 `type: tcp`。

## `dirtls-reality-vision` 与 `reality-vision`

```yaml
transport:
  type: dirtls-reality-vision   # 标准 Xray REALITY 用 reality-vision 并删去 splice-secret
  config:
    flow: xtls-rprx-vision-udp443
    server-name: cover.example  # 入站也可用 server-names: []
    target: 'cover.example:443' # 入站必填
    private-key: '<x25519-private-key>' # 入站必填
    public-key: '<x25519-public-key>'   # 出站必填
    splice-secret: '<shared-splice-secret>'
    short-id: '0123456789abcdef' # 入站也可用 short-ids: []
    max-time-diff: 60000
    mldsa65-seed: '<32B-base64url-seed>'
    mldsa65-verify: '<1952B-base64url-pk>'
    ver-limit: { enable: true, min: '1.8.0', max: '26.3.27' }
    client-ver: '26.3.27'
    enable-x25519mlkem768: true
    client-fingerprint: chrome
    xver: 0
    fallbacks: []
    vision-seed: {}
```

`dirtls-reality-vision` 支持原连接拼接/升级、Vision 与两阶段 `splice(2)`（必填 `splice-secret`）；`reality-vision` 为标准 Xray REALITY（禁填 `splice-secret`）。

**`server-name` / `server-names`**: `string` / `[string]`

出站必填 `server-name`；入站二者互斥。

**`target`**: `string`

入站必填。回落与 TLS 1.3 证书模板目标。

**`private-key` / `public-key`**: `string`

入站 / 出站必填。REALITY X25519 Base64URL 密钥。

**`splice-secret`**: `string`

仅 `dirtls-reality-vision` 必填。DirTLS 零拷贝拼接共享密钥。

**`short-id` / `short-ids`**: `string` / `[string]`

默认 `""` / `[""]`。偶数位 Hex，`0..=16` 字符；入站互斥。

**`max-time-diff`**: `u64`

入站，默认 `60000` ms（`0` 不限制）。

**`mldsa65-seed` / `mldsa65-verify`**: `string`

可选。32B 种子（禁同 `private-key`）/ 1952B 公钥。

**`ver-limit`**: `VerLimitObject`

可选，入站客户端版本号准入限制；不符则透明回落。

**`client-ver`**: `string`

出站，默认 `'26.3.27'`（代码字段名为 `client-ver`）。

**`enable-x25519mlkem768`**: `bool`

出站，默认 `true`。ClientHello 优先发送 `0x11ec`。

**`client-fingerprint`**: `string`

出站，默认 `chrome`（目前仅支持 Chrome 155 指纹）。

**`flow`**: `string`

出站默认 `xtls-rprx-vision-udp443`（去 `-udp443` 将拦截 UDP/443）；入站默认 `xtls-rprx-vision`。

**`xver`**: `u8`

入站，默认 `0`。取值 `0` | `1` | `2`，回落 `target` 的 PROXY protocol 版本。

**`fallbacks`**: `[FallbackObject]`

入站，默认 `[]`。按 SNI / ALPN / 路径分流的回落目标列表。

**`vision-seed`**: `VisionSeedObject`

可选。Vision 握手期长度与时序填充参数。

> 注意：`mldsa65-*`、`ver-limit`、`client-ver` 仅作用于普通 REALITY 握手，不作用于 `splice-secret` 认证的 ECH 拼接与原地升级。

### VerLimitObject

```yaml
ver-limit:
  enable: true
  min: '1.8.0'
  max: '26.3.27'
```

**`enable`**: `bool` — 默认 `true`。

**`min` / `max`**: `string` — `1..=3` 段十进制（`0..=255`）。

### FallbackObject

```yaml
fallbacks:
  - name: cover.example
    alpn: h2
    path: /
    dest: '127.0.0.1:8443'
    xver: 1
    rxcap: { after: 64 KiB, rate: 1 MiB/s, burst-rate: 2 MiB/s }
    txcap: { after: 64 KiB, rate: 16 Mbps, burst-rate: 32 Mbps }
```

**`name` / `alpn` / `path`**: `string` — 可选匹配条件（`path` 须以 `/` 开头）。

**`dest`**: `string` — 必填，`host:port` 或 unix 路径。

**`xver`**: `u8` — 默认 `0`（`0` | `1` | `2`）。

**`rxcap` / `txcap`**: `{ after, rate, burst-rate }` — 可选上行/下行限速。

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
  scheme: ['0=128-256', 'stop=2']
```

**`packets`**: `u8`（`0..=64`）；**`regular-min/max`、`long-min/max`**: `u16`（`0..=2048`）；**`delay-min/max-ms`、`interval-ms`**: `u16`（`0..=100`）；**`scheme`**: `[string]`（包序号 `0..=63`，尺寸 `<= 8192`）。

## tls

```yaml
transport:
  type: tls
  config:
    # 入站
    alpn: [h2, http/1.1]
    client-ca-file: ./certs/client-ca.pem
    certs:
      - cert-file: ./certs/fullchain.pem
        key-file: ./certs/key.pem
        server-names: [vless.example.org]
    # 出站使用：server-name / ca-file / ca / alpn / ech-config / client-cert(-file) / client-key(-file) / disable-cert-verify
```

**入站**：`certs` 必填（`cert-file`/`key-file` 或内联 `cert`/`key`，可选 `server-names`）、`alpn`、`client-ca(-file)`。

**出站**：`server-name`、`ca(-file)`（与 `disable-cert-verify` 互斥）、`alpn`、`client-cert/key(-file)`、`ech-config`。

## ws 与 wss

```yaml
transport:
  type: wss
  config:
    path: /wss
    headers: { Host: wss.example.org }
    max-early-data: 2048
    early-data-header-name: Sec-WebSocket-Protocol
    tls:
      alpn: [http/1.1]
      certs:
        - { cert-file: ./certs/fullchain.pem, key-file: ./certs/key.pem }
```

**`path`**: `string` — 默认 `/`。

**`headers`**: `map<string, string>` — 校验/附加 HTTP 头。

**`max-early-data`**: `u32` — 可选 `1..=65536`。

**`early-data-header-name`**: `string` — 默认 `Sec-WebSocket-Protocol`。

**`tls`**: `TlsObject` — 仅 `wss` 允许，入站必填。

## xhttp

```yaml
transport:
  type: xhttp
  config:
    host: xhttp.example.org
    path: /xhttp
    mode: auto
    xmux:
      max-concurrency: 16-32
      h-max-request-times: 600-900
    tls:
      server-name: xhttp.example.org
      alpn: [h2, http/1.1]
```

对齐 Xray `xhttpSettings`（kebab-case）。不支持 `alpn: [h3]`。

**`host` / `path`**: `string` — 校验/请求 Host 与路径前缀（默认 `/`）。

**`mode`**: `string` — 默认 `auto`；可选 `auto` | `packet-up` | `stream-up` | `stream-one`。

**`x-padding-bytes`**: `string` — 默认 `'100-1000'`。

**`uplink-http-method`**: `string` — 默认 `POST`。

**`sc-max-each-post-bytes`**: `usize` — 默认 `1000000`。

**`server-max-header-bytes`**: `usize` — 默认 `8192`。

**`xmux` / `h2-params`**: `object` — 连接复用与 HTTP/2 参数。

**`download-settings`**: `object` — 仅出站，上下行分离配置。

**`tls`**: `TlsObject` — 可选，省略为明文 HTTP/1.1 / h2c。

## `adtp-*` 与 `tcp`

```yaml
transport:
  type: tcp   # 或 adtp-udp / adtp-ftcp-mimic / adtp-ftcp-tun
```

`type: tcp` 留空 `config`（省略 `transport` 时等同此项）；`adtp-*` 参数见 [ADTP](/docs/protocols/adtp/)，出站禁设 `dialer-proxy`。
