---
title: Shadowsocks
sidebar_position: 4
---

# Shadowsocks

```yaml
# 服务端
inbounds:
  - name: ss2022-in
    type: ss2022
    listen: '0.0.0.0:8388'
    cipher: 2022-blake3-aes-128-gcm
    password: '<16-byte-base64-key>'
    enable-udp: true
    enable-tfo: true
    transport:
      type: tcp

# 客户端
outbounds:
  - name: edge-ss2022
    type: ss2022
    server: edge.example.org
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: '<16-byte-base64-key>'
    enable-udp: true
    enable-tfo: true
    udp-over-tcp: 2
    transport:
      type: tcp
```

`calibox-ss` 实现 Shadowsocks（`ss`，SIP004）与 Shadowsocks-2022（`ss2022`，SIP022），统一通过 `transport` 块配置插件与 ADTP 传输（移除旧顶层 `plugin`/`plugin-opts`）。

**`server` / `port`**: `string` / `u16`

出站必填。代理服务器地址与端口。

**`cipher`**: `string`

必填，区分大小写。见下方加密套件表。

**`password`**: `string`

必填（或改用全局 `user`）。SS2022 为 Base64 密钥，服务端禁含 `:`。

**`enable-udp`**: `bool`

默认 `true`。UDP 与 UoT 开关。

**`enable-tfo`**: `bool`

默认 `false`。Linux / Android TCP Fast Open。

**`udp-over-tcp`**: `bool` | `u8` | `object`

出站可选，默认关闭。支持 `true`/`false`、`1`/`2` 或 `{ enabled, version }`。`adtp-*` 且 `enable-udp: true` 时强制启用 v2（显式 `false` 报错）。

**`udp-over-tcp-version`**: `u8`

出站可选，默认 `2`（`1` | `2`）。

**`transport`**: `TransportObject`

可选，省略等同 `{ type: tcp }`。

## TransportObject

```yaml
# 变体 1：simple-obfs
transport:
  type: tcp-plug-obfs
  config:
    mode: http
    host: cover.example.org
    uri: /

# 变体 2：v2ray-plugin WebSocket / WSS
transport:
  type: ws-plug-v2ray
  config:
    mode: websocket
    host: ws.example.org
    path: /ws
    tls: true
    certificate: ./certs/site.pem   # 入站 tls: true
    private-key: ./certs/site.key   # 入站 tls: true

# 变体 3：外部 SIP003 插件
transport:
  type: tcp-plug-sip003
  config:
    plugin: /usr/local/bin/custom-sip003
    opts: 'server;mode=custom'

# 变体 4：ADTP（详见 /docs/protocols/adtp/）
transport:
  type: adtp-ftcp-mimic
  config:
    cipher: none
    mode: fec
```

**`type`**: `string`

默认 `tcp`。可选：`tcp` | `tcp-plug-obfs` | `ws-plug-v2ray` | `tcp-plug-sip003` | `adtp-udp` | `adtp-ftcp-mimic` | `adtp-ftcp-tun`。

- `tcp-plug-sip003` 禁配 `interface-name`、`bind-address` 与 `dialer-proxy`。
- `adtp-*` 禁配 `dialer-proxy`，参数见 [ADTP](/docs/protocols/adtp/)。

## 加密套件

| `type` | `cipher` | 密钥 | 互通性 |
| --- | --- | --- | --- |
| `ss` | `aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305` | 口令 | 标准 SIP004 |
| `ss2022` | `2022-blake3-aes-128-gcm` | 16B Base64 | 标准 SIP022 |
| `ss2022` | `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305` | 32B Base64 | 标准 SIP022 |
| `ss` | `none` / `plain` / `chacha8-lite` / `chacha8-ietf-poly1305` / `chacha12-ietf-poly1305` | 口令（`none`/`plain` 可空） | 仅 Calibox |
| `ss2022` | `2022-blake3-none` / `2022-blake3-chacha8-lite` / `2022-blake3-chacha8-poly1305` / `2022-blake3-chacha12-poly1305` | 16B/32B Base64 | 仅 Calibox |

```sh
openssl rand -base64 16
openssl rand -base64 32
```

弱 CPU（无 AES-NI / ARMv8-Crypto）推荐 `2022-blake3-chacha8-lite`。SS2022 要求双端 UTC 时钟偏差 `< 30s`。

默认运行限制：入站最大并发 TCP `1024`、UDP 会话 `512`（每会话排队 `8` 包）、单包上限 `65507B`、建连/握手超时 `10s`、空闲回收 TCP `600s` / UDP `120s`。
