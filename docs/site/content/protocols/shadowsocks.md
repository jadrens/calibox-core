---
title: Shadowsocks
sidebar_position: 4
---

# Shadowsocks

`calibox-ss` 实现 Shadowsocks（`ss`，SIP004）与 Shadowsocks-2022（`ss2022`，SIP022）。统一使用 `transport` 块配置插件与 ADTP 传输（不再支持旧顶层 `plugin`/`plugin-opts`）。

## 顶层字段

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `server` / `port` | `string` / `u16` | 必填（出站） | 代理地址与端口 |
| `cipher` | `string` | 必填 | 区分大小写，见下表 |
| `password` | `string` | 必填（或 `user`） | SS2022 为 Base64 密钥，服务端禁含 `:` |
| `enable-udp` | `bool` | `true` | UDP 与 UoT 开关 |
| `enable-tfo` | `bool` | `false` | Linux/Android TCP Fast Open |
| `udp-over-tcp` / `udp-over-tcp-version` | `bool`/`u8`/`obj` / `u8` | 关闭 / `2` | `adtp-*` + `enable-udp: true` 时自动启用 v2（显式 `false` 报错） |
| `transport` | `object` | `{ type: tcp }` | 见下方传输表 |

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

- 弱 CPU（无 AES-NI / ARMv8-Crypto）推荐 `2022-blake3-chacha8-lite`。
- SS2022 要求双端 UTC 时钟偏差 `< 30s`（防重放）。

## `transport.type`

| `transport.type` | 参数与说明 | 限制 |
| --- | --- | --- |
| `tcp`（默认） | 省略 `config` | `enable-udp: true` 时绑原生 UDP |
| `tcp-plug-obfs` | `mode`（`http`/`tls`）、`host`、`uri`（内置 `simple-obfs`） | 支持 `interface-name` |
| `ws-plug-v2ray` | `mode: websocket`、`host`、`path`、`tls`、`headers`、`skip-cert-verify`（服务端需 `certificate`/`private-key`） | 支持 `interface-name` |
| `tcp-plug-sip003` | `plugin`、`opts`（外部子进程） | 禁 `interface-name`/`bind-address`/`dialer-proxy` |
| `adtp-udp` / `adtp-ftcp-mimic` / `adtp-ftcp-tun` | 见 [ADTP](/docs/protocols/adtp/) | 禁 `dialer-proxy`；强制 UoT v2 |

## 默认限制

入站最大并发 TCP `1024`、UDP 会话 `512`（每会话排队 `8` 包）、单包上限 `65507B`、建连/握手超时 `10s`、空闲回收 TCP `600s` / UDP `120s`。

## 示例（标准 SIP022 + UoT v2）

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
```
