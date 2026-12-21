---
title: VLESS / DirTLS
sidebar_position: 2
---

# VLESS / DirTLS

VLESS（`calibox-dirtls`、`calibox-reality`）统一通过 `transport.type` 选择传输模式，对应参数收口于 `transport.config`（`deny_unknown_fields`）。

## 节点顶层字段

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `listen` / `server` / `port` | `SocketAddr` / `string` / `u16` | 必填 | 入站监听 / 出站目标（直拨域名走 `dns.proxy-ns`） |
| `users` | `array` | 必填（入站） | `{ uuid, transconf-override? }` 或引用全局 `user` |
| `users[].transconf-override` | `object` | — | 仅 `dirtls-reality-vision` / `reality-vision`，覆盖 `flow` 与 `vision-seed` |
| `uuid` | `string` | 必填（出站） | 标准 UUID |
| `enable-udp` | `bool` | `true` | 开关 XUDP / UDP 转发 |
| `enable-tfo` | `bool` | `false` | Linux/Android TCP Fast Open |
| `encryption` / `decryption` | `string` | `none` | VLESS PQ 加密：`mlkem768x25519plus.<native\|xorpub\|random>.<...>`; 启用后绕过 DirTLS 拼接与 `splice(2)` |
| `xudp-reuse-mode` | `string` | `source` | `source` / `multi-session`（仅出站） |
| `xudp-max-sessions` | `usize` | `16` | `1..=65535`，仅 `multi-session` 允许设置 |

## `transport.type` 变体

省略 `transport` 时默认 `type: tcp`。

| `transport.type` | 说明 | 允许 `flow` / `vision-seed` |
| --- | --- | :---: |
| `dirtls-reality-vision` | REALITY + DirTLS 原连接拼接/升级 + Vision + `splice(2)`（必填 `splice-secret`） | 是 |
| `reality-vision` | 标准 Xray REALITY + Vision（禁填 `splice-secret`） | 是 |
| `tls` | 标准 TLS 1.2/1.3（多 SNI、mTLS、出站 ECH） | 否 |
| `ws` / `wss` | WebSocket / WebSocket over TLS（支持 Early Data） | 否 |
| `xhttp` | Xray XHTTP（`splithttp`，kebab-case） | 否 |
| `adtp-udp` / `adtp-ftcp-mimic` / `adtp-ftcp-tun` | ADTP 载体，参数见 [ADTP](/docs/protocols/adtp/)；禁设 `dialer-proxy` | 否 |
| `tcp` | 裸 TCP（`transport.config` 留空） | 否 |

## `dirtls-reality-vision` / `reality-vision`

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `server-name` / `server-names` | `string` / `string[]` | 必填（出站 `server-name`） | 入站二者互斥 |
| `target` | `string` | 必填（入站） | 回落与 TLS 1.3 证书模板目标 |
| `private-key` / `public-key` | `string` | 必填 | X25519 Base64URL 密钥 |
| `splice-secret` | `string` | 必填（DirTLS） | 仅 `dirtls-reality-vision` |
| `short-id` / `short-ids` | `string` / `string[]` | `""` / `[""]` | 偶数位 Hex，`0..=16` 字符；入站互斥 |
| `max-time-diff` | `u64` | `60000` | 入站时间戳偏差 ms（`0` 不限） |
| `mldsa65-seed` / `mldsa65-verify` | `string` | — | 32B 种子（禁同 `private-key`）/ 1952B 公钥 |
| `ver-limit` | `{ enable?, min?, max? }` | — | 入站版本号准入限制（不符则透明回落） |
| `client-ver` | `string` | `26.3.27` | 出站上报版本号（代码字段名为 `client-ver`） |
| `enable-x25519mlkem768` | `bool` | `true` | ClientHello 优先发送 `0x11ec` |
| `client-fingerprint` | `string` | `chrome` | 仅支持 `chrome`（Chrome 155 指纹） |
| `flow` | `string` | 出站 `xtls-rprx-vision-udp443` / 入站 `xtls-rprx-vision` | 出站去 `-udp443` 将拦截 UDP/443 |
| `vision-seed` | `object` | 默认 | `{ packets, regular-min/max, long-min/max, delay-min/max-ms, interval-ms, scheme }` |
| `xver` | `u8` | `0` | `0`/`1`/`2`，回落 `target` 的 PROXY protocol |
| `fallbacks` | `array` | `[]` | `{ name?, alpn?, path?, dest, xver?, rxcap?, txcap? }` |

注：`mldsa65-*`、`ver-limit`、`client-ver` 仅作用于普通 REALITY 握手（不作用于 `splice-secret` 认证的 ECH 拼接/原地升级）。服务端调低 `ver-limit.max` 时，出站需显式设置 `client-ver`。

## `tls` / `ws` / `wss` / `xhttp`

- **`tls`**：入站 `certs`（必填，`cert-file`/`key-file` 或内联 `cert`/`key`，可选 `server-names`）、`alpn`、`client-ca(-file)`；出站 `server-name`、`ca(-file)`、`disable-cert-verify`、`alpn`、`client-cert/key(-file)`、`ech-config`。
- **`ws` / `wss`**：`path`（默认 `/`）、`headers`、`max-early-data`（`1..=65536`）、`early-data-header-name`（默认 `Sec-WebSocket-Protocol`）；`wss` 额外含 `tls`。
- **`xhttp`**：对齐 Xray `xhttpSettings`（kebab-case），常用字段：`host`、`path`（`/`）、`mode`（`auto`/`packet-up`/`stream-up`/`stream-one`）、`x-padding-bytes`（`100-1000`）、`uplink-http-method`（`POST`）、`sc-max-each-post-bytes`（`1000000`）、`server-max-header-bytes`（`8192`）、`xmux`、`h2-params`、`download-settings`（仅出站）、`tls`（不支持 `alpn: [h3]`）。

## 示例（`dirtls-reality-vision`）

```yaml
# 服务端
inbounds:
  - name: vless-dirtls-in
    type: vless
    listen: '0.0.0.0:443'
    enable-tfo: true
    enable-udp: true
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
        ver-limit: { enable: true, min: '1.8.0', max: '26.3.27' }

# 客户端
outbounds:
  - name: edge-dirtls
    type: vless
    server: edge.example.org
    port: 443
    uuid: '<vless-uuid>'
    enable-tfo: true
    enable-udp: true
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
