---
title: Shadowsocks 与 SS2022
sidebar_position: 5
---

`calibox-ss` 提供进程内 Shadowsocks（`ss`，SIP004）与 Shadowsocks-2022（`ss2022`，SIP022）入站与出站实现。彻底移除旧版顶层 `plugin` / `plugin-opts` 字段，统一使用 `transport` 块配置传输封装与插件。

## 顶层参数表

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `server` | `string` | 必填 | 域名或无方括号 IP | 出站 | 代理服务器地址 |
| `port` | `u16` | 必填 | `1..=65535` | 出站 | 代理端口 |
| `cipher` | `string` | 必填 | 区分大小写，见下表 | 双端 | 加密套件 |
| `password` | `string` | 必填 | 见下表（也可改用全局 `user`） | 双端 | 口令或 Base64 密钥；SS2022 服务端禁止含 `:` |
| `enable-udp` | `bool` | `true` | `true` / `false` | 双端 | 关闭后入站仅绑 TCP，出站拒绝 UDP |
| `enable-tfo` | `bool` | `false` | `true` / `false` | 双端 | Linux/Android 设 `TCP_FASTOPEN`（backlog 128）/ `TCP_FASTOPEN_CONNECT` |
| `udp-over-tcp` | `bool` / `u8` / `object` | 关闭 | `true`/`false`、`1`/`2` 或 `{ enabled, version? }` | 出站 | SagerNet UoT 封装；`adtp-*` + `enable-udp: true` 时默认开启 v2 |
| `udp-over-tcp-version` | `u8` | `2` | `1` / `2` | 出站 | 与 `udp-over-tcp: true` 配合指定版本 |
| `transport` | `object` | `{ type: tcp }` | 见下表 | 双端 | 传输封装与插件（严格拒绝未知字段） |

## 加密套件表（标准与 Calibox 专有扩展）

### 标准 SIP004 / SIP022 套件

| `type` | `cipher` | `password` 要求 | 互通性 |
| :--- | :--- | :--- | :--- |
| `ss` | `aes-128-gcm` | 非空口令 | 标准 SIP004 |
| `ss` | `aes-256-gcm` | 非空口令 | 标准 SIP004 |
| `ss` | `chacha20-ietf-poly1305` | 非空口令 | 标准 SIP004 |
| `ss2022` | `2022-blake3-aes-128-gcm` | 16B 随机密钥标准 Base64 | 标准 SIP022 |
| `ss2022` | `2022-blake3-aes-256-gcm` | 32B 随机密钥标准 Base64 | 标准 SIP022 |
| `ss2022` | `2022-blake3-chacha20-poly1305` | 32B 随机密钥标准 Base64 | 标准 SIP022 |

### 非标准低 CPU 软件加速套件（仅 Calibox 互通）

以下扩展专为**无 AES-NI / ARMv8-Crypto / AVX2 硬件加速**的单核云主机、软路由及嵌入式设备设计（实现见 `crates/ss/src/custom_cipher.rs`）。**不向后兼容任何第三方 Shadowsocks / Shadowsocks-2022 实现**，中转与落地两端必须均运行 Calibox：

| `type` | `cipher` | `password` 要求 | 帧与加密机制 | 典型场景 |
| :--- | :--- | :--- | :--- | :--- |
| `ss` | `none` / `plain` | 任意或空字符串 | 零加密裸地址帧直通 | 配合 `transport.type: adtp-*` 的 PSK 或传输层 `cipher` |
| `ss` | `chacha8-lite` | 非空口令 | 单连续 ChaCha8 密钥流 + 64-bit SipHash-1-3 帧 MAC（每块仅 10B 开销，上限 `16383B`） | 无硬件 AES/AVX2 弱 CPU 极致低开销加密 |
| `ss` | `chacha8-ietf-poly1305` | 非空口令 | SIP004 分帧 + 8 轮 ChaCha8 + 64-bit `u128` Poly1305 | 无硬件 AES 弱 CPU 平衡之选 |
| `ss` | `chacha12-ietf-poly1305` | 非空口令 | SIP004 分帧 + 12 轮 ChaCha12 + Poly1305 | 比 8 轮安全余量更高 |
| `ss2022` | `2022-blake3-none` | 16B 或 32B 标准 Base64 | 完整 SIP022 ChaCha8-Poly1305 头部加密 + `±30s` 防重放 + 数据面零加密直通（`65535B` 分块） | 受信任内网/专线中转到落地 |
| `ss2022` | `2022-blake3-chacha8-lite` | 16B 或 32B 标准 Base64 | 完整 SIP022 加密防重放头 + 连续 ChaCha8 密钥流 + SipHash-1-3 MAC（`16383B` 分块） | 无 AES-NI 弱 CPU 全载荷加密首选（推荐搭 `adtp-ftcp-mimic`） |
| `ss2022` | `2022-blake3-chacha8-poly1305` | 16B 或 32B 标准 Base64 | SIP022 分帧：TCP 用 ChaCha8-IETF-Poly1305，UDP 用 XChaCha8-Poly1305 | 无硬件 AES 的 AEAD 加速方案 |
| `ss2022` | `2022-blake3-chacha12-poly1305` | 16B 或 32B 标准 Base64 | SIP022 分帧：TCP 用 ChaCha12-IETF-Poly1305，UDP 用 XChaCha12-Poly1305 | 12 轮 AEAD 加速方案 |

生成 16B / 32B SS2022 密钥：

```sh
openssl rand -base64 16
openssl rand -base64 32
```

## `transport.type` 传输与插件表

| `transport.type` | 实现位置 | `transport.config` 主要字段 | 互斥与限制 |
| :--- | :--- | :--- | :--- |
| `tcp`（默认） | 进程内原生 TCP/UDP | 空对象或省略 | `enable-udp: true` 时入站同端口绑原生 UDP |
| `tcp-plug-obfs` | 进程内 `simple-obfs` | `mode`/`obfs`（`http` 默认 / `tls`）、`host`/`obfs-host`、`uri`/`obfs-uri`（默认 `/`）；支持对象或 SIP003 分号串 | 支持 `interface-name` |
| `ws-plug-v2ray` | 进程内 `v2ray-plugin` | `mode: websocket`、`host`、`path`（默认 `/`）、`tls`（默认 `false`）、`headers`、`skip-cert-verify`；服务端 `tls: true` 需 `certificate`、`private-key` | 支持 `interface-name` |
| `tcp-plug-sip003` | 外部独立子进程 SIP003 | `plugin`（必填可执行程序名/路径）、`opts`（可选字符串或对象） | 禁配 `interface-name`、`bind-address`、`dialer-proxy` |
| `adtp-udp` | 进程内 ADTP UDP | 完整 ADTP 字段，见 [ADTP](/docs/protocols/adtp) | 禁配 `dialer-proxy`；入站不绑原生 SS UDP |
| `adtp-ftcp-mimic` | 进程内 ADTP eBPF Fake-TCP | 同上 + `ebpf-iface`、`ebpf-object` | 同上；需 `CAP_BPF + CAP_NET_ADMIN` |
| `adtp-ftcp-tun` | 进程内 ADTP TUN Fake-TCP | 同上 + `tun-name`、`tun-ip` | 同上；需 `CAP_NET_ADMIN` |

## UDP-over-TCP（UoT v1 / v2）

- 入站开启 `enable-udp: true` 时**自动识别** UoT v1（魔术地址 `sp.udp-over-tcp.arpa:0`）与 v2（`sp.v2.udp-over-tcp.arpa:0`），无需额外配置。
- 出站三种等价写法（`version` 默认 `2`）：
  ```yaml
  udp-over-tcp: true
  udp-over-tcp-version: 2
  # 或 udp-over-tcp: 2
  # 或 udp-over-tcp: { enabled: true, version: 2 }
  ```
- 使用 `adtp-*` 传输且 `enable-udp: true` 时，出站自动启用 UoT v2 经 ADTP 流转发 UDP；显式设置 `udp-over-tcp: false` 或 `{ enabled: false }` 会报错拒绝。

## 运行期限制与默认常量

| 限制项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| 入站最大并发 TCP 连接 | `1024` | 超出暂缓接收 |
| 入站最大并发 UDP 转发会话 | `512` | 每会话最多排队 `8` 包，满时丢新包 |
| 密文 UDP 数据报上限 | `65507` 字节 | 单包最大长度 |
| 握手 / 建连 / UDP 发送 / 单次交换超时 | `10` 秒 | 固定常量 |
| TCP / UDP 空闲回收时间 | `600` 秒 / `120` 秒 | 双向空闲后释放 |
| SS2022 防重放 | `±30` 秒 + 每会话 128 包号滑窗 | 容许乱序、丢弃重复包 |

## 双端配置配方

### 配方 A：标准 SIP022 + UoT v2（与第三方客户端互通）

```yaml
# === 服务端 ===
inbounds:
  - name: ss2022-std-in
    type: ss2022
    listen: '0.0.0.0:8388'
    cipher: 2022-blake3-aes-128-gcm
    password: '<16-byte-base64-key>'
    enable-udp: true
    enable-tfo: true

# === 客户端 ===
outbounds:
  - name: edge-ss2022-std
    type: ss2022
    server: edge.example.org
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: '<16-byte-base64-key>'
    enable-udp: true
    enable-tfo: true
    udp-over-tcp: true
    udp-over-tcp-version: 2
```

### 配方 B：内置 `ws-plug-v2ray` WSS 插件

```yaml
# === 服务端 ===
inbounds:
  - name: ss-ws-in
    type: ss
    listen: '0.0.0.0:443'
    cipher: aes-128-gcm
    password: '<password>'
    transport:
      type: ws-plug-v2ray
      config:
        mode: websocket
        host: ws.example.org
        path: /ws
        tls: true
        certificate: ./certs/fullchain.pem
        private-key: ./certs/key.pem

# === 客户端 ===
outbounds:
  - name: edge-ss-ws
    type: ss
    server: edge.example.org
    port: 443
    cipher: aes-128-gcm
    password: '<password>'
    udp-over-tcp: 2
    transport:
      type: ws-plug-v2ray
      config:
        mode: websocket
        host: ws.example.org
        path: /ws
        tls: true
```

## 与标准实现互通边界及排查清单

- **标准互通**：`ss` 的 `aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305` 与 `ss2022` 的 `2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305` 已通过 `shadowsocks-rust` 1.24.0 互通验证。
- **专有不可互通**：所有 `chacha8-*`、`chacha12-*`、`2022-blake3-none` 仅限双端均为 Calibox 时使用。
- **时钟同步**：SS2022 要求双端 UTC 时钟偏差 `< 30` 秒，否则握手直接被拒。
- **常见报错**：
  - `SS2022 requires a single base64 key`：入站暂不支持多用户 `psk:ukey` 身份密钥拼接语法。
  - `invalid Shadowsocks key encoding or length`：检查 `aes-128-gcm` 是否为 16B、`aes-256-gcm`/`chacha20` 是否为 32B 标准 Base64。
  - `Shadowsocks over ADTP requires udp-over-tcp when enable-udp is true`：删去 `udp-over-tcp: false` 或设为 `enable-udp: false`。
  - `external SIP003 plugin does not support interface-name or bind-address`：改用内置 `tcp-plug-obfs` / `ws-plug-v2ray` 或移除网卡/源 IP 绑定。
