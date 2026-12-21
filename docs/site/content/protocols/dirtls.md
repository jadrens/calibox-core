---
title: VLESS 与 DirTLS / REALITY / XHTTP
sidebar_position: 3
---

VLESS（`calibox-dirtls` 与 `calibox-reality`）统一通过 `transport.type` 选择传输与安全模式，对应参数收口于 `transport.config`。禁止在节点顶层或用户顶层散落 `flow`、`vision-seed`、`tls`、`security` 或跨模式字段（严格 `deny_unknown_fields`）。

## 节点顶层公共字段

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `listen` | `SocketAddr` | 必填 | `IP:port` | 入站 | 监听地址（`adtp-udp` 为 UDP，其余按载体） |
| `server` | `string` | 必填 | 域名或 IP | 出站 | 直拨域名经 `dns.proxy-ns` 解析 |
| `port` | `u16` | 必填 | `1..=65535` | 出站 | 远端端口 |
| `users` | `array` | 必填 | 非空；`uuid` 不可重复 | 入站 | 每项 `{ uuid, transconf-override? }` 或引用全局 `user` |
| `users[].transconf-override` | `object` | 省略 | 仅 `dirtls-reality-vision` / `reality-vision` | 入站 | 整体覆盖该用户的 `flow`（`xtls-rprx-vision`）与 `vision-seed` |
| `uuid` | `string` | 必填 | 标准 UUID | 出站 | 用户身份标识 |
| `enable-udp` | `bool` | `true` | `true` / `false` | 双端 | 关闭后拒绝 XUDP / UDP 转发 |
| `enable-tfo` | `bool` | `false` | 仅 Linux / Android | 双端 | 监听设 `TCP_FASTOPEN`，拨号设 `TCP_FASTOPEN_CONNECT` |
| `encryption` | `string` | `none` | `none` 或 `mlkem768x25519plus...` | 出站 | VLESS PQ 内层加密（适用于全部传输模式） |
| `decryption` | `string` | `none` | `none` 或 `mlkem768x25519plus...` | 入站 | VLESS PQ 内层解密（适用于全部传输模式） |
| `xudp-reuse-mode` | `string` | `source` | `source` / `multi-session` | 出站 | XUDP 隧道复用策略 |
| `xudp-max-sessions` | `usize` | `16` | `1..=65535`；仅 `multi-session` | 出站 | 单条 Mux 隧道最大并发会话数；`source` 下禁止设置 |

## `transport.type` 全变体表

省略 `transport` 时默认 `type: tcp`。

| `transport.type` | 说明 | 允许 `flow` / `vision-seed` | 说明与互斥规则 |
| :--- | :--- | :---: | :--- |
| `dirtls-reality-vision` | REALITY + DirTLS 原连接拼接/升级 + Vision + 两阶段 `splice(2)` | 是 | 必填 `splice-secret`、`private-key`（入站）/ `public-key`（出站） |
| `reality-vision` | 标准 Xray REALITY + Vision | 是 | 禁止填写 `splice-secret` |
| `tls` | 标准 TLS 1.2/1.3（支持多证书 SNI、mTLS、出站 ECH） | 否 | 入站 `transport.config` 必填；出站可省略 |
| `ws` | 明文 WebSocket | 否 | 支持 `max-early-data` 0-RTT |
| `wss` | WebSocket over TLS | 否 | 在 `ws` 字段基础上增加 `transport.config.tls` |
| `xhttp` | Xray XHTTP（`splithttp`） | 否 | 与 Xray `xhttpSettings` 对齐（kebab-case） |
| `adtp-udp` | ADTP 标准 UDP 封装 | 否 | 参数见 [ADTP](/docs/protocols/adtp)；出站禁设 `dialer-proxy` |
| `adtp-ftcp-mimic` | ADTP 内置 eBPF Fake-TCP | 否 | 同上，需 `CAP_BPF + CAP_NET_ADMIN` |
| `adtp-ftcp-tun` | ADTP 内置 TUN + `nf_tables` Fake-TCP | 否 | 同上，需 `CAP_NET_ADMIN` |
| `tcp` | 裸 TCP（默认） | 否 | `transport.config` 须省略或为空；常配 VLESS PQ `encryption` |

## `dirtls-reality-vision` 与 `reality-vision`

### `transport.config` 参数表

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `server-name` | `string` | 必填（出站） | 域名；入站与 `server-names` 互斥 | 双端 | 小写规范化、忽略末尾根点 |
| `server-names` | `array<string>` | 省略 | 非空；与 `server-name` 互斥 | 入站 | 多伪装域名集合；证书与回落使用实际命中域名 |
| `target` | `string` | 必填 | `host:port`、本地端口或 Unix 路径 | 入站 | 回落与 TLS 1.3 证书模板借用目标 |
| `private-key` | `string` | 必填 | X25519 私钥（Base64URL） | 入站 | REALITY 服务端私钥 |
| `public-key` | `string` | 必填 | X25519 公钥（Base64URL） | 出站 | REALITY 服务端公钥 |
| `splice-secret` | `string` | 必填（DirTLS） | 非空共享密钥；仅 `dirtls-reality-vision` | 双端 | 派生 DirTLS 拼接与 UpgradeTag 认证密钥 |
| `short-id` | `string` | `""` | 偶数位 Hex，`0..=16` 字符；入站与 `short-ids` 互斥 | 双端 | REALITY 短标识 |
| `short-ids` | `array<string>` | `[""]` | 非空；每项规则同 `short-id` | 入站 | 允许的 short-id 列表 |
| `max-time-diff` | `u64` | `60000` | 毫秒；`0` 表示不限制 | 入站 | 客户端时间戳最大偏差（秒级精度） |
| `mldsa65-seed` | `string` | 省略 | 32B Base64URL 种子；须不同于 `private-key` | 入站 | 签发叶证书 `Extensions[0]`（OID `0.0`）ML-DSA-65 扩展 |
| `mldsa65-verify` | `string` | 省略 | 1952B Base64URL 公钥 | 出站 | 校验服务端 ML-DSA-65 证书扩展 |
| `ver-limit` | `object` | 省略 | `{ enable?: true, min?, max? }` | 入站 | 1–3 段十进制（`0..=255`）且 `min <= max`；不符则透明回落 |
| `client-ver` | `string` | `26.3.27` | 1–3 段十进制（`0..=255`） | 出站 | 上报的 REALITY 客户端版本号（代码字段名为 `client-ver`，非 `client-version`） |
| `enable-x25519mlkem768` | `bool` | `true` | `true` / `false` | 出站 | ClientHello 先发 `0x11ec`（X25519MLKEM768）再发 `0x001d`（X25519） |
| `client-fingerprint` | `string` | `chrome` | 仅支持 `chrome`（Chrome 155） | 出站 | 回落新建 REALITY ClientHello 时模拟的浏览器指纹 |
| `flow` | `string` | 出站 `xtls-rprx-vision-udp443` / 入站 `xtls-rprx-vision` | 出站可选含 `-udp443`；入站仅 `xtls-rprx-vision` | 双端 | 显式设为 `xtls-rprx-vision` 会拒绝出站 UDP/443 |
| `vision-seed` | `object` | 标准默认 | 见下文 | 双端 | Vision 握手期长度与时序填充参数 |
| `xver` | `u8` | `0` | `0` / `1` / `2` | 入站 | 对 `target` 回落与借证书探测发送 PROXY protocol v1/v2 |
| `fallbacks` | `array` | `[]` | 见下文 | 入站 | 自定义回落分流与令牌桶限速 |

### `ver-limit` / `client-ver` / `mldsa65-*` 作用边界

- `mldsa65-seed`、`mldsa65-verify`、`ver-limit` 与 `client-ver` **仅作用于普通 REALITY 握手**（含升级失败后重拨，以及启用 PQ `encryption`/`decryption` 的连接）。
- ECH 拼接与原地升级由 `splice-secret` 认证，不携带 REALITY 版本号，也不签发或校验 ML-DSA-65 扩展。
- `crates/reality/src/reality_client_connection.rs` 中默认 `DEFAULT_CLIENT_VERSION` 为 `26.3.27`；若服务端将 `ver-limit.max` 设低，需在出站显式配置 `client-ver`（例如 `'1.8.0'`）。
- **Chrome 155 指纹**：`Fingerprint::parse` 仅接受 `chrome`（对齐 uTLS `HelloChrome_155`，含 GREASE、17 个随机排列扩展、ML-DSA 签名算法、`trust_anchors` `0xca34`、ALPS `0x44cd`、GREASE ECH `0xfe0d` 与 RFC 8446 D.4 假 CCS）。仅作用于回落新建的 REALITY ClientHello；拼接和原地升级直接使用应用自身的 ClientHello。

### `fallbacks` 与限速参数

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `fallbacks[].name` | `string` | 省略 | 域名（小写匹配） | 匹配 SNI |
| `fallbacks[].alpn` | `string` | 省略 | 如 `h2`、`http/1.1` | 匹配 ALPN |
| `fallbacks[].path` | `string` | 省略 | 须以 `/` 开头 | 匹配明文首包路径前缀 |
| `fallbacks[].dest` | `string` | 必填 | `host:port`、本地端口或 Unix 路径 | 回落转发目标 |
| `fallbacks[].xver` | `u8` | `0` | `0` / `1` / `2` | 该回落项的 PROXY protocol 版本 |
| `fallbacks[].rxcap` | `object` | 省略 | `{ after, rate, burst-rate }` | 上行（客户端发出）限速 |
| `fallbacks[].txcap` | `object` | 省略 | `{ after, rate, burst-rate }` | 下行（服务端发出）限速 |

限速单位支持纯整数（字节或字节/秒）或可读字符串：`after` 支持 `B`/`KB`/`KiB`/`MB`/`MiB`/`GB`/`GiB`/`TB`/`TiB`；`rate` 与 `burst-rate` 支持 `bps`/`kbps`/`Mbps`/`Gbps`/`Tbps`/`kibps`/`mibps`/`gibps`/`tibps` 或上述字节单位（可带 `/s` 或 `/sec`）。

### `vision-seed` 参数

| 字段 | 类型 | 约束 | 说明 |
| :--- | :--- | :--- | :--- |
| `packets` | `u8` | `0..=64` | 填充处理的初始数据包数 |
| `regular-min` / `regular-max` | `u16` | `0..=2048` 且 `min <= max` | 常规包随机填充字节区间 |
| `long-min` / `long-max` | `u16` | `0..=2048` 且 `min <= max` | 长包随机填充字节区间 |
| `delay-min-ms` / `delay-max-ms` | `u16` | `0..=100` 且 `min <= max` | 随机延迟区间（ms） |
| `interval-ms` | `u16` | `0..=100` | 分片发送间隔（ms） |
| `scheme` | `array<string>` | 索引 `0..=63`，尺寸 `<= 8192` | 如 `['0=128-256', '1=256', 'stop=2']` |

### UpgradeTag 原连接升级与两阶段 `splice(2)`

- 明文端口（21/22/23/25/80/110/143/587/3306/5432/6379/11211/27017）和已识别的服务端先发目标直接走 REALITY/Vision。其余连接最多等 350 ms 收集首部。
- 源站返回 TLS 1.3 `ServerHello`：直接拼接透传。
- 源站返回 TLS 1.2 `ServerHello` 或 `HelloRetryRequest` 且双方支持 UpgradeTag：复用已有客户端与源站两条 TCP 连接，服务端返回含标签的合成 `ServerHello` 原地升级为 REALITY TLS 1.3（不关闭原连接、不拨打 REALITY `target`）。升级失败时客户端重拨 REALITY 并重发保留首部。
- **Linux `splice(2)`**：
  - 服务端：命中无配额裸 TCP `DIRECT` 时，TLS 1.3 拼接支持双向 `splice(2)`；Vision 支持下行 `splice(2)`。
  - 客户端：来自内核 TCP 入站（`tproxy`、TUN `auto-redirect`、`socks5`/`mixed`）且无配额、无 `dialer-proxy` 时，下行立即切 `splice(2)`，上行经 `guard::Tracker` 判定健康后切入 `splice(2)`。

## VLESS 后量子加密（`encryption` / `decryption`）

与 Xray v26 格式对齐，支持全部 `transport.type`：

- 出站 `encryption`：`mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>[.<padding>...].<公钥...>`（Base64 RawURL 编码的 32B X25519 公钥或 1184B ML-KEM-768 封装密钥，支持多密钥级联）。
- 入站 `decryption`：`mlkem768x25519plus.<native|xorpub|random>.<Ns|from-tos>[.<padding>...].<私钥...>`（Base64 RawURL 编码的 32B X25519 私钥或 64B FIPS 203 ML-KEM-768 seed）。
- 启用后自动绕过 DirTLS 原始拼接与内核 `splice(2)`，在传输层之上完成 PQ 握手；Vision 内层 TLS 1.3 仍发 `CommandPaddingDirect (0x02)`，但仅穿透 `EncryptedStream` 的 AEAD 记录封装。

## 标准 `tls`、`ws`、`wss` 与 `xhttp`

### `tls` 参数（亦复用于 `wss.tls`、`xhttp.tls`）

- **入站**：`certs`（必填非空，每项 `cert-file`/`key-file` 或内联 `cert`/`key`，可选 `server-names`；匹配优先级：精确 > 单层通配符 > 首项回退）、`alpn`（可选非空）、`client-ca-file` / `client-ca`（互斥，开启 mTLS）。
- **出站**：`server-name`、`ca-file` / `ca`（互斥）、`disable-cert-verify`（与 `ca*` 互斥）、`alpn`、`client-cert-file` / `client-cert` 与 `client-key-file` / `client-key`（成对提供）、`ech-config`（Base64 RFC 9460 `ECHConfigList`）。

### `ws` / `wss` 参数

| 字段 | 默认值 | 约束 | 说明 |
| :--- | :--- | :--- | :--- |
| `path` | `/` | 须以 `/` 开头 | 忽略 `?query` 校验匹配 |
| `headers` | 空 | 合法 HTTP 头名/值 | `max-early-data > 0` 时禁与早数据头名重复 |
| `max-early-data` | 0（关闭） | `1..=65536` | WebSocket 0-RTT Early Data 上限 |
| `early-data-header-name` | `Sec-WebSocket-Protocol` | 非空合法头名 | 承载 Early Data 的请求头 |
| `tls` | 必填（入站 `wss`） | 同上 `tls` | 仅 `wss` 允许 |

### `xhttp` 参数（`transport.config`）

与 Xray `xhttpSettings` 字段一一对应（camelCase 改为 kebab-case）：

| 字段 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `host` / `path` | 空 / `/` | Host 与路径前缀；入站不匹配返回 404 |
| `mode` | `auto` | `auto` / `packet-up` / `stream-up` / `stream-one`；出站 `auto` 等同 `packet-up`，入站 `auto` 接受全部 |
| `headers` | 空 | 附加 HTTP 头 |
| `x-padding-bytes` | `100-1000` | 填充长度范围（整数、`"a-b"` 或 `{from, to}`） |
| `x-padding-obfs-mode` / `x-padding-key` / `x-padding-header` / `x-padding-placement` / `x-padding-method` | `false` / `x_padding` / `X-Padding` / `queryInHeader` / `repeat-x` | 填充位置：`queryInHeader` / `query` / `header` / `cookie`；生成方式：`repeat-x` / `tokenish` |
| `uplink-http-method` | `POST` | 上行方法；`GET` 仅限 `packet-up` |
| `session-id-placement` / `session-id-key` / `session-id-table` / `session-id-length` | `path` / 空 | 会话 ID 放置位置（`path`/`query`/`header`/`cookie`）及字符表/长度 |
| `seq-placement` / `seq-key` | `path` / 空 | 序号放置位置 |
| `uplink-data-placement` / `uplink-data-key` / `uplink-chunk-size` | `auto`（body） | `packet-up` 上行数据位置：`auto` / `body` / `header` / `cookie` |
| `no-grpc-header` / `no-sse-header` | `false` | 关闭 `application/grpc` / `text/event-stream` 伪装头 |
| `sc-max-each-post-bytes` | `1000000` | `packet-up` 单次上行上限；放在 `header`/`cookie` 时自动压至 `(server-max-header-bytes - 1024 - pad_max) * 3/4` |
| `sc-min-posts-interval-ms` / `sc-max-buffered-posts` / `sc-stream-up-server-secs` | `30` / `30` / `20-80` | 间隔、乱序缓存与响应填充周期 |
| `server-max-header-bytes` | `8192` | 入站请求头字节上限 |
| `xmux` | `h-max-request-times: 600-900`，`h-max-reusable-secs: 1800-3000` | 另有 `max-concurrency`、`max-connections`（两者互斥）、`c-max-reuse-times`、`h-keep-alive-period`（0=45s，负数禁用） |
| `h2-params` | 空 | `max-concurrent-streams`、`max-read-frame-size`、`send-ping-timeout`、`ping-timeout` 等 |
| `download-settings` | 空 | 仅出站：`{ server, port, config }` 分离下行 GET |
| `tls` | 空 | 标准 TLS 块；省略时明文 HTTP/1.1 / h2c。不支持 `alpn: [h3]` 与 REALITY 承载 |

## XUDP 复用策略

- `source`（默认）：同入站、同用户、同客户端源地址的 IP 目标与首个活跃域名目标共用一条带 8B `GlobalID` 的隧道；并发第二个域名目标时单独新开私有隧道防止回包归属冲突。
- `multi-session`：基于 16 位 `SessionID` 的多会话隧道池，不同域名或源端口可复用同一条底层隧道，单隧道上限由 `xudp-max-sessions`（默认 `16`）控制，关闭会话发 `End` 帧释放槽位。

## 双端配置配方

### 配方 A：`dirtls-reality-vision`（含多 SNI、ML-DSA-65、回落限速）

```yaml
# === 服务端 ===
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
        server-names: [cover.example, alt.example]
        target: 'cover.example:443'
        private-key: '<x25519-private-key>'
        mldsa65-seed: '<32-byte-base64url-seed>'
        splice-secret: '<shared-splice-secret>'
        short-ids: ['0123456789abcdef', '']
        max-time-diff: 60000
        ver-limit:
          enable: true
          min: '1.8.0'
          max: '26.3.27'
        xver: 0
        fallbacks:
          - name: cover.example
            dest: '127.0.0.1:8443'
            xver: 1
            rxcap: { after: 64 KiB, rate: 1 MiB/s, burst-rate: 2 MiB/s }
            txcap: { after: 64 KiB, rate: 16 Mbps, burst-rate: 32 Mbps }

# === 客户端 ===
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
        mldsa65-verify: '<1952-byte-base64url-pk>'
        splice-secret: '<shared-splice-secret>'
        short-id: '0123456789abcdef'
        client-fingerprint: chrome
        enable-x25519mlkem768: true
```

### 配方 B：`xhttp` over TLS（可配 PQ 加密）

```yaml
# === 服务端 ===
inbounds:
  - name: vless-xhttp-in
    type: vless
    listen: '0.0.0.0:8443'
    decryption: none
    users:
      - uuid: '<vless-uuid>'
    transport:
      type: xhttp
      config:
        host: xhttp.example.org
        path: /xhttp
        mode: auto
        tls:
          alpn: [h2, http/1.1]
          certs:
            - cert-file: ./certs/fullchain.pem
              key-file: ./certs/key.pem

# === 客户端 ===
outbounds:
  - name: edge-xhttp
    type: vless
    server: edge.example.org
    port: 8443
    uuid: '<vless-uuid>'
    encryption: none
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

## 排查清单

| 现象 | 排查项 |
| :--- | :--- |
| `reality-vision does not accept splice-secret` | 标准 REALITY 模式必须删去 `splice-secret`，或改为 `dirtls-reality-vision` |
| `xudp-max-sessions requires xudp-reuse-mode: multi-session` | 仅 `multi-session` 模式接受 `xudp-max-sessions` |
| `mldsa65-seed must differ from private-key` | 另行生成独立的 32 字节 Base64URL ML-DSA-65 种子 |
| 普通 REALITY 连接被透明回落 | 检查 `server-name(s)`、`short-id(s)`、`max-time-diff`、双端 NTP 时钟及 `ver-limit` vs `client-ver` |
| `xhttp over HTTP/3 is not supported yet` | 将 `tls.alpn` 改为 `[h2, http/1.1]` 或 `[http/1.1]` |
