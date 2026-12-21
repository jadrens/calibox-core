---
title: Hysteria 2 协议
sidebar_position: 4
---

Hysteria 2（`calibox-hy2`）基于 QUIC / HTTP/3，使用 `xray-quinn`、`xray-h3` 与 `shaped-rustls`。所有业务均经 UDP 承载；启用 `enable-udp` 且对端支持 QUIC DATAGRAM 时支持 Fullcone UDP。

## 顶层参数表

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `users` | `array` | 必填 | 非空；`auth` 唯一，1–4096B，无首尾空白 | 入站 | 每项 `{ auth: '<口令>' }` 或引用全局 `{ user: <name> }` |
| `server` | `string` | 必填 | 域名或无方括号 IP | 出站 | 直拨域名经 `dns.proxy-ns` 解析 |
| `port` | `u16` | 必填 | `1..=65535` | 出站 | QUIC 逻辑对端 UDP 端口 |
| `password` | `string` | 必填 | 1–4096B，合法 HTTP 头值且无首尾空白 | 出站 | 认证口令（或用全局 `user`） |
| `enable-udp` | `bool` | `true` | `true` / `false` | 双端 | 是否允许 QUIC DATAGRAM 转发 UDP |
| `udp-idle-timeout` | `u64` | `60` | `0`（取 60）或 `2..=600` 秒 | 入站 | 入站 UDP 会话空闲超时 |
| `enable-zero-rtt` | `bool` | `false` | `true` / `false` | 双端 | 是否允许 QUIC 0-RTT（开启时客户端自动关闭 Chrome Parrot） |
| `ports` | `string` | 省略 | 如 `20000-20100,443`；禁重叠 | 出站 | 端口跳跃目标集合；设置后仅向集合内端口发包（链式拨号不支持） |
| `hop-interval` | `u64` | `30` | `>= 5` 秒；须同时配置 `ports` | 出站 | 端口跳跃间隔（相邻两次不重复） |
| `hop-ports` | `string` | 省略 | 最多展开 `256` 个套接字 | 入站 | 额外监听的跳跃 UDP 端口；超过 256 个请改用防火墙 DNAT |

## TLS 与证书参数

**注意位置差异**：入站 TLS 字段位于 `tls:` 子块下；出站 TLS 字段直接位于节点**顶层**（没有 `tls:` 嵌套）。

### 入站 `tls`

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `tls.certs` | `array` | 必填 | 非空；跨证书禁重复域名 | 每项 `{ cert-file?, key-file?, cert?, key?, server-names? }`，文件与内联 PEM 行数组互斥 |
| `tls.certs[].server-names` | `array<string>` | 自动提取 SAN/CN | 精确或单层通配符 `*.example.org` | 按 **精确域名 > 单层通配符 > 首项回落** 选择证书 |
| `tls.alpn` | `array<string>` | `['h3']` | 非空数组且元素非空 | 自定义服务端 ALPN |
| `tls.client-ca-file` / `tls.client-ca` | `path` / `array<string>` | 省略 | 两者互斥 | 启用 mTLS 客户端证书校验 |

### 出站顶层 TLS 字段

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `sni` | `string` | `server` | 合法主机名/IP | TLS SNI 与证书校验名称 |
| `ca` | `path` | 省略 | PEM 文件路径 | 替换内置 `webpki-roots`（与 `disable-cert-verify` 互斥） |
| `alpn` | `array<string>` | `['h3']` | 非空数组且元素非空 | 自定义客户端 ALPN |
| `client-cert-file` / `client-cert` | `path` / `array<string>` | 省略 | 互斥；须与私钥成对 | mTLS 客户端证书 |
| `client-key-file` / `client-key` | `path` / `array<string>` | 省略 | 互斥；须与证书成对 | mTLS 客户端私钥 |
| `ech-config` | `string` | 省略 | Base64 RFC 9460 `ECHConfigList` | 忽略 ASCII 空白；启用时自动关闭 Chrome Parrot |
| `disable-cert-verify` | `bool` | `false` | 与 `ca` 互斥 | 跳过证书链与域名校验（仍验握手签名） |
| `pin-sha256` | `string` | 省略 | 64 位 Hex（可带冒号） | 钉住叶证书 DER 的 SHA-256；与 `disable-cert-verify` 同用时仅认指纹 |

## `quic` 拥塞控制与传输参数

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `quic.congestion` | `string` | `bbr` | `bbr` / `cubic` / `reno` / `brutal` / `force-brutal` | 双端 | 拥塞控制算法 |
| `quic.bbr-profile` | `string` | `standard` | `standard` / `aggressive` / `conservative`；仅 `bbr` | 双端 | BBR 调优档位 |
| `quic.brutal.up` | `string` | 省略 | `>= 0.5 Mbps`（1024 进制）；`force-brutal` 必填 | 双端 | 本端**发送**目标速率；单位 `bps`/`kbps`/`Mbps`/`Gbps`/`Tbps` |
| `quic.brutal.down` | `string` | 省略 | 同上；`brutal` 下 `up`/`down` 至少填一项 | 双端 | 本端通告的**接收**速率（`Hysteria-CC-RX`） |
| `quic.brutal.disable-loss-compensation` | `bool` | `false` | `true` / `false` | 双端 | 默认开启最近 5 个 1 秒桶丢包补偿（`>=50` 样本，最高 `+25%`） |
| `quic.init-stream-receive-window` | `u64` | 默认 `8 MiB`（无 Parrot） | `0` 或 `>= 16384` 且 `<= max` | 双端 | 单流初始接收窗口（字节） |
| `quic.max-stream-receive-window` | `u64` | 默认 `8 MiB` | `0` 或 `>= 16384` | 双端 | 握手后单流接收窗口（字节） |
| `quic.init-connection-receive-window` | `u64` | 默认 `20 MiB`（无 Parrot） | `0` 或 `>= 16384` 且 `<= max` | 双端 | 连接初始接收窗口（字节） |
| `quic.max-connection-receive-window` | `u64` | 默认 `20 MiB` | `0` 或 `>= 16384` | 双端 | 握手后连接接收窗口（字节） |
| `quic.max-idle-timeout` | `u64` | `30` | `0` 或 `4..=120` 秒 | 双端 | 空闲超时；Chrome Parrot 下固定为 30 秒，其他值仅警告 |
| `quic.keep-alive-period` | `u64` | `10` | `0`（关闭）或 `2..=60` 秒 | 双端 | 心跳间隔；Parrot 下 `>= 30` 触发警告 |
| `quic.max-incoming-streams` | `u32` | 默认 | `0` 或 `8..=1073741824` | 双端 | 单连接最大并发双向流数 |
| `quic.cwnd` | `u64` | `0`（默认） | `4..=20000` 包；禁与 `brutal`/`force-brutal` 同用 | 双端 | 初始拥塞窗口（非 Brutal 算法） |
| `quic.udp-mtu` | `u16` | `0`（默认） | `1200..=1452`；开 `obfs` 上限为 `min(max-packet-size, 1452) - 8` | 双端 | 初始与路径探测上限 QUIC MTU |
| `quic.disable-path-mtu-discovery` | `bool` | `false` | `true` / `false` | 双端 | 关闭路径 MTU 探测 |
| `quic.disable-gso` | `bool` | `false` | `true` / `false` | 双端 | 关闭 UDP GSO（开启 `obfs` 时强制关闭） |
| `quic.disable-chrome-parrot` | `bool` | 出站 `false` | 入站禁显式设 `false` | 双端 | Chrome QUIC 指纹模拟开关 |

### Brutal 协商与单位说明

- 速率沿用 Xray **1024 进制**（`1 Mbps = 131072 B/s`），支持小数，下限 `0.5 Mbps`（`65536 B/s`）。
- `brutal` 模式发送取 `min(本端 up, 对端 down)`；任一缺失或对端通告 `auto`/`0`/无法解析时，该方向回落到标准 BBR。
- `force-brutal` 忽略对端下行通告，始终按本端 `up` 调度。

### Chrome Parrot 触发与关闭条件

- 客户端默认启用 Chrome Parrot（`disable-chrome-parrot: false`），并在满足以下任一条件时**自动关闭**：
  - `enable-zero-rtt: true`
  - 配置了 `ech-config`
  - 显式设置 `quic.disable-chrome-parrot: true`
- Parrot 启用时握手固定通告：单流 `6 MiB`（`6291456`）、连接 `15 MiB`（`15728640`）、空闲 `30s`、双向流 `100`、单向流 `103`、Initial `1250B`、初始 CID 长度 `8B`。自定义窗口与 `max-incoming-streams` 在握手完成后通过 `Tuning::apply` 生效（但小于 6 MiB 的初始额度无法收回）。

## 混淆与伪装（`security` 块）

`security.type` 结构上互斥：`none`（默认）、`obfs`（双端）、`masque`（仅入站）。

### `security.type: obfs`（Salamander）

每个 UDP 包为 `8B 随机盐 + (载荷 XOR BLAKE2b-256(password || salt))`。启用后端口不再像 HTTP/3，伪装无效，GSO 强制关闭，QUIC MTU 上限减 8 字节。

| 字段 | 类型 | 取值/约束 | 说明 |
| :--- | :--- | :--- | :--- |
| `security.config.type` | `string` | 固定 `salamander` | 混淆算法 |
| `security.config.password` | `string` | `4..=4096` 字节 | 双端须一致 |
| `security.config.max-packet-size` | `u16` | 可选，`1208..=65507` | 限制加密后外层 UDP 负载并收敛 QUIC MTU 上限 |

### `security.type: masque`（仅入站伪装）

响应未认证的 HTTP/3 请求（`security.config` 省略时默认 `404`）：

- `type: '404'`：返回空 HTTP 404。
- `type: string`：`content`（必填）、`status-code`（`200..=599` 且不为 `233`，默认 `200`）、`headers`（禁止 `connection`/`transfer-encoding`/`content-length`）。
- `type: file`：`dir`（静态目录，支持 `GET`/`HEAD`、`index.html`，防 `..` 与越界软链接）。
- `type: proxy`（反向代理 HTTP/1.1 源站）：

| 字段 | 默认值 | 取值/约束 | 说明 |
| :--- | :--- | :--- | :--- |
| `url` | 必填 | `http://`、`https://` 或 `unix:/path.sock`（禁查询串和用户信息） | 可带路径前缀 |
| `enable-rewrite-host` | `false` | `true` / `false` | `true` 时将 `Host` 改为 `url` 主机 |
| `enable-x-forwarded` | `false` | `true` / `false` | `true` 时写入 `X-Forwarded-For`/`Proto: https`/`Host` |
| `disable-cert-verify` | `false` | 仅 `https://` | 跳过源站 TLS 校验 |

`proxy` 行为对齐 Go `httputil.ReverseProxy` Rewrite 模式：丢弃客户端自带 `Forwarded` / `X-Forwarded-*` 与逐跳头；按 RFC 9114 §4.2 以 `H3_MESSAGE_ERROR` 拒绝携带 `Upgrade` 头的请求；连接池空闲 `30s` 最多 `16` 条；单 QUIC 连接最多并发 `32` 个伪装请求；未认证连接 `10s` 无在途请求即关闭。

## 0-RTT（`enable-zero-rtt`）

- 双端默认 `false`。开启时客户端自动关闭 Chrome Parrot。
- 客户端持有会话票据时，认证、TCP 请求帧及业务数据随 `ClientHello` 发出（`connect` 立即返回，目标不可达延迟到首次读取报错）。
- 服务端拒绝早期数据（重启/票据过期）时，客户端在完整握手后重新认证并**单次重发**每条早期流已写入的数据，**上限 `64 KiB`（含请求帧）**；超过 64 KiB 直接报错。
- 入站开启 `enable-zero-rtt` 时支持暂存早于 `POST /auth`（流 0）到达的 `0x401` TCP 流（每连接最多 `64` 条）。
- 服务端使用内存无状态 `Ticketer`，不维护单次票据防重放状态表，不支持跨进程持久化票据。

## 双端配置配方

### 配方 A：`bbr` + `masque` 反向代理 + 多证书 SNI

```yaml
# === 服务端 ===
inbounds:
  - name: hy2-in
    type: hy2
    listen: '0.0.0.0:443'
    users:
      - auth: '<password>'
    enable-udp: true
    udp-idle-timeout: 60
    enable-zero-rtt: false
    hop-ports: '20000-20010'
    tls:
      alpn: [h3]
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
          server-names: [edge.example.org, '*.edge.example.org']
    security:
      type: masque
      config:
        type: proxy
        url: 'http://127.0.0.1:1444'
        enable-rewrite-host: false
        enable-x-forwarded: true
    quic:
      congestion: bbr
      bbr-profile: standard
      max-idle-timeout: 30
      keep-alive-period: 10

# === 客户端 ===
outbounds:
  - name: edge-hy2
    type: hy2
    server: edge.example.org
    port: 443
    sni: edge.example.org
    password: '<password>'
    enable-udp: true
    enable-zero-rtt: false
    ports: '443,20000-20010'
    hop-interval: 30
    quic:
      congestion: bbr
      bbr-profile: standard
      max-idle-timeout: 30
      keep-alive-period: 10
```

### 配方 B：`brutal` + Salamander 混淆

```yaml
# === 服务端 ===
inbounds:
  - name: hy2-brutal-in
    type: hy2
    listen: '0.0.0.0:443'
    users:
      - auth: '<password>'
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
    security:
      type: obfs
      config:
        type: salamander
        password: '<obfs-password>'
        max-packet-size: 1350
    quic:
      congestion: brutal
      brutal:
        up: 100 Mbps
        down: 50 Mbps

# === 客户端 ===
outbounds:
  - name: edge-hy2-brutal
    type: hy2
    server: edge.example.org
    port: 443
    password: '<password>'
    security:
      type: obfs
      config:
        type: salamander
        password: '<obfs-password>'
        max-packet-size: 1350
    quic:
      congestion: brutal
      brutal:
        up: 50 Mbps
        down: 100 Mbps
        disable-loss-compensation: false
```

## 排查清单

| 现象 | 排查项 |
| :--- | :--- |
| `invalid QUIC udp-mtu` | 开启 Salamander 时上限为 `min(max-packet-size, 1452) - 8`，`udp-mtu` 不得超过该值 |
| `cannot set cwnd with brutal congestion control` | `brutal` / `force-brutal` 模式下删除 `quic.cwnd` |
| `bbr-profile requires congestion: bbr` | 仅默认或显式 `congestion: bbr` 允许配置 `bbr-profile` |
| `HY2 hop-ports opens at most 256 sockets` | 超过 256 个端口时改为只监听主端口并配置 `nftables` / `iptables` DNAT |
| 端口跳跃在 `dialer-proxy` 下报错 | 链式拨号模式不支持 HY2 端口跳跃，删除 `ports` 与 `hop-interval` |
| 0-RTT 流报大小超限 | 单条早期流含请求头上限为 `64 KiB`；关闭 `enable-zero-rtt` 可恢复常规握手 |
