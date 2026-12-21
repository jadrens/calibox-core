---
title: 本地入站与内置出站
sidebar_position: 1
---

本页说明本地代理入站（`http`、`https`、`socks5`、`mixed`、`tproxy`）以及内置出站行为类型（`direct`、`reject`）的全部参数、平台约束与语义细节。公共网卡/源 IP/标记绑定见 [全局配置与接口绑定](/docs/config/general)。

## 协议总览

| `type` | 方向 | 承载协议 | UDP 支持 | 平台要求 |
| :--- | :--- | :--- | :--- | :--- |
| `http` | 入站 / 出站 | HTTP/1.1、`CONNECT` | 否 | 全平台 |
| `https` | 入站 / 出站 | HTTP/1.1、`CONNECT` over TLS | 否 | 全平台 |
| `socks5` | 入站 / 出站 | SOCKS5 `CONNECT` / `UDP ASSOCIATE` | 是 | 全平台 |
| `mixed` | 仅入站 | 单端口自动识别 HTTP 与 SOCKS5 | 是（SOCKS5） | 全平台 |
| `tproxy` | 仅入站 | Linux `IP_TRANSPARENT` / `IPV6_TRANSPARENT` | 是 | 仅 Linux / Android |
| `direct` | 仅出站 | 直连物理套接字 | 是 | 全平台 |
| `reject` | 仅出站 | 直接拒绝并终止请求 | 否 | 全平台 |

## 通用入站约束

所有入站至少需要 `name`、`type`、`listen` 三个顶层字段；严格拒绝未知字段（`deny_unknown_fields`）与 `bind-address`。

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `name` | `string` | 必填 | 唯一非空字符串 | 入站 | 供 `IN-NAME`、`proxy.tun.inbound`、`proxy.system-proxy.inbound` 引用 |
| `type` | `string` | 必填 | `http` / `https` / `socks5` / `mixed` / `tproxy` | 入站 | 监听协议类型 |
| `listen` | `string` | 必填 | 合法 `IP:port` | 入站 | 绑定的 IP 与端口；端口 `< 1024` 需 root 或 `CAP_NET_BIND_SERVICE` |
| `interface-name` | `string` | 省略 | `1..=15` 字节网卡名 | 入站 | 通过 `SO_BINDTODEVICE` 绑定主监听与派生 UDP 套接字；显式指定不同网卡时可复用同一通配端口 |

## `http`、`https`、`socks5`、`mixed`

`http`、`https`、`socks5` 与 `mixed` 共用 `calibox-proxy` 适配器。`mixed` 按首字节 `0x05` 识别 SOCKS5，其余字节按明文 HTTP/1.1 处理。

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `users` | `array` | 省略（免认证） | 非空数组；用户名不可重复 | 入站 | 内联 `{ username, password }`，或引用全局用户 `{ user: <name> }` / `{ user: { id: <id> } }` |
| `users[].username` | `string` | 必填（内联） | 非空；`http`/`https`/`mixed` 禁含 `:`；`socks5`/`mixed` `1..=255` 字节 | 入站 | 认证用户名 |
| `users[].password` | `string` | 必填（内联） | 非空；`socks5`/`mixed` `1..=255` 字节 | 入站 | 认证口令 |
| `server` | `string` | 必填 | 域名或无方括号 IP | 出站 | 上游代理服务器地址 |
| `port` | `u16` | 必填 | `1..=65535` | 出站 | 上游代理端口 |
| `auth` | `object` | 省略（免认证） | `{ username, password }`，约束同 `users[]`；与 `user` 互斥 | 出站 | HTTP Basic 或 SOCKS5 RFC 1929 认证凭据 |
| `tls.cert` | `string` | 必填（`https`） | PEM 证书链路径 | 入站 | 相对 YAML 所在目录解析；仅 `type: https` 允许 `tls` |
| `tls.key` | `string` | 必填（`https`） | PEM 私钥路径 | 入站 | 相对 YAML 所在目录解析 |
| `tls.server-name` | `string` | `server` | 合法主机名/IP | 出站 | TLS SNI 与证书校验名称 |
| `tls.ca-file` | `string` | 省略 | PEM CA 文件路径 | 出站 | 在内置 WebPKI 根证书基础上追加信任 |

### 协议语义与限制

- **HTTP / HTTPS**：支持 `CONNECT` 隧道与普通 HTTP/1.x 绝对 URI / `Host` 请求。普通请求按每次请求独立选路，转发时转为源站路径并剥离代理认证头与逐跳头；失败不回退直连，认证失败返回 `407`，拨号失败返回 `502`。出站 `http`/`https` 拒绝 UDP。
- **SOCKS5**：TCP 握手超时 30 秒。`UDP ASSOCIATE` 由 TCP 控制连接维护生命周期；客户端申报端口为 `0` 时以首个合法数据报的源端口绑定；丢弃分片与不匹配来源的数据报；每个控制连接最多并发 `64` 个目标会话；核心 UDP 会话空闲 `60` 秒释放。
- **出站绑定与链式拨号**：`http`、`https`、`socks5` 出站支持 `interface-name`、`bind-address`、`routing-mark`、`dialer-proxy` 与 `allowed-dialer-group`。注意：经 `dialer-proxy` 使用 SOCKS5 UDP 时，前置节点必须同时支持 TCP 控制通道与 UDP 数据通道。

### 配置示例

```yaml
inbounds:
  - name: local-mixed
    type: mixed
    listen: '127.0.0.1:17897'
    # interface-name: eth0
    users:
      - username: app
        password: '<password>'

  - name: local-https
    type: https
    listen: '127.0.0.1:17892'
    tls:
      cert: ./certs/fullchain.pem
      key: ./certs/key.pem

outbounds:
  - name: corp-socks
    type: socks5
    server: proxy.example.org
    port: 1080
    auth:
      username: app
      password: '<password>'

  - name: corp-https
    type: https
    server: proxy.example.org
    port: 8443
    tls:
      server-name: proxy.example.org
      ca-file: ./certs/ca.pem
```

## `tproxy`（仅 Linux / Android）

`tproxy` 通过 `IP_TRANSPARENT` / `IPV6_TRANSPARENT` 与 `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR` 接收内核透明重定向流量。非 Linux / Android 平台在 `--check` 阶段直接报错拒绝。需要 `root` 或 `CAP_NET_ADMIN` 权限。

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `enable-tcp` | `bool` | `true` | `true` / `false` | 入站 | 是否启用 TCP 透明代理；与 `enable-udp` 至少开启一项 |
| `enable-udp` | `bool` | `true` | `true` / `false` | 入站 | 是否启用 UDP 透明代理 |
| `max-udp-sessions` | `usize` | `2048` | `>= 1` | 入站 | 最大并发 UDP 会话数 |
| `enable-endpoint-independent-nat` | `bool` | `false` | `true` / `false` | 入站 | 为直连 IP 目标的 UDP 会话启用 Fullcone 端点无关 NAT |

### 防环路与回包机制

- **自环拦截**：目标端口等于监听端口，且目标 IP 命中监听 IP、回环地址、未指定地址或本机任意网卡地址时，直接判为自环拒绝。
- **UDP 透明回包**：绑定原始目的地址的透明回包套接字自动调用 `calibox_transport::net::mark` 写入防火墙标记（`SO_MARK`），避免回包再次命中策略路由跌回 TPROXY 或 TUN。透明回包套接字池上限为 `256`。
- **Linux 零拷贝直通**：经 `tproxy` 进入且目标命中无配额、无 `dialer-proxy` 的 `DIRECT` 或 `dirtls-reality-vision` 出站时，引擎直接移交内核 `TcpStream` 执行 `splice(2)` 零拷贝（详见 [VLESS / DirTLS](/docs/protocols/dirtls)）。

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

配合 `nftables` 使用时，管理员需自行维护 `ip rule` / `ip route local 0.0.0.0/0 dev lo` 与 `tproxy to 127.0.0.1:17899 meta mark set ...` 规则，并放行带有核心 `proxy.tun.routing-mark`（或出站 `routing-mark`）的流量。

## `direct` 与 `reject`（内置出站与同名覆盖）

### `direct` 参数

| 字段 | 类型 | 默认值 | 取值/约束 | 端 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `enable-tfo` | `bool` | `false` | `true` / `false` | 出站 | 对直连 TCP 启用 TCP Fast Open（Linux/Android） |
| `happy-eyeballs.enable` | `bool` | `true` | `true` / `false` | 出站 | 是否启用 RFC 8305 双栈并发竞速拨号；`false` 为串行 |
| `happy-eyeballs.try-delay-ms` | `u64` | `250` | `10..=5000` | 出站 | 触发下一候选地址并发尝试的延迟（ms） |
| `happy-eyeballs.enable-prioritize-ipv6` | `bool` | 省略 | `true` / `false` | 出站 | 显式优先 IPv6 或 IPv4；省略时按 `dns.prefer` / 解析首地址顺序 |
| `happy-eyeballs.interleave` | `usize` | `1` | `1..=8` | 出站 | 首轮连续交错尝试的同地址族地址个数 |
| `happy-eyeballs.max-concurrent-try` | `usize` | `4` | `1..=16` | 出站 | 单次建连最大并发拨号尝试数 |

- 当 `happy-eyeballs.enable: false` 时，不校验 `try-delay-ms`、`interleave` 与 `max-concurrent-try`。
- `direct` 解析域名时优先查询已启用的 `dns.hosts`，未命中查询 `dns.ns`（省略时使用系统解析器），并过滤 Fake-IP 池地址。若配置了单栈 `bind-address`，候选目标地址族会被严格过滤；无同族地址时直接返回 `AddrNotAvailable`，不回退至未绑定地址族。
- `direct` 的 UDP `associate` 会按 `happy-eyeballs.prioritize_ipv6` 与 `interleave` 重排候选地址并逐一连接。

### `reject` 参数

`reject` 不接受任何协议私有参数，也不允许配置 `interface-name`、`bind-address`、`routing-mark`、`dialer-proxy` 或 `allowed-dialer-group`。TCP `connect` 与 UDP `associate` 均直接返回 `route rejected`。

### 同名覆盖内置 `DIRECT` / `REJECT` 与防环路保证

- `DIRECT` 与 `REJECT` 始终作为内置出站存在。即使 `outbounds` 省略或未列出它们，规则（`route`）、策略组（`groups`）与 `dialer-proxy` 均可直接引用。
- 允许在 `outbounds` 中以 `name: DIRECT` 或 `name: REJECT` 显式声明并覆盖默认行为：既可写 `type: direct` / `type: reject`（例如给默认 `DIRECT` 开启 `enable-tfo`、绑定网卡或调整 `happy-eyeballs`），也可覆盖为任意代理类型（如 `socks5`、`vless`、`hy2`）。
- **内置防环路保证**：未被显式设置 `dialer-proxy` 的其他出站节点，始终直接走物理套接字拨号，不会因为 `DIRECT` 被覆盖成代理节点而产生循环拨号。同时，`type: direct` 与 `type: reject` 本身禁止配置 `dialer-proxy` 与 `allowed-dialer-group`。

```yaml
outbounds:
  - name: DIRECT
    type: direct
    # interface-name: eth0
    # bind-address: ['198.51.100.2', '2001:db8::2']
    # routing-mark: 2026
    enable-tfo: false
    happy-eyeballs:
      enable: true
      try-delay-ms: 250
      # enable-prioritize-ipv6: true
      interleave: 1
      max-concurrent-try: 4

  - name: REJECT
    type: reject
```

## 排查清单

| 现象 | 排查项 |
| :--- | :--- |
| 启动报 `set IP_TRANSPARENT ... failed` | 检查进程是否具备 `root` 或 `CAP_NET_ADMIN`；非 Linux/Android 不支持 `tproxy` |
| `http`/`https`/`mixed` 报 `invalid Basic username` | Basic 用户名不能含冒号 `:`；`socks5`/`mixed` 用户名与口令均须 `<= 255` 字节 |
| `https` 校验失败 | 核对证书 SAN、`tls.server-name` 与 `tls.ca-file` 路径（相对 YAML 目录） |
| `SOCKS5` UDP 无应答 | 检查 TCP 控制连接是否存活、客户端源端口是否匹配、入站监听 IP 是否被外部防火墙拦截 |
| `direct` 报 `AddrNotAvailable` | 检查 `bind-address` 是否为单栈，目标是否仅解析出另一地址族 IP |
| 开启日志调试 | 使用 `RUST_LOG=calibox_proxy=debug` 观察代理握手与连接错误 |
