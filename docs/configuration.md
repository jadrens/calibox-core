# Linux 与 Android 配置

从 [Linux 完整示例](../examples/linux.yaml) 或 [Android 原生 CLI 示例](../examples/android.yaml) 开始。命令行默认读取 `config.yaml`，`-c` 指定路径。当前支持 `.yaml` 和 `.yml`。`--check` 解析配置、校验节点、证书、规则、组和平台引用，启用内置 DNS 时用内存池验证租约参数。实际端口绑定、设备权限和持久化文件在启动时检查。

## 入口与出口

`inbounds` 至少声明一项，各项使用唯一 `name`、协议 `type` 和 `listen` 套接字地址。`outbounds` 可省略。远端节点填写 `name`、`type`、`server` 与 `port`。**内核杂项开关收拢在 `config` 块，性能与算法权衡收拢在 `perf` 块，控制器与面板配置收拢在 `api` 块，根目录仅允许 `config`、`perf`、`api`、`users`、`inbounds`、`outbounds`、`groups`、`dns`、`sniffer`、`mitm`、`capture`、`proxy`、`route` 十三个顶级配置块，拒绝任何散落根层的杂项或未知字段。**

## 性能配置（`perf`）

可选 `perf` 块在启动时解析算法与缓冲区大小（通过启动期函数指针分发，热路径零配置分支）：

```yaml
perf:
  profile: balanced          # low-memory | balanced | max-throughput
  ip-matcher: auto           # auto | binary-search | dir24-8
  domain-matcher: auto       # auto | compact | fast
  checksum: auto             # auto | scalar | simd
  salamander-xor: auto       # auto | scalar | simd
  gf256-fec: auto            # auto | scalar | simd（ADTP GF(2^8) FEC 加速）
  relay-buffer-kb: 64        # 4..=1024（默认：low-memory=16, balanced=64, max-throughput=128）
  splice-pipe-kb: 64         # 16..=1024（默认：low-memory=64, balanced=64, max-throughput=256）
  tun-tcp-buffer-kb: 64      # 8..=256（默认：low-memory=16, balanced=64, max-throughput=128）
```

- `auto` 按 `profile` 与运行时 CPU 特性检测（x86\_64 AVX2/SSE2、aarch64 NEON）自动解析：
  - `low-memory`：`binary-search`、`compact`、SIMD（若支持否则 `scalar`）、16 / 64 / 16 KiB。
  - `balanced`（默认）：`binary-search`、`fast`、SIMD、64 / 64 / 64 KiB。
  - `max-throughput`：`dir24-8`（2 MiB `/24` 位图 + 紧凑 `/25..=/32` 溢出表）、`fast`（Aho-Corasick + `RegexSet`）、SIMD、128 / 256 / 128 KiB。

下例可以替换示例中的同名顶层字段，运行时需有对应 SOCKS5 服务。

```yaml
outbounds:
  - { name: upstream, type: socks5, server: 127.0.0.1, port: 2080 }
groups:
  - { name: default, type: select, proxies: [upstream, REJECT] }
route:
  - DOMAIN-SUFFIX,example.org,default
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - MATCH,REJECT
```

| 协议 | 传输与参数 |
| --- | --- |
| [http、https、socks5](../crates/proxy/README.md) | HTTP/1、CONNECT、TLS 到代理、SOCKS5 TCP 和 UDP。HTTPS 入站配置 `tls.cert` 和 `tls.key`，出站可配置 `tls.server-name`、`tls.ca-file` |
| `mixed` | 仅入站。同端口区分 HTTP 和 SOCKS5，使用 `users` 列表（内联或全局用户），可用 SOCKS5 UDP ASSOCIATE |
| `tproxy` | 仅 Linux 入站。管理员提供 TPROXY 和策略路由。`enable-tcp`、`enable-udp` 默认均开启，至少开一项。`max-udp-sessions` 默认 2048，须为正值。`enable-endpoint-independent-nat` 默认关闭 |
| `ss`、`ss2022` | TCP 和持续 UDP。两端使用同一组 `cipher`、`password`。`enable-udp` 默认 true。可选 `enable-tfo`；统一通过 `transport.type` 选择传输与插件：`tcp`（默认）、`tcp-plug-obfs`、`ws-plug-v2ray`、`tcp-plug-sip003`、`adtp-udp`、`adtp-ftcp-mimic` 或 `adtp-ftcp-tun`（不再允许顶层 `plugin` / `plugin-opts`；启用 `adtp-*` 时自动启用 `udp-over-tcp` v2）。出站 `udp-over-tcp` 支持 v1 和 v2 |
| [hy2](../crates/hy2/README.md) | QUIC，TCP 和 UDP，入站通过 `tls.certs` 配置证书及私钥（支持多证书按 SNI 选择），出站可指定 `sni` 和 `ca` |
| [vless](../crates/dirtls/README.md) | 统一通过 `transport.type` 配置：`dirtls-reality-vision`（REALITY/Vision 与零拷贝直通）、`reality-vision`、`tls`（标准 TLS/mTLS/出站 ECH）、`ws`、`wss`、`xhttp`（Xray XHTTP/splithttp，字段与 Xray `xhttpSettings` 对齐）、`adtp-udp` / `adtp-ftcp-mimic` / `adtp-ftcp-tun`（自研 ADTP 低延迟抗丢包传输，支持 UDP 与内核/TUN Fake-TCP）及 `tcp`（默认，可配合 VLESS PQ `encryption`/`decryption`） |
| `direct`、`reject` | 内置行为类型，可用于自定义命名直连/拒绝节点，或在 `outbounds` 中同名覆盖内置的 `DIRECT`、`REJECT`（不允许 `dialer-proxy` / `allowed-dialer-group`）；`direct` 支持 `enable-tfo`（默认 `false`）与 RFC 8305 `happy-eyeballs`（默认开启：`try-delay-ms: 250`、`enable-prioritize-ipv6` 省略按解析首地址、`interleave: 1`、`max-concurrent-try: 4`） |

证书、CA、`dns.cache.database` 和 `data-dir` 相对 YAML 所在目录解析。默认 `DIRECT` 优先使用已启用的 hosts，未命中时查询 `dns.ns`，省略上游时使用操作系统解析器，结果过滤本池地址（该解析器应能返回真实 IP，代理服务器自身也需要可达的地址）。默认 `REJECT` 终止请求。**`DIRECT` 与 `REJECT` 始终作为内置出站存在，即使省略或未在 `outbounds` 中列出也可在规则、分组及 `dialer-proxy` 中使用；同时支持在 `outbounds` 里以同名 `DIRECT` / `REJECT`（`type: direct`、`type: reject` 或任意代理类型如 `socks5`、`vless`、`hy2` 等）显式声明或覆盖默认行为。** 未被覆盖的出站省略 `dialer-proxy` 时仍直接走物理套接字出站，即使 `DIRECT` 已被代理类型覆盖也不会循环拨号。

### 网卡与源 IP 绑定（`interface-name` / `bind-address`）

- **入站（`inbounds`）**：
  - **绑定监听 IP**：直接通过 `listen: '<IP>:<port>'` 指定具体网卡地址（如 `'192.168.1.1:17891'`、`'[2001:db8::1]:17891'`）或通配地址（`'0.0.0.0:17891'`、`'[::]:17891'`）。入站不支持 `bind-address` 字段。
  - **绑定网卡（`interface-name`）**：所有入站协议均支持可选 `interface-name: '<网卡名>'`（如 `eth0`、`wg0`，长度 `1..=15` 字节），同时作用于主监听套接字与协议派生套接字（SOCKS5 / Mixed 的 `UDP ASSOCIATE` 中继套接字、`tproxy` 的 TCP/UDP 监听与透明回包套接字、`ss`/`ss2022` 的 TCP/UDP/ADTP 套接字、`hy2` 的主端口与 `hop-ports` 跳端口套接字、`vless` 的全传输模式套接字）。
  - **多网卡同端口监听**：显式指定不同 `interface-name` 的入站可复用同一通配端口（如两个 `0.0.0.0:1080` 分别绑定 `lan0` 与 `lan1`）；未指定 `interface-name` 的入站仍与同端口任意入站冲突。外部独立进程 SIP003 服务端（`transport.type: tcp-plug-sip003`）不支持 `interface-name`（内置 `tcp-plug-obfs` / `ws-plug-v2ray` 支持）。
- **出站（`outbounds`）**：
  - 除 `type: reject` 外，所有出站（`direct`、`http`、`https`、`socks5`、`ss`、`ss2022`、`hy2`、`vless`）均支持可选 `interface-name: '<网卡名>'`、`bind-address` 与 `routing-mark`（Linux `SO_MARK`，`1..=2147483647`，覆盖进程级 `proxy.tun.routing-mark`；入站与 `reject` 出站拒绝该字段，可单独或组合配置）：
    ```yaml
    outbounds:
      - name: wan1-direct
        type: direct
        interface-name: eth0
        bind-address: ['198.51.100.2', '2001:db8::2']  # 也支持单栈字符串如 '198.51.100.2'
      - name: wan2-direct
        type: direct
        interface-name: pppoe0
        bind-address: '203.0.113.8'
      - name: edge-hy2
        type: hy2
        server: hy2.example.org
        port: 443
        password: '<口令>'
        dialer-proxy: wan-pool
    groups:
      - { name: wan-pool, type: dialer, proxies: [wan1-direct, wan2-direct] }
    ```
  - **`bind-address` 格式与双栈过滤**：支持单个单播 IP 字符串，或包含 1–2 个不同地址族单播 IP 的数组 `[ipv4, ipv6]`；拒绝附带端口、域名、未指定地址（`0.0.0.0` / `::`）、组播地址及 IPv4 映射 IPv6 地址（`::ffff:...`）。当 `bind-address` 仅配置单一地址族时，节点直拨与 `direct` 解析会自动过滤候选目标地址族；若目标不存在同族地址，直接返回 `AddrNotAvailable` 错误，不会回退到未绑定源 IP 的另一地址族导致流量泄漏。
  - **跳端口、FullCone 与多 WAN 切换**：`hy2` 出站启用 `ports` + `hop-interval` 轮换本地 UDP 套接字时自动继承同一绑定；`proxy.tun.enable-endpoint-independent-nat` 按 `(客户端源, 地址族, 绑定参数)` 隔离共享 UDP 套接字；配合 `type: dialer` 拨号组与多个带绑定的 `type: direct` 节点，可通过 `PUT /dialers/{name}` 在线热切换上游代理的物理出口网卡/源 IP。外部独立进程 SIP003 客户端插件不支持网卡或源 IP 绑定。
  - **平台实现与权限**：Linux 与 Android 通过 `SO_BINDTODEVICE` 绑定网卡（通常需 `CAP_NET_RAW` 或 root 权限；绑定源 IP 的出站 TCP 套接字自动开启 `IP_BIND_ADDRESS_NO_PORT` 以推迟临时端口分配），macOS 使用 `IP_BOUND_IF` / `IPV6_BOUND_IF`，Windows 使用 `IP_UNICAST_IF` / `IPV6_UNICAST_IF`。

## 出站拨号代理

路由选中 `edge` 后，calibox-core 先通过 `a` 连接 `edge.example:1080`，再由 `edge` 连接业务目标。以下片段中的地址需要替换为实际服务地址。

```yaml
outbounds:
  - { name: a, type: socks5, server: a.example, port: 1080 }
  - { name: b, type: socks5, server: b.example, port: 1080, allowed-dialer-group: [] }
  - name: edge
    type: socks5
    server: edge.example
    port: 1080
    dialer-proxy: pool
    allowed-dialer-group: [pool]
groups:
  - { name: pool, type: dialer, proxies: [a, b] }
route:
  - MATCH,edge
```

- 出站的 `dialer-proxy` 可写出站名、拨号组名或 `DIRECT`，省略时直接连接该出站的服务器。代理建连失败时返回错误。
- `type: dialer` 的 `proxies` 至少包含一个出站或 `DIRECT`，默认采用首项。组内不能嵌套组。出站自身可以再指定上游。启动校验包含默认拨号组的所有成员，拒绝未知引用、环路和超过 16 个出站的链路。
- 拨号组默认隐藏，普通路由、策略组、`/proxies`、`/group` 和自动 `GLOBAL` 均排除隐藏组。设置 `enable-hidden: false` 后该组同时作为普通选择组，沿用成员选择持久化规则。
- `allowed-dialer-group` 限定 API 可切换的组及其成员，省略时授权所有拨号组，空数组禁止覆盖。配置默认值独立生效。只有授权组显式包含 `DIRECT` 时，API 才能直接选它。

控制器沿用 REST 鉴权。查询 `GET /dialers/edge` 后，向 `PUT /dialers/edge` 发送 `{"name":"b"}` 将该出站固定到成员 b，发送 `{"name":"pool"}` 恢复跟随组。选择成员只覆盖该出站。可见组还可用 `PUT /proxies/{组名}` 改变所有跟随者的上游。`DELETE /dialers/edge` 恢复配置默认值。`PUT/DELETE /dialers/{name}` 覆盖默认实时持久化到 `data-dir/select.db`；启动或重载时按当前授权与无环规则校验，失效或产生环路时忽略并回退配置默认值。[控制器字段](../crates/webapi/README.md#拨号选择)

切换时，依赖该节点的新连接和新 UDP 会话同时采用新链路。已有连接和 UDP 会话继续使用原链路。HTTP(S)、VLESS（含 XUDP）、SS 的 UoT 通过 TCP 拨号。SOCKS5 UDP 需要 TCP 控制通道及 UDP 数据通道，SS 和 SS2022 原生 UDP 也需要上游支持 UDP。HY2 的所有业务都通过 UDP 建立 QUIC。链式 HY2 不支持跳端口，链式 SS 不支持外部 SIP003 客户端。上游无法承载时，配置检查、切换或实际建连会返回错误。

## 协议后端

`--check` 和运行时使用同一组 Rust 适配器。默认只需一个 calibox-core 可执行文件。SS 和 SS2022 的 `tcp-plug-obfs` 和 `ws-plug-v2ray` 在进程内运行；显式使用 `tcp-plug-sip003` 指定外部 SIP003 程序名时需另行提供该可执行文件，出站构建时可能启动它。入站将客户端地址、逻辑入口和目标直接提交给核心。配置检查失败时返回错误，连接失败时沿用已选节点的错误处理策略。

HY2 客户端默认使用 Chrome Parrot，启用 0-RTT、`ech-config` 或设 `quic.disable-chrome-parrot: true` 时关闭。两端 `congestion: bbr` 支持 `standard`、`aggressive`、`conservative`，非 Brutal 算法可通过 `quic.cwnd`（4–20000 包）设置初始拥塞窗口，通过 `quic.udp-mtu`（1200–1452，启用混淆时扣除 8 字节盐值且受 `security.config.max-packet-size` 约束）指定初始与上限 QUIC MTU。握手后可应用自定义窗口和双向流数。Chrome Parrot 的 `max-idle-timeout` 固定 30 秒，冲突值会产生警告。两端 `enable-zero-rtt` 默认关闭。持有票据时可提前发送认证、TCP 请求和数据，拒绝早期数据后最多重发一次，每条流最多 64 KiB，含请求头。

两端通过 `security` 块配置伪装与混淆，通过 `security.type` 在结构上互斥（默认 `none`）：两端可设 `security: { type: obfs, config: { type: salamander, password: ..., max-packet-size?: 1208-65507 } }`（两端需使用相同口令）；仅入站支持 `security: { type: masque, config: ... }`，其中 `config.type` 可选 `404`（默认）、`string`、`file`（静态目录，带路径穿越防护与 `index.html`）或 `proxy`（支持 HTTP/HTTPS/Unix 套接字、上游连接复用，遵循 RFC 9114 拒绝 `Upgrade` 头）。出站 `ports` 配合 `hop-interval` 每次跳跃同步轮换本地临时 UDP 套接字，入站 `hop-ports` 额外监听。HY2 UDP 两端支持 Fullcone（入站按会话共享端点；出站让同一本地端点的数字 IP 目标共用会话，并保留真实回包来源；域名目标各用独立会话）。入站支持 `tls.certs` 多证书按 SNI 选择（精确 > 单层通配符 > 首项回落）、自定义 `tls.alpn` 及 `tls.client-ca-file` / `tls.client-ca` 双向认证（mTLS）；出站支持自定义 `alpn`、`client-cert*` / `client-key*`（mTLS）、Base64 `ech-config`（标准 ECH），默认验证证书，`disable-cert-verify: true` 与 `ca` 互斥，`pin-sha256` 钉住叶证书。未实现项包括跨进程 0-RTT 票据持久化、服务端 ECH、HY2 内层 Mux（smux）与其他 finalmask 伪装。完整示例见 [Linux 配置](../examples/linux.yaml)。

以下片段追加到相应的私有节点中。完整字段和作用范围见 [HY2](../crates/hy2/README.md) 和 [VLESS dirtls](../crates/dirtls/README.md)。

```yaml
type: hy2
enable-zero-rtt: false
quic:
  congestion: bbr
  bbr-profile: standard
  max-idle-timeout: 30
  keep-alive-period: 10
```

```yaml
type: vless
transport:
  type: dirtls-reality-vision
  config:
    # REALITY/DirTLS 字段与 vision-seed 均位于 transport.config
    vision-seed:
      regular-min: 8
      regular-max: 16
      long-min: 16
      long-max: 32
      delay-min-ms: 0
      delay-max-ms: 1
      interval-ms: 1
      packets: 2
      scheme: ['0=128-256', 'stop=2']
```

`transport.config` 中非必填项可省略。`flow` 与 `vision-seed` 只在 `dirtls-reality-vision` / `reality-vision` 传输模式中有效。入站用户可通过 `users[].transconf-override` 覆盖 `flow` 与 `vision-seed`（整体覆盖入站默认值）。顶层 `flow`/种子、用户级顶层 `flow`/`security`/`security-override`、顶层 `tls` 与 `security` 以及其他不支持的类型会在检查时被拒绝。`transport.type` 还支持 `tls`、`ws`、`wss`、`adtp-udp`、`adtp-ftcp-mimic`、`adtp-ftcp-tun` 与 `tcp`（省略 `transport` 时默认 `tcp`）：其中 `tls` 模式在 `transport.config` 内填入站 `certs`/`alpn`/`client-ca*` 或出站 `server-name`/`ca*`/`disable-cert-verify`/`alpn`/`client-cert*`/`client-key*`/`ech-config`；`ws` 模式在 `transport.config` 内填 `path`/`headers`/`max-early-data`/`early-data-header-name`；`wss` 模式在 `ws` 字段基础上通过 `transport.config.tls` 开启 TLS；`adtp-udp`（标准 UDP 封装）、`adtp-ftcp-mimic`（内置 eBPF TCX/XDP 零拷贝 Fake-TCP，可选 `ebpf-iface` 与 `ebpf-object: built-in | <path>`）与 `adtp-ftcp-tun`（内置用户态点对点 TUN + Netlink `nf_tables` NAT Fake-TCP，可选 `tun-name` 与 `tun-ip: IP/prefix`）共用 ADTP（Adaptive Datagram Transport Protocol）10 字节统一头 + `cid & 1` 双专用模式架构，默认 `mode: fec`（`cid & 1 == 0`，抛弃 BBR，由二维效用优化器 `UtilityOptimizer` + 连续挡位 `dial ∈ [-100, 100]` 驱动，默认 `dial: 0`，且在持续 0 丢包链路上即使 `dial: -100` 也会自动将 FEC 冗余收敛到约 0%），亦可显式设为 `mode: retransmit`（`cid & 1 == 1`，零 FEC 内存分配与零 `T_fec_grace`，仅用 RACK-TLP + `BBRv3`/`Copa`）。默认零加密 `cipher: none`（专为上层已加密的 SS2022 / VLESS 消除双重加解密与每包 16B Tag 开销；也可显式指定 `auto` / `auto-fast` / `chacha20-poly1305` / `aes-128-gcm` / `chacha8-poly1305` / `chacha12-poly1305` / `chacha8-lite`），`psk`/`psks` 在 `cipher: none` 时为可选项（支持 64 位十六进制、Base64 或 32 字节数组：配置后仅在握手扩展区执行轻量 16B BLAKE3 MAC 鉴权防公网扫描与冒充建链，数据面仍零加密、零 Tag；省略时握手与数据面均零加密；显式开启加密套件时仍必须配置非空 PSK），并可配置 `mode`（`fec`/`retransmit`）、`dial`（`-100..=100`）、`enable-zero-rtt`/`allow-zero-rtt`、`fec`（含 `fixed-k` 默认 `10`、`fixed-m` 默认 `3`）、`congestion`、`mtu` 与节点级 `perf` 覆盖（出站不支持自身配置 `dialer-proxy`，但允许下游节点通过 `dialer-proxy` 指向 ADTP 节点）；以上标准模式均支持 VLESS 后量子加密，且禁止设置 `flow` 或 REALITY/DirTLS 字段。

出站 `transport.config.flow` 默认 `xtls-rprx-vision-udp443`，支持通过 UDP/443 代理 HTTP/3。显式指定 `xtls-rprx-vision` 会拒绝 UDP/443。入站使用 `xtls-rprx-vision`。`enable-udp: false` 关闭该节点的 UDP 转发。

VLESS `dirtls-reality-vision` 模式的所有 REALITY / DirTLS / Vision 专属参数均收口在 `transport.config` 下（节点顶层仅保留 VLESS 公共字段）。出站 `transport.config` 默认启用 `enable-x25519mlkem768`，`client-fingerprint` 仅支持 `chrome`（Chrome 155），省略时默认使用 `chrome`，可选 `mldsa65-verify` 验证服务端 ML-DSA-65 证书扩展与 `flow`；出站 `encryption` 与入站 `decryption` 除 `none` 外均支持 Xray v26 的 VLESS 后量子加密（`mlkem768x25519plus`，含 `native`/`xorpub`/`random`、`1rtt`/`0rtt`、服务端票据 TTL、自定义 padding 与 X25519/ML-KEM-768 密钥链）。入站 `transport.config` 包含 `private-key`、`short-id`/`short-ids`、`splice-secret`、`target`、单值 `server-name` 或多域名 `server-names`（互斥，普通 REALITY 证书与回落使用实际命中的域名），可选 `flow`、`mldsa65-seed` 与 `ver-limit`（`{ enable, min, max }`，`enable` 默认 `true`；这三项与 `mldsa65-verify` 只作用于普通 REALITY 握手，ECH 拼接与原地升级不受其约束，版本不符的连接透明回落）；并支持 `xver`（`0`/`1`/`2` PROXY protocol，同时作用于回落与借证书建连）与 `fallbacks`（每项支持 `name`/`alpn`/`path`/`dest`/`xver` 及每条回落独立限速 `rxcap`/`txcap`，后者支持 `after`/`rate`/`burst-rate` 与可读单位如 `64 KiB`、`1 MiB/s`、`16 Mbps`）。两端可选 `enable-tfo: true`，仅 Linux 和 Android 支持。TLS 1.2 和 HelloRetryRequest 可在同一 TCP 连接上升级，失败时回落。Linux 下经由 `tproxy`、TUN `enable-auto-redirect` 或 `socks5`/`mixed` 等内核 TCP 入站直连 `dirtls`（无 `dialer-proxy` 与账号配额）时，客户端侧同样启用两阶段 `splice(2)` 零拷贝（下行立即切入，上行经 `guard::Tracker` 判健康后切入，并兼容嗅探）。出站 `xudp-reuse-mode` 可选 `source`（默认，按源、账号和入出站复用隧道，IP 与首个活跃域名共享）或 `multi-session`（基于多 `SessionID` 复用的隧道池，配合 `xudp-max-sessions` 设定单隧道会话上限，默认 `16`）。详见 [dirtls](../crates/dirtls/README.md)。

### HY2 Brutal

入站和出站共用 `quic` 结构，`congestion` 默认 `bbr`（省略时启用 `bbr` 并允许配置 `bbr-profile`，拒绝 `brutal` 块）。在 `quic.brutal` 中，`up` 始终指本端发出的速率，`down` 指本端愿意接收的速率。示例中客户端向服务器最多按 16 Mbps 调度，反向按 32 Mbps 调度，另有可选的丢包补偿。

```yaml
# 客户端节点
quic:
  congestion: brutal
  brutal:
    up: 64 Mbps
    down: 32 Mbps
    disable-loss-compensation: false
```

```yaml
# 服务端节点
quic:
  congestion: brutal
  brutal:
    up: 48 Mbps
    down: 16 Mbps
```

- `brutal` 至少填一个方向。认证时用 `Hysteria-CC-RX` 通告接收字节数每秒。本端发送取本端 `up` 与对端 `down` 的较小值。任一缺失或对方通告 `auto`、零、无法解析的值时，该方向回落到 Quinn 标准 BBR。
- `force-brutal` 要求 `brutal.up`，始终按本端上行值调度。`brutal.down` 仍可通告给对端。`bbr-profile` 仅用于 `congestion: bbr`（含省略时的默认 `bbr`）。其他控制器拒绝 `brutal` 字段。
- 速率使用字符串。单位为 `bps`、`kbps`、`Mbps`、`Gbps`、`Tbps`，大小写均可，缺省按 bit/s。沿用 Xray 的 1024 进制，`1 Mbps` 为 131072 B/s。允许小数，配置下限为 `0.5 Mbps`。显式零、负数、越界或未知单位会被拒绝。省略对应字段表示该方向未设置。
- 默认按最近五个一秒桶的 ACK 和丢包数量补偿，至少需要 50 个样本，最高提高发送目标 25%。设置 `brutal.disable-loss-compensation: true` 可关闭。该速率用于 QUIC 发包调度，应用有效吞吐还受协议开销、RTT 和丢包影响。

### Shadowsocks

入站设置 `listen`，出站设置 `server` 和 `port`。两端支持 IPv4、IPv6 和域名目标。`enable-udp: false` 限定 TCP。UDP 有效期按空闲 120 秒计算。每个节点使用一个口令或密钥。

`ss` 与 `ss2022` 统一通过 `transport` 配置传输封装与插件（省略 `transport` 时默认 `type: tcp`，禁止任何顶层 `plugin` / `plugin-opts` 字段）：

| `transport.type` | 传输与插件语义 | `transport.config` 主要字段与约束 |
| :--- | :--- | :--- |
| `tcp`（默认） | 原生 TCP（`enable-udp: true` 时入站同时监听同端口原生 UDP） | 空对象或省略 |
| `tcp-plug-obfs` | 内置进程内 `simple-obfs` HTTP/TLS 混淆 | `mode`（`http` 默认 \| `tls`）、`host`、`uri`（默认 `/`）；支持对象或 SIP003 分号字符串 |
| `ws-plug-v2ray` | 内置进程内 `v2ray-plugin` WebSocket/WSS | `mode: websocket`、`host`、`path`（默认 `/`）、`tls`（默认 `false`）、`headers`、`skip-cert-verify`；服务端 `tls: true` 时填 `certificate` 与 `private-key` |
| `tcp-plug-sip003` | 外部独立子进程 SIP003 插件 | 必填 `plugin: <可执行程序>`，可选 `opts`；与 `interface-name`、`bind-address`、`dialer-proxy` 互斥 |
| `adtp-udp` | ADTP 标准 UDP 封装（跨平台免特权，仅占 UDP 端口） | 完整 ADTP 配置（`cipher`、`psk`/`psks`、`mode`、`dial`、`fec`、`congestion`、`mtu`、`perf` 等，详见 [ADTP 规范](adtp.md)） |
| `adtp-ftcp-mimic` | ADTP 内置 eBPF TCX/XDP 零拷贝 20B Fake-TCP（需 `CAP_BPF + CAP_NET_ADMIN`） | 除通用 ADTP 字段外，支持 `ebpf-iface`（默认按路由自动探测）与 `ebpf-object`（默认 `built-in` 使用内嵌 `adtp_mimic.o`，或填自定义 `.o` 路径） |
| `adtp-ftcp-tun` | ADTP 内置点对点 `/30` TUN + 纯 Rust `nf_tables` NAT Fake-TCP（需 `CAP_NET_ADMIN`） | 除通用 ADTP 字段外，支持 `tun-name`（默认自动命名）与 `tun-ip`（形如 `'100.127.250.1/30'`，禁止 `0.0.0.0`，斜杠前赋给内核 TUN、相邻主机 IP 供用户态 Fake-TCP 栈使用，省略自动分配） |

启用 `adtp-*` 时入站仅绑定对应 ADTP 载体端口而不额外绑定原生 SS UDP 端口；出站在 `enable-udp: true` 时默认自动开启 `udp-over-tcp` v2（显式关闭 `udp-over-tcp: false` 会报错），并禁止 ADTP 节点自身设置 `dialer-proxy`（下游节点仍可通过 `dialer-proxy` 链式经由 ADTP 节点出站）。出站 `server` 为域名时，`ss`/`ss2022` 与 `vless` 的全部 `adtp-*` 传输均自动经引擎 `proxy-ns` 解析并按 30 秒 TTL 缓存及故障重解析。

```yaml
# SS2022 over ADTP 出站示例（ADTP 默认 cipher: none，避免与 SS2022 双重加密）
outbounds:
  - name: ss2022-adtp
    type: ss2022
    server: 198.51.100.10
    port: 443
    cipher: 2022-blake3-aes-128-gcm
    password: <16-byte-base64-key>
    transport:
      type: adtp-udp  # 可选 adtp-udp | adtp-ftcp-mimic | adtp-ftcp-tun
      config:
        # mode 默认为 fec（cid & 1 == 0，UtilityOptimizer + dial 驱动）；显式设为 retransmit（cid & 1 == 1）启用零 FEC 极简重传模式
        mode: fec
        # dial ∈ [-100, 100]，默认 0（仅限 mode: fec 纠错模式；在 retransmit 模式下设非零值会被拒绝）
        dial: 0
        # congestion 仅限 mode: retransmit 重传模式（在 fec 模式下自定义会被拒绝），可选 algo: auto / bbr3 / copa / brutal / brutal-guarded
        # congestion: { algo: bbr3 }
        # max-streams: 256  # 单 ADTP 连接并发流上限（多流复用）
        # max-pool-connections: 1  # 出站 ADTP 连接池上限
        # path-cache-capacity: 256  # 按对端 IP 缓存历史路径参数条数（0 关闭）
        # path-cache-ttl-secs: 1800  # 历史路径缓存有效期（秒）
        # cipher 默认为 none（零数据面加密与零 16B Tag 开销）；如需传输层加密可设为 auto / auto-fast / aes-128-gcm / chacha20-poly1305 / chacha12-poly1305 / chacha8-poly1305 / chacha8-lite
        # psk 在 cipher: none 时可选：配置后仅用于握手扩展区 BLAKE3 MAC 防公网扫描，数据面仍零加密
        psk: <64-hex-or-32-byte-base64-psk>
        enable-zero-rtt: true
```

| type | cipher | password | 兼容性说明 |
| --- | --- | --- | --- |
| `ss` | `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305` | 非空口令 | 标准 SIP004 |
| `ss` | `none`、`plain` | 任意或空字符串 | 零加密地址帧（建议配合 `transport.type: adtp-*` 的 `psk` 或传输层 `cipher` 使用） |
| `ss` | `chacha8-lite`、`chacha8-ietf-poly1305`、`chacha12-ietf-poly1305` | 非空口令 | **仅 Calibox 互通，不向后兼容标准 SS**（无 AES/AVX2 硬件加速弱 CPU 高速加密） |
| `ss2022` | `2022-blake3-aes-128-gcm` | Base64 编码的 16 字节密钥 | 标准 SIP022 |
| `ss2022` | `2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305` | Base64 编码的 32 字节密钥 | 标准 SIP022 |
| `ss2022` | `2022-blake3-none` | Base64 编码的 16 或 32 字节密钥 | **仅 Calibox 互通**（SIP022 头部完整加密 + ±30s 防重放 + 目标地址隐藏，数据面零加密，适合中转→落地） |
| `ss2022` | `2022-blake3-chacha8-lite`、`2022-blake3-chacha8-poly1305`、`2022-blake3-chacha12-poly1305` | Base64 编码的 16 或 32 字节密钥 | **仅 Calibox 互通，不向后兼容标准 SS2022**（无 AES 硬件加速弱 CPU 高速加密） |

> **注意**：`chacha8-*` 与 `chacha12-*` 系列算法专为不支持 AES-NI / ARMv8-Crypto 硬件加速的机器优化，属于 Calibox 私有扩展，**不能向后兼容标准 Shadowsocks / Shadowsocks-2022 实现**，两端必须均为 Calibox。

`--check` 校验协议与算法配对、端口和密钥长度。SS2022 要求双方时钟同步。可选传输参数见 [SS 配置](../crates/ss/README.md)和 [Linux 模板](../examples/linux.yaml)。

## DNS

```yaml
dns:
  listen: '127.0.0.1:11053'
  enable: true
  enable-ipv6: true
  mode: fake-ip
  prefer: default
  enable-dns-hijack: false
  core-ns:
    - 223.5.5.5
    - tls://1.1.1.1:853?sni=cloudflare-dns.com
  ns:
    - https://dns.google/dns-query
    - tls://dns.alidns.com:853
    - quic://dns.adguard-dns.com:853
  proxy-ns:
    - tls://dns.alidns.com:853
  update-ns:
    - tls://dns.alidns.com:853
  fake-ip:
    ipv4-range: [198.18.0.0/15]
    ipv6-range: ['2001:2::/64']
    mode: random
  cache:
    algorithm: reject
    ttl: 60
    retention: 86400
    enable-sliding: true
    capacity: 65536
  hosts:
    enable: false
    enable-system: false
    enable-config: true
    entries:
      demo.test: [127.0.0.1, '::1']
```

`dns.fake-ip-filter` 默认为空。`['printer.lan', '*.office.example', '+.home.arpa']` 分别匹配完整名称、一层子域、后缀本身及任意层子域，忽略大小写和末尾根点。hosts 优先，命中后从已配置的 `dns.ns`（未配置时使用系统解析器）取得真实 IP，解析失败返回 SERVFAIL。未命中时沿用 Fake-IP 分配流程（非 A/AAAA 查询如 HTTPS/SVCB/TXT 在未命中 `fake-ip-filter` 时直接返回空 NOERROR，不向上游 `ns` 泄露）。过滤器对独立 DNS 监听、53 端口接管和面板查询使用同一套规则。`POST /cache/dns/flush` 清理普通解析缓存与上游引导缓存，清除 Fake-IP 租约请调用 `POST /cache/fakeip/flush`。

`dns.ns` 默认为空（沿用系统解析器），支持 `udp://`（或裸 IP/`IP:port`，收到 `TC=1` 自动回退 TCP）、`tcp://`、`tls://`（DoT）、`https://` / `http://`（DoH，默认路径 `/dns-query`）、`quic://`（DoQ）和 `system`。TLS 类地址支持可选查询参数 `sni`、`ca`（相对 YAML 所在目录解析）和 `skip-cert-verify`。配置多个上游时，在支持该记录类型的上游间并发查询并取首个非 `SERVFAIL` 结果。`system` 只参与 IN 类 A/AAAA 查询。`dns.core-ns` 仅允许 IP 或 `system`，用于解析 `ns`、`proxy-ns` 和 `update-ns` 中的域名，避免引导环路。

`dns.proxy-ns`（可选，格式同 `ns`）用于直拨 HY2 和 VLESS（DirTLS）节点的 `server` 域名，IP 地址跳过解析。留空时按 `ns`、`core-ns`、系统解析器的顺序选择可用配置。`dns.update-ns`（可选，格式同 `ns`）专门用于核心、Geo 与 UI 更新请求（`config.updates.*`），留空时按 `ns`、`core-ns`、系统解析器回退。`dns.interface-name`（可选，长度 `1..=15` 字节）将 DNS 上游查询（UDP/TCP/DoT/DoH/DoQ 及 `core-ns` 引导）绑定到指定出站网卡（Linux/Android `SO_BINDTODEVICE`）。即使 `dns.enable: false`，节点直拨和更新请求仍会使用对应配置的 DNS。每个引擎独立持有解析器，热重载或回滚时随引擎切换。DirTLS 每次直拨和重拨都调用该解析器，可命中缓存。经 `dialer-proxy` 拨号时，两种协议都把原域名交给上游。详见 [DNS 上游传输](../crates/dns/README.md)。

`enable` 默认开启，`enable-dns-hijack` 默认关闭。`mode` 目前只支持 `fake-ip`。升级旧配置时把模式字段改为 `mode`。需要沿用 TUN 接管 53 端口的行为时显式写 `enable-dns-hijack: true`。

| `enable` | `enable-dns-hijack` | 独立 DNS 监听和 Fake-IP 反查 | 从代理入站或 TUN 进入核心的 TCP/UDP 53 |
|---|---|---|---|
| `true` | `false` | 开启 | 按原目的地址走路由规则 |
| `true` | `true` | 开启 | 交给内置 DNS，和独立监听共用 Fake-IP 映射 |
| `false` | `false` | 关闭 | 按原目的地址走路由规则，本机应用沿用系统解析 |
| `false` | `true` | 关闭 | 截获后查询配置的上游，未配置时使用系统解析器，A/AAAA 返回真实地址 |

显式发往 `listen` 的查询由开启的内置 DNS 应答；`dns.enable: true` 时，发往 TUN 接口地址及其点对点对端地址（如 `172.19.0.1:53` / `172.19.0.2:53`）的 TCP/UDP 53 流量也会自动交给内置 DNS 处理。普通连接在启用时先反查 Fake-IP，再按原始域名选路。关闭后跳过反查。域名目标交给命中的节点。拦截范围是进入 calibox-core 的明文 TCP/UDP 53 流量。绕过所有入站的 DNS 由系统处理。`GET /configs` 在 `dns` 下展示生效配置，省略数据库路径和 hosts 条目。`nameserver` 概念对应 `ns`、`core-ns`、`proxy-ns` 和 `update-ns` 四组上游地址，URL 只展示协议、主机和显式端口。

### 双栈地址池

`dns.enable-ipv6` 默认 `true`。A 使用 `fake-ip.ipv4-range`，AAAA 使用 `fake-ip.ipv6-range`。两者都接受同族 CIDR 数组，省略时使用示例中的默认值。空数组停用该地址族的 Fake-IP 分配，至少保留一个可用地址池。`random` 对新地址随机抽取，`sequential` 按各数组顺序分配。有效租约重复查询复用原地址。

`dns.prefer` 默认为 `default`，DIRECT 使用返回顺序。设为 `ipv4` 或 `ipv6` 后，指定地址族优先，族内顺序保持。TCP 依次尝试候选地址，UDP 使用首个候选。代理节点接收原始域名，自行决定解析顺序。

`dns.enable-ipv6: false` 时内核处理的 AAAA 返回 `NOERROR` 空应答，包括 hosts 和截获后交给本机的查询。DIRECT 解析域名时只用 IPv4。控制器显示 `prefer: default` 和 `ipv6-range: []`。显式 IPv6 目标仍走常规路由。

### 静态解析

开启 `dns.hosts.enable` 后，`enable-config` 和 `enable-system` 分别选择 `entries` 和系统 hosts。默认仅选择配置来源。启动时读取一次系统文件，Linux 使用 `/etc/hosts`，Android 使用 `/system/etc/hosts`。修改后需重启。`entries` 的值可以是单个 IP 或地址数组。按完整域名匹配，忽略大小写和末尾的点。配置按域名整体覆盖系统记录。已命中域名缺少所查地址族时返回空应答。未命中才分配 Fake-IP。

hosts 直接返回真实 IP，客户端后续按 IP 连接时使用 IP 路由规则。DIRECT 收到域名时先查同一张表，未命中按上游配置解析。网络上游的地址缓存最多保留 30 秒，受应答链最短 TTL 限制，TTL 为 0 时仅用于当前查询。`dns.enable: false` 时截获查询跳过内置 hosts 表。系统解析器仍按本机 NSS 配置处理 hosts。

### 租约缓存

`dns.cache.algorithm` 在活跃域名达到 `capacity` 时生效。`reject` 默认拒绝新域名，`fifo` 淘汰最早分配的域名，`lru` 淘汰最久未使用的域名，`lfu` 淘汰访问次数最少的域名，同次数优先淘汰最久未使用的域名。DNS 分配、复用和成功反查都算访问。淘汰会立即停止旧地址的反查，保留地址至租约过期。若新地址分配失败，整个操作回滚并返回 `SERVFAIL`。

`ttl` 和 `retention` 单位为秒，满足 `0 < ttl <= retention`。DNS 命中会续期，`enable-sliding` 控制反查续期。指定 `database: leases.sqlite` 可持久化租约和隔离地址。升级配置时将原 `range` 按地址族拆成两个数组，并将原 DNS 下的 `ttl`、`retention`、`capacity`、`sliding`、`database` 移到 `dns.cache`。详见 [DNS 生命周期](../crates/dns/README.md)。

## Sniffer（协议嗅探）

```yaml
sniffer:
  enable: true
  enable-parse-pure-ip: true
  enable-force-dns-mapping: true
  enable-override-destination: true
  timeout: 100
  sniff:
    http:
      ports: [80, 8080-8880]
      enable-override-destination: false
    tls:
      ports: [443, 8443]
    quic:
      ports: [443, 8443]
  force-domain:
    - '+.v2ex.com'
  skip-domain:
    - '*.push.apple.com'
  skip-src-address:
    - 192.168.0.3/32
  skip-dst-address:
    - 192.168.0.4/32
```

- `enable` 默认 `false`。未显式配置 `sniff` 时默认启用 `http`（`80`、`8080-8880`）、`tls`（`443`、`8443`）与 `quic`（`443`、`8443`）；显式配置 `sniff` 时仅启用已声明且端口非空的协议。
- `enable-parse-pure-ip`（默认 `true`）控制是否嗅探纯 IP 目标，`enable-force-dns-mapping`（默认 `true`）控制是否对 Fake-IP 还原后的域名继续嗅探。`force-domain` 强制嗅探命中域名，`skip-domain` 同时跳过入站与嗅探结果中的命中域名（支持精确、`*.` 单层与 `+.` 后缀模式），`skip-src-address` / `skip-dst-address` 跳过指定源/目的 IP 或 CIDR。
- `enable-override-destination`（默认 `true`）控制是否用嗅探域名覆盖出站目标，各协议可单独设置。设为 `false` 时，域名只参与选路，出站沿用原始 IP 或还原后的域名。原始真实 IP 仍可参与 IP 规则，按规则顺序取首个命中。`/connections` 的 `metadata.host` 显示实际出站目标，`metadata.sniffHost` 显示嗅探域名，未命中时为空字符串。
- `timeout`（默认 `100` ms，范围 `1..=10000`）从进入 TCP 嗅探起计时，后续分片共用同一截止时间。TCP 最多缓冲 16 KiB，HTTP/1.x 在前 8 KiB 中查找 Host。超时、达到上限仍无法识别、协议不匹配或提前半关闭时按原目标选路，缓冲数据按序转发一次。服务端先发的协议可能增加一次等待。
- UDP 会话可缓冲最多 4 个初始数据报（受 `sniffer.timeout` 限制）以重组跨包的 QUIC v1/v2 Initial CRYPTO 帧与 ClientHello；命中、判定不匹配、达到包数上限或超时后按选路结果建立会话并按序转发全部缓冲包，后续包沿用该出站。TCP 和 UDP 的 DNS 接管均优先于嗅探。
- 对符合嗅探条件的 TCP 连接，入站可先向客户端确认建连，再根据首包选路。此时拒绝规则或拨号失败会关闭已确认的连接。

## 路由与策略组

[Fake-IP 参数和生命周期](../crates/dns/README.md) 说明如何选择双栈、过期、滑动续期和持久化。顶层 `route` 是必填的非空规则列表。按顺序取首条命中，未命中则拒绝。还原为域名后，目标 `GEOIP`、`IP-CIDR` 缺少真实 IP 时跳过，域名匹配使用 `DOMAIN` 系列和 `GEOSITE`。`data-dir` 指向本地 DAT、MMDB 或规则集目录。进程查找失败时继续匹配后续规则。[规则类型与格式](../crates/route/README.md)

`select` 默认选 `proxies` 中第一项，成员可引用其他组。缺失引用或环导致启动失败。控制器切换只影响新建的 TCP 连接与 UDP 会话，选择实时写入 `data-dir/select.db`（WAL 模式，首次自动迁移旧 `data-dir/selections.json`），写入失败保留旧选择。启动或重载时恢复仍在组内的成员，失效记录退回第一项。

### LuaJIT 选路

```yaml
config:
  data-dir: .
route:
  - DOMAIN,localhost,DIRECT
  - LUA,choose.lua,process,DIRECT
  - MATCH,REJECT
```

将以下内容保存为 `choose.lua`，路径相对 `data-dir`，也可使用绝对路径。`LUA` 作为顶层规则按声明顺序执行。`--check` 和启动都会读取 UTF-8 源码、执行文件并检查返回的函数，静态目标必须存在。替换脚本后重启生效。

```lua
return function(f)
    if f.host == 'example.org' then return 'DIRECT' end
    if f.process_name == 'client' and f.network == 'tcp' then return true end
    return nil
end
```

- `LUA,文件,目标` 使用常规流信息。`host` 是 Fake-IP 还原后的域名或地址，`ip` 为可用的目标 IP 字符串，`port`、`source_port` 为数字，`source_ip`、`inbound`、`network` 为字符串，网络取 `tcp` 或 `udp`；若入站已通过认证且存在用户名 / ID，还会传入字符串字段 `user` 与 `user_id`（无则 `nil`）。
- `LUA,文件,uid,目标` 请求 `uid`。`LUA,文件,process,目标` 另请求 `process_name` 和 `process_path`。进程查询按整个路由表的最高需求执行，缺失值为 `nil`。
- `true` 命中本行目标，非空字符串按出站名或策略组解析，`false` 和 `nil` 继续下一条。脚本异常、非法返回、未知动态目标或无命中会拒绝此次请求。动态返回只在运行时验证。每个 TCP 连接、UDP 会话只选路一次。
- 只加载可信的本地脚本。无 `LUA` 规则时不创建 VM。每个路由器共用一个进程内 LuaJIT VM，按规范路径缓存闭包。调用在阻塞线程执行，同一 VM 串行进入，闭包状态可跨请求保留。提供基础函数、`math`、`string`、`table`、`bit` 和 `jit_version`，省略 `io`、`os` 和 `require`。没有执行时间或内存配额，死循环会阻塞脚本选路。

## Android

在 Linux x86-64 主机安装 Rust 的 `aarch64-linux-android` 目标，将 `ANDROID_NDK_HOME` 指向 NDK。以下命令在工作区根目录执行，使用 API 29 链接器，已在 Android 15 ARM64 真机上验证。

```sh
ndk="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CC_aarch64_linux_android="$ndk/aarch64-linux-android29-clang"
export AR_aarch64_linux_android="$ndk/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
mkdir -p target
cat > target/luajit-library.mk <<'MAKE'
ifneq ($(findstring luajit-build/src,$(CURDIR)),)
.DEFAULT_GOAL := libluajit.a
endif
MAKE
export MAKEFILES="$PWD/target/luajit-library.mk"
export TARGET_AR="$ndk/llvm-ar rcus"
cargo rustc --locked --bin calibox-core --target aarch64-linux-android -- \
  -C link-arg="$("$CC_aarch64_linux_android" --print-libgcc-file-name)"
"$ndk/llvm-strip" -o target/calibox-core-android target/aarch64-linux-android/debug/calibox-core
adb push target/calibox-core-android /data/local/tmp/calibox-core-android
adb push examples/android.yaml /data/local/tmp/calibox-core-android.yaml
adb shell chmod 700 /data/local/tmp/calibox-core-android
adb shell /data/local/tmp/calibox-core-android --check -c /data/local/tmp/calibox-core-android.yaml
adb shell /data/local/tmp/calibox-core-android -c /data/local/tmp/calibox-core-android.yaml
```

客户端手动指定 SOCKS5 `127.0.0.1:17891`，需要内置 DNS 时向 `127.0.0.1:11053` 查询。SIGINT 和 SIGTERM 触发正常退出。Android CLI 在 `--check` 阶段拒绝 `proxy.tun` 和 `proxy.system-proxy`。APK 接入使用下文的 VpnService 共享库接口。

```yaml
route:
  - 'PROCESS-NAME,org.example.app:worker,REJECT'
  - 'PROCESS-NAME-REGEX,^org\.example\.app(:.*)?$,DIRECT'
  - 'UID,10123/110000-119999,REJECT'
  - 'MATCH,DIRECT'
```

- `PROCESS-NAME` 使用 Android Runtime 的进程名，通常为包名或带 `:worker` 等后缀的名称。自定义进程名可能与包名不同。`PROCESS-PATH` 匹配真实可执行路径，多个应用可能共用 `/system/bin/app_process64`。原生程序按可执行文件名匹配。
- `UID` 在 Linux 和 Android 上都匹配内核套接字 UID。十进制数值支持 `/` 分隔和闭区间。Android 多用户环境用完整 UID，共享 UID 的应用会命中同一条件。
- CLI 查询需要能读取本机连接表。进程名和路径还依赖目标进程的 `fd`、`cmdline` 或 `exe` 权限。普通 APK 受沙箱和 SELinux 限制，adb shell 的测试只覆盖同一 shell 用户。信息缺失时对应基础条件为假，仍可按可用 UID 或后续规则选路。示例的兜底为 `DIRECT`。

### VpnService 宿主

在上文 NDK 环境中执行以下命令。生成的 `libcalibox.so` 可由 ARM64 宿主通过 JNI 加载。C 声明见 [calibox.h](../include/calibox.h)，可运行的宿主测试见 [vpn_host.c](../tests/interop/vpn_host.c)。

```sh
cargo rustc --locked --lib --crate-type cdylib --target aarch64-linux-android -- \
  -C link-arg="$("$CC_aarch64_linux_android" --print-libgcc-file-name)"
"$ndk/llvm-strip" -o target/libcalibox.so target/aarch64-linux-android/debug/libcalibox.so
```

1. 在 APK 取得 VPN 授权后，由 `VpnService.Builder` 设置地址、路由、DNS、与 `proxy.tun.mtu` 一致的 MTU（如 1420）和非阻塞模式，调用 `establish()`。展开 [Android 示例](../examples/android.yaml) 的 `proxy.tun`，`inbound` 引用已声明入站。支持 `smoltcp`、`mixed` 和 `system` 栈：`mixed`/`system` 需要非回环 TUN 地址且会跳过 `SO_BINDTODEVICE`，推荐使用 `/30`（IPv4）与 `/126`（IPv6）子网（如 `172.19.0.1/30`、`fdfe:dcba:9876::1/126`）并确保该子网路由进入 VPN，使内核回包回到 `tun_fd`。保持 `enable-auto-route: false`、`route-exclude-address: []`，省略 `proxy.system-proxy`。排除网段由宿主设置。将被截获的 DNS 地址路由进 VPN，并按需启用 `enable-dns-hijack`。系统解析器的套接字由平台管理，宿主需确保其上游解析使用底层网络。
2. 建立停止管道，在独立线程调用 `calibox_run_v1(path, tun_fd, stop_read_fd, &host)`。每个库实例同时运行一个核心。传入 UTF-8 配置路径、原始 IP 描述符和管道读端。调用期间保持两个原始描述符有效，核心只关闭自己的副本。
3. `protect` 对收到的借用描述符调用 `VpnService.protect(fd)`，成功返回 1，失败返回 0，核心将中止该出站。`resolve_uid` 可将协议号及原始源、目标端点传给 Android 10+ 的 `ConnectivityManager.getConnectionOwnerUid`。`resolve_package` 可使用 `PackageManager.getPackagesForUid`，歧义时返回 0。`UID` 使用数值结果，`PROCESS-NAME` 使用返回的 UTF-8 包名。宿主不提供进程路径或子进程后缀。缺失归属时相应条件无法命中。
4. 回调可并发执行。JNI 层要将 Rust 工作线程附加到 JVM，并保证对象引用有效。向停止管道写一个字节，等待阻塞入口返回，再关闭原始 fd。如果提供 `release`，每次传入非空回调表都调用一次，包括启动失败。返回码和缓冲区约定见头文件。当前提供核心和 C ABI，APK 负责 JNI、VPN 授权与服务生命周期。

## 平台接入

以下 TUN 和 GNOME 系统代理配置适用于 Linux。

```yaml
proxy:
  tun:
    inbound: local-socks
    stack: mixed
    enable-auto-route: true
    routing-mark: 2026
    route-exclude-address: [172.31.0.0/16, 'fd31::/64']
    device: calibox0
    addresses: [172.19.0.1/32, 'fd00:19::1/128']
  system-proxy:
    inbound: local-http
```

两个模块可分别省略。启用时 `inbound` 必须引用已声明的入站。TUN 把该名称写入 `Flow.inbound`，直接交给引擎，路由可用 `IN-NAME` 匹配。TUN 设备地址必须在 Fake-IP 池外。设备需要 `/dev/net/tun` 和 `CAP_NET_ADMIN`。DNS 拦截由根引擎的 `dns.enable-dns-hijack` 统一控制。详见 [TUN](../crates/tun/README.md)。

`proxy.tun.stack` 在启动时选择协议栈。省略时使用 `smoltcp`。`GET /configs` 的 `tun.stack` 和 `tun.device` 显示启用的配置。

| `stack` | TCP | UDP |
|---|---|---|
| `smoltcp` | Rust 用户态 smoltcp | Rust 用户态拆包和组包 |
| `mixed` | Linux 内核 TCP | Rust 用户态拆包和组包 |
| `system` | Linux 内核 TCP | Linux 内核 UDP |

`system` 和 `mixed` 至少需要一个 TUN 单播地址。每个需要内核处理的地址族都要配置对应地址，并让目标路由指向该设备。仅用 IPv4 时可只配置 `172.19.0.1/32`。双栈时按示例加入 IPv6 地址，手动路由模式下需导入两个 Fake-IP 地址池。`dns.enable-ipv6` 单独控制 DNS 解析。当前用户态实现使用 Rust，`gvisor` 作为配置值会在 `--check` 时报错。三种模式均按源、目的 IP 和端口复用 UDP 会话，可连续发送和接收异步回包。默认空闲 60 秒释放 UDP 会话。

`mtu` 默认 1500，支持 1420，IPv4 最小 576、IPv6 最小 1280。栈支持双栈分片重组和出向分片。`forward-icmp` 默认 `blackhole`（`none` 等价丢弃），可设为 `proxy`（还原 Fake-IP 后按路由分流，由远端 `calibox-core` 落地节点或本地 `DIRECT` 发起真实 ICMP）、`direct`（本机带标记直发）、具体网卡名（如 `wlan0`，绑定该接口直发）或 `local`（本地协议栈合成 `ttl=64` 应答）。`max-tcp-sessions`、`max-udp-sessions` 默认分别为 8192、2048，设 0 取消对应会话限额。达到限额会记录节流告警。TCP 上限与透明重定向共享。

Linux `enable-auto-redirect` 经纯内核 `NETLINK_NETFILTER`（`nf_tables` 独立表 `inet calibox_auto_redirect`，支持 `NFT_TABLE_F_OWNER` 崩溃自动回收与无 `nft_fib_inet` 显式本机地址排除回退，并实时订阅 `NETLINK_ROUTE` 刷新网段排除集且不排除 `dns.fake-ip` 网段）接管 TCP。`enable-strict-route` 依赖 `enable-auto-route`，对未配置地址族安装不可达路由。`enable-auto-route-lan`（仅 Linux，默认 `false`，依赖 `enable-auto-route` 或 `enable-auto-redirect`）关闭对局域网直连子网的默认豁免（不再安装 `suppress_prefixlength 0` 规则，`enable-auto-redirect` 也不再自动排除本机直连子网），使所有 LAN 流量同样进入 TUN / 透明重定向。**警告：开启 `enable-auto-route-lan` 前必须先在 `route-exclude-address`（如 `192.168.1.1/32`、`fdxx::1/128`）或 `exclude-interface` 中提前排除网关及必要的管理网段，否则可能导致网关不可达、局域网入向回包异常或断网。**`exclude-interface` 可排除热点接口，`exclude-uid`、`exclude-uid-range` 接受 UID 和闭区间列表。macOS utun 和 Windows Wintun 使用 `smoltcp`，实际系统路由仍需在对应平台验证。详见 [TUN](../crates/tun/README.md)。

`proxy.tun.enable-endpoint-independent-nat` 默认 `false`。启用后，最终命中 `DIRECT` 的 UDP 流按来源 IP、端口和目标地址族共享一个出站套接字。映射存续期间可以接收新对端的报文：主目标为 Fake-IP 或域名时，主目标回包保留客户端原目的地址，仅第三方对端回包透传实际来源地址；每个目标仍独立选路、计量和占用一个会话，同源命中相同目标时回退到独立套接字，最后一个会话关闭时回收映射。DNS 截获和代理出站使用原有路径。上游 NAT 仍可能限制外部回包。

`enable-auto-route` 默认 `false`，由外部管理路由。设为 `true` 时使用纯内核 `NETLINK_ROUTE`（无需 `iproute2` 命令）按 `addresses` 的地址族在表 2026 建立默认路由，优先级 8800 的策略将未携带指定标记的流量送进 TUN（排除规则位于 8795–8798，Android 旁路锚点位于 8801；`dns.enable && dns.enable-dns-hijack` 开启时优先级 8798 自动对非 53 端口应用 `suppress_prefixlength 0`，使未打标的局域网 53 端口查询进入 TUN）。开启 `enable-auto-route-lan: true` 会移除 8798 规则并关闭 `enable-auto-redirect` 的直连子网自动排除，**必须提前排除网关或管理网段**。Linux 上启用 `dns.enable` 且检测到 `systemd-resolved` stub 时，通过原生 D-Bus 套接字自动将 TUN 对端 DNS、`~.` 与默认路由注册至 `systemd-resolved` 并监听其重启自愈；热重载通过 `TunCache` 复用活跃 TUN fd 与 link index。启用自动路由时 `addresses` 至少包含一个地址。`route-exclude-address` 仅在自动路由或自动重定向下可填非空数组，每项必须是唯一、非 `/0` 且无主机位的网络 CIDR（自动路由下需存在对应地址族的 TUN 地址）。例如上方配置使 `172.31.0.0/16` 继续按主表选路，`172.17.0.0/24` 由 TUN 接管。

`routing-mark` 默认 2026，允许 1–2147483647。选择本机空闲的标记。DIRECT、内置 DNS 上游和代理服务器连接使用此标记绕过自动路由，代理服务器换 IP 后也按套接字生效（单个出站亦可通过节点级 `routing-mark` 覆盖）。标记只针对这些连接，其他应用访问同一 IP 仍可进入 TUN。主路由表需要有真实上行。若 `dns.ns` 配置了 `system`（调用未打标的系统 `getaddrinfo`），在开启 TUN 与 `enable-dns-hijack` 时建议改为显式 IP / DoH / DoT / DoQ 上游以避免递归环路。

表 2026 或优先级 8795–8801 已占用时会清理残留规则与路由。`SIGKILL` 或崩溃可能留下规则与排除路由，重启前用 `ip -4 rule`、`ip -6 rule` 和相应地址族的 `ip route show table 2026` 核对归属。

GNOME 系统代理接受 `http` 或 `socks5` 监听地址。正常退出时恢复原设置。强制终止进程会跳过清理。详见 [Linux](../crates/linux/README.md)。

## 全局用户

顶层 `users` 每项以唯一 `name` 标识，可附唯一 `id`（字符串或非负整数，按字符串比较）。出站及 SS/SS2022 入站用 `user: alice`、`user: {name: alice}` 或 `user: {id: 7}` 引用（与协议内联凭据互斥）。HTTP(S)、SOCKS5、Mixed、HY2、VLESS 入站仅使用 `users` 列表（不支持单账号 `auth`/`password`/`uuid`/`user`），`users` 中可混用 `{user: alice}` 和各自的内联用户。SS 和 SS2022 每节点一个账号。

- HTTP(S) 和 SOCKS5 取 `username`（默认 `name`）及 `short-password`（缺省取 `password`）。
- HY2、SS 和 SS2022 取 `password`，SS2022 仍校验算法所需的密钥长度。
- VLESS 取 `uuid`。可选 `short-id` 必须符合节点的显式允许列表。每用户 `transconf-override` 可单独设置 `flow` 与 `vision-seed`。

`traffic-limit` 指定用户的上下行合计流量额度，省略时不限量。支持正整数字节（如 `1073741824`）或带单位的字符串（不区分大小写、允许空格与小数，如 `500 MB`、`1.5GiB`）：字节 `B`，十进制 SI 单位 `KB`/`MB`/`GB`/`TB`/`PB`（1000 进制），二进制 IEC 单位 `K`/`KiB`、`M`/`MiB`、`G`/`GiB`、`T`/`TiB`、`P`/`PiB`（1024 进制），纯数字字符串按字节解析；拒绝 0、负数、非法或溢出值。认证入站的 TCP 与 UDP 共用上下行合计额度，出站引用仅用于登录。TCP 可以使用最后一部分额度，UDP 按整包计量。`GET /users` 按名称返回 `id`、`name`、`upload`、`download`、`limit`、`remaining`、`active`。无限额的 `limit` 与 `remaining` 为 null。重载或进程内重启时，名称、ID、上限均相同的账号保留计量。进程退出后归零。

内核杂项配置字段 `data-dir`、`mode`、`log-level`、`find-process-mode`、`enable-persist-runtime-config`、`enable-save-test-history`、`enable-unified-delay` 与 `updates` 位于顶层 `config:` 块下；控制器与面板配置位于独立的顶层 `api:` 块下（`enable`、`listen`、`secret`、`ui`）。

## 本地 MITM、抓包与重写引擎

顶层 `mitm` 与 `capture` 块默认关闭；两者均关闭时，`relay_tcp` 走原有零拷贝直通路径，不引入额外开销。

```yaml
mitm:
  enable: false
  # ca-cert: ./mitm-ca.crt
  # ca-key: ./mitm-ca.key
  hosts: ['api.example.com', '*.debug.example.org']
  excluded-hosts: ['pin.debug.example.org']
  skip-cert-verify: false
  max-body-size: 4194304
  rewrite-rules:
    - '^https?://ads\.example\.com/.* - reject-dict'
    - '^https?://old\.example\.com/(.*) https://new.example.com/$1 302'
    - 'http-request ^https?://api\.example\.com/ header-add X-Debug Calibox'
    - 'http-response ^https?://api\.example\.com/ "vip":false "vip":true'
  # module-files: ['./modules/rules.sgmodule']

capture:
  enable: false
  max-entries: 500
  max-body-size: 65536
```

- `mitm.ca-cert` 与 `mitm.ca-key` 必须成对配置；省略时在 `data-dir` 自动生成并持久化 10 年期 ECDSA P-256 Root CA（`mitm-ca.crt` / `mitm-ca.key`，Unix 下私钥权限 `0600`），并可通过控制器 `GET /mitm/ca.crt` 下载安装。
- `mitm.hosts` 与 `mitm.excluded-hosts` 支持精确域名、`*.` 子域通配、`*` 后缀通配、全局 `*` 及 IP 字面量（大小写不敏感，自动去除端口与尾点）；`excluded-hosts` 始终优先于 `hosts`。
- `mitm.rewrites`、`mitm.rewrite-rules` 与 `mitm.module-files`（`.sgmodule` / `.conf`）支持 Surge / Loon / Quantumult X 语法：URL 动作支持 `reject`、`reject-200`、`reject-img`、`reject-dict`、`reject-array`、`302`/`307` 重定向（支持 `$1`/`$2` 捕获组并短路不连接上游）；Header 动作支持请求/响应 `header-add`、`header-replace`、`header-del`；Body 动作支持请求/响应正则替换，自动解压 `gzip`/`deflate`（受 `max-body-size` 上限防炸弹保护）并重算 `Content-Length`。
- 控制器接口：`GET /mitm/ca.crt`、`GET /capture/status`、`PATCH /capture/status`（动态切换 `capture_enabled` / `mitm_enabled`）、`GET /capture/requests`（支持 `q`/`host`/`mitm`/`rewritten`/`limit`）、`GET /capture/requests/{id}`、`DELETE /capture/requests` 与 `GET /capture/ws`（WebSocket 实时推送）。

## 控制器与面板（`api`）

`api.enable` 控制是否启用 HTTP/WS 控制器与面板服务（布尔值，默认 `false`）；启用时 `api.listen` 指定监听地址（默认 `127.0.0.1:19090`），非回环监听需设置非空 `api.secret`。`api.ui` 指定控制面板静态文件目录（相对配置文件所在目录解析，省略时不挂载前端）；配置后浏览器访问 `GET /ui/` 加载 `index.html` 与静态资源，支持无扩展名 SPA 路由回退，免除前端资源请求的 REST token 校验并拦截路径穿越与根目录外符号链接，而 REST/WS 接口仍受 `api.secret` 保护。示例在本机使用免认证回环地址，以下命令查询策略、临时拒绝新连接、恢复直连并清理 Fake-IP 映射。

```sh
curl -fsS http://127.0.0.1:19090/proxies/default
curl -fsS -X PUT -H 'Content-Type: application/json' -d '{"name":"REJECT"}' http://127.0.0.1:19090/proxies/default
curl -fsS -X PUT -H 'Content-Type: application/json' -d '{"name":"DIRECT"}' http://127.0.0.1:19090/proxies/default
curl -fsS -X POST http://127.0.0.1:19090/cache/fakeip/flush
```

`/version`、`/configs`、`/proxies`、`/rules`、`/connections` 和 `/traffic` 提供查询。`DELETE /connections/{id}` 取消单个 TCP 或 UDP 转发任务，未知 ID 返回 404。`DELETE /connections` 取消当前全部任务。任务退出时归并字节数。

`PATCH /configs` 接收 `mode`、`log-level`、`find-process-mode`、`sniffing` 和 `unified-delay` 的任意非空组合。所有字段通过校验后一次生效，未知字段或非法值返回 400。只影响新建会话；默认不持久化（重载或重启后恢复 YAML 配置），开启 `config.enable-persist-runtime-config: true` 后持久化到 `data-dir/config.db`。

- `GET /proxies/{name}/delay`、`GET /group/{name}/delay` 默认仅在内存中保留最近 10 次测速历史（测组时同时记录到该组与其解析后的叶节点）；开启 `config.enable-save-test-history: true` 后持久化到 `data-dir/history.db`。

- `GET /configs` 返回布尔值 `sniffing`（初始值取自 `sniffer.enable`）与当前 `log-level`（可选 `debug`、`info`、`warning`、`error`、`silent`，默认 `info`；未设置 `RUST_LOG` 时动态控制运行时日志过滤，并作为 `/logs` 省略 `level` 时的默认级别）。
- `rule`（默认）按 `route` 首次命中选路。`direct` 选 DIRECT。`global` 选 GLOBAL。未声明同名组或节点时，自动按配置顺序加入可见组、全部节点、DIRECT 和 REJECT。
- `find-process-mode` 支持 `always`（尝试为每条连接获取进程信息，启用控制器时默认）、`strict`（仅按规则需求查询，关闭控制器时默认）和 `off`（彻底关闭进程与 UID 查询）。权限不足时进程字段可能为空。

`PUT /configs` 传空对象或启动文件的 `path` 时重读磁盘，也接受 `{"payload":"<完整 YAML>"}` 临时替换。`POST /restart` 在进程内重新读取启动文件并重建服务。绑定失败时回滚。成功后旧连接与订阅关闭，运维响应附带 `Connection: close`。修改路由标记需重新启动进程。

`updates` 位于 `config.updates` 下，每个制品条目（`core`、`geoip`、`geosite`、`ui`，其中 `geoip` 与 `geosite` 必须成对配置）要求 `url`，仅允许 HTTPS 或回环 HTTP，支持最多 10 跳重定向（每一跳均校验目标 URL）。启动后各条目 `url` 固定（热重载禁止篡改下载源），但可通过 `PUT /configs`、`POST /restart` 或 `SIGHUP` 热更新自动更新开关与间隔。`updates.enable-auto`（默认 `false`）与 `updates.interval`（默认 `24h`，支持正整数秒如 `86400` 或带 `s`/`m`/`h`/`d`/`w` 单位时长字符串如 `'30m'`、`'6h'`、`'24h'`、`'7d'`、`'1h30m'`，范围 `1s..=365d`）定义后台定时自动更新策略；各条目内亦可通过 `enable-auto` 与 `interval` 单项覆盖全局默认值（`geoip` 与 `geosite` 若同时配置覆盖项必须一致；Android `VpnService` 模式下自动跳过 `core` 更新）。开启自动更新后，若目标文件缺失或磁盘修改时间已超期，启动完成后将立即拉取一次，随后按 `interval` 周期检查（下载内容与本地字节完全一致时跳过磁盘替换与路由表重建；网络异常失败按指数退避重试且不影响核心运行）。手动接口方面，`POST /upgrade` 替换 CLI 可执行文件，下次启动加载；`POST /upgrade/geo` 成对替换启动数据目录中的 GeoIP 与 GeoSite 并热重载路由表生效；`POST /upgrade/ui` 将 ZIP 解包并替换 `api.ui`（未配置时回落 `data-dir/ui`）目录。详见 [Web API](../crates/webapi/README.md)。


### 流量口径

`GET /connections` 的 `connections` 列出活跃 TCP 连接和 UDP 会话，`metadata.network` 区分两者。`chains` 首项为实际出站，随后从内到外列出策略组。`rule` 与 `rulePayload` 记录创建会话时命中的规则。`inbounds`、`outbounds` 按名称汇总 `upload` 和 `download`，包含已结束会话。`uploadTotal`、`downloadTotal` 是当前运行配置实例的总字节数。连接关闭或会话回收时移除明细，重启清零。切换策略组只影响新会话。

按成功交给出站的应用负载和从出站读回的应用负载计量。TCP 部分写按实际写入计，失败发送计零。排除握手、加密和封装开销。内置 DNS 监听和劫持在出站统计前处理，正常转发的 DNS 报文照常计量。`/traffic` 返回最近一次约一秒采样窗口的上下行字节增量，订阅者共享样本。
