# calibox-ss

Rust 2024 进程内 Shadowsocks 入站和出站。协议加解密使用 shadowsocks-rust 1.24.0，依赖同级的 calibox-transport。入出站注册器按 `type` 调用下列入口。

- `validate(kind, &config)` 校验入站配置。
- `serve(listen, name, kind, config, handler).await` 启动入站，把目标地址、源地址及入站名交给路由处理器。取消此 future 会中止所管理的连接与会话。
- `outbound(kind, config)` 构建 `Arc<dyn Handler>`。TCP 调用 `connect`，UDP 单次请求调用 `exchange`，长会话调用 `associate` 后反复 `send` 和 `recv`。

## 配置

外层传入 `kind`（即 `type`）以及监听地址、名称。下表列出全部合法组合，名称区分大小写，额外字段和别名均会报错。

| kind | cipher | password | 兼容性 |
| --- | --- | --- | --- |
| ss | aes-128-gcm | 非空口令 | 标准 SIP004 |
| ss | aes-256-gcm | 非空口令 | 标准 SIP004 |
| ss | chacha20-ietf-poly1305 | 非空口令 | 标准 SIP004 |
| ss | none / plain | 任意或空字符串 | **零加密裸地址帧**（建议配合 `transport.type: adtp-*` 的 PSK 鉴权或传输层加密使用） |
| ss | chacha8-lite | 非空口令 | **仅 Calibox 互通**（单连续 ChaCha8 密钥流 + 64-bit SipHash-1-3 帧 MAC，每块仅 10B 开销，零乘法、零 SIMD 依赖，专为无 AES-NI/AVX2 弱 CPU 设计） |
| ss | chacha8-ietf-poly1305 | 非空口令 | **仅 Calibox 互通，不向后兼容标准 SS**（面向无 AES-NI / ARMv8-Crypto 硬件加速设备，内置 64-bit `u128` Poly1305 加速） |
| ss | chacha12-ietf-poly1305 | 非空口令 | **仅 Calibox 互通，不向后兼容标准 SS**（面向无硬件加速设备，12 轮安全余量更高） |
| ss2022 | 2022-blake3-aes-128-gcm | 16 字节随机密钥的标准 Base64 | 标准 SIP022 |
| ss2022 | 2022-blake3-aes-256-gcm | 32 字节随机密钥的标准 Base64 | 标准 SIP022 |
| ss2022 | 2022-blake3-chacha20-poly1305 | 32 字节随机密钥的标准 Base64 | 标准 SIP022 |
| ss2022 | 2022-blake3-none | 16 或 32 字节随机密钥的标准 Base64 | **仅 Calibox 互通**（完整 SIP022 ChaCha8-Poly1305 头部加密、目标地址隐藏与 ±30s 防重放鉴权 + 数据面零加密直通，专为中转→落地设计） |
| ss2022 | 2022-blake3-chacha8-lite | 16 或 32 字节随机密钥的标准 Base64 | **仅 Calibox 互通**（完整 SIP022 头部加密鉴权 + 单连续 ChaCha8 密钥流 + SipHash-1-3 MAC，弱 CPU 全载荷加密首选） |
| ss2022 | 2022-blake3-chacha8-poly1305 | 16 或 32 字节随机密钥的标准 Base64 | **仅 Calibox 互通，不向后兼容标准 SS2022**（TCP 使用 ChaCha8-IETF-Poly1305，UDP 使用 XChaCha8-Poly1305） |
| ss2022 | 2022-blake3-chacha12-poly1305 | 16 或 32 字节随机密钥的标准 Base64 | **仅 Calibox 互通，不向后兼容标准 SS2022**（TCP 使用 ChaCha12-IETF-Poly1305，UDP 使用 XChaCha12-Poly1305） |

> **兼容性提示**：`chacha8-ietf-poly1305`、`chacha12-ietf-poly1305`、`2022-blake3-chacha8-poly1305` 与 `2022-blake3-chacha12-poly1305` 为 Calibox 专有软件高速加密扩展，针对无 AES 硬件指令集的路由器、低功耗 ARM/MIPS/RISC-V 或虚拟化环境优化，**不能与任何第三方标准 Shadowsocks / Shadowsocks-2022 客户端或服务端互通**（两端必须均为 Calibox）。

SS2022 使用单一预共享密钥，两端系统时钟需同步。下面的占位符由调用方替换。两种配置的 `allow-udp` 均默认开启。关闭后，入站只绑定 TCP，出站对 UDP 请求返回错误。

### 统一 `transport` 传输层与插件支持

`ss` 与 `ss2022` 入站 `Inbound` 和出站 `Proxy` 统一通过 `transport` 字段配置底层传输与插件封装（未知字段由 `deny_unknown_fields` 直接拒绝），省略 `transport` 时默认为 `type: tcp`：

- `tcp`（默认）：原生 TCP（`allow-udp: true` 时入站同时监听同端口原生 UDP）。
- `tcp-plug-obfs`：进程内 `simple-obfs` 混淆传输，`transport.config` 支持对象或 SIP003 字符串（`mode`/`obfs`: `http` | `tls`，默认 `http`；`host`/`obfs-host`；`uri`/`obfs-uri`，默认 `/`）。
- `ws-plug-v2ray`：进程内 `v2ray-plugin` WebSocket / WSS 传输，`transport.config` 支持 `mode`（固定 `websocket`）、`tls`（布尔值）、`host`、`path`（默认 `/`）、`headers`（对象）、`disable-cert-verify`（布尔值）；服务端开启 `tls` 时提供 `certificate` 与 `private-key`（PEM 路径或内联 PEM）。
- `tcp-plug-sip003`：通用外部独立进程 SIP003 插件，`transport.config` 为 `{ "plugin": "<可执行程序>", "opts": "<可选参数或对象>" }`，传递标准 `SS_REMOTE_HOST`、`SS_REMOTE_PORT`、`SS_LOCAL_HOST`、`SS_LOCAL_PORT`、`SS_PLUGIN_OPTIONS`（不支持 `interface-name`、`bind-address`、`dialer-proxy` 或 `tcp-congestion`）。
- `adtp-udp` / `adtp-udp-quic` / `adtp-ftcp`：承载在 ADTP（Adaptive Datagram Transport Protocol）多流抗丢包传输层之上（出站不可与 `dialer-proxy` 同时使用，出入站均不可与 `tcp-congestion` 同时使用）：
  - **外层封装变体**：`adtp-udp`（标准 UDP 封装，跨平台免特权）、`adtp-udp-quic`（外形为 QUIC v1 的 UDP，免特权，出站必须设置 `sni`，`cipher` 不能为 `none`）、`adtp-ftcp`（Fake-TCP，支持 Linux 与 Windows，由 `ftcp-mode` 选择收发方式，默认 `auto`：`driver` 在 Linux 上为内置 eBPF TCX/XDP 零拷贝 Fake-TCP，可选 `driver-iface` 与 `ebpf-object: built-in | <自定义.o路径>`，在 Windows 上需管理员及同目录 WinDivert 或 `ftcp-win.sys`；`tun` 为 Linux 内置点对点 TUN + Netlink `nf_tables` NAT Fake-TCP，可选 `tun-name` 与 `tun-ip: IP/prefix` CIDR；`raw` 为 Linux 5.12+ 原始套接字用户态 Fake-TCP，无专用选项）。
  - **ADTP 加密（`cipher`）**：默认 `none`（避免与 SS/SS2022 双重加密，零 AEAD/16B Tag 开销）；可选标准 `auto` / `chacha20-poly1305` / `aes-128-gcm`，以及面向弱 CPU 的轻量套件 `auto-fast` / `chacha8-poly1305` / `chacha12-poly1305` / `chacha8-lite`（开启加密时必须配置 `psk`/`psks`）。
  - **传输模式（`mode`）与旋钮（`dial`）**：`fec`（默认，纠错模式，`dial` 范围 `-100..=100` 默认 `0`）或 `retransmit`（纯重传模式，零 FEC 内存开销，可配置 `congestion.algo`: `auto` / `bbr3` / `copa` / `brutal` / `brutal-guarded`）。
  - **多流、连接池与节点级 `perf`**：`max-streams`（默认 `256`）、`max-pool-connections`（出站默认 `1`）、`path-cache-capacity` / `path-cache-ttl-secs`，以及按字段继承覆盖全局 `perf` 的节点级 `transport.config.perf`。
  - **UDP over ADTP**：出站开启 `allow-udp: true` 时默认直接走带自动 MTU 分片的原生 ADTP Datagram 转发 UDP；显式启用 `udp-over-tcp` 时走 ADTP 流内的 UoT。

### 其他可选扩展字段

- `transport.config.tfo`（布尔值，默认 `false`）：开启 TCP Fast Open，`adtp-*` 和 `tcp-plug-sip003` 不支持。Linux/Android 上入站设置 `TCP_FASTOPEN`（队列 128），出站设置 `TCP_FASTOPEN_CONNECT`；不支持的内核或平台自动回退为普通 TCP。
- `tcp-congestion`（对象，省略时保留系统默认）：出入站顶层逐连接 TCP 拥塞控制，写法与校验同 `direct` 出站（`calibox_transport::net::deserialize_congestion`）。仅影响对外 TCP 套接字（`tcp`、`tcp-plug-obfs`、`ws-plug-v2ray`，含 UoT），不影响原生 UDP；与 `tcp-plug-sip003` 或 `adtp-*` 同时配置会报错。

出站 `Proxy` 另支持 UDP-over-TCP（SagerNet UoT v1/v2）：

- `udp-over-tcp`：默认关闭；支持 `true`/`false`、版本号 `1`/`2`，或对象 `{"enabled": true, "version": 2}`。
- `udp-over-tcp-version`（可选 `1` 或 `2`，默认 `2`）：优先于 `udp-over-tcp` 中的版本；未启用 `udp-over-tcp` 时不生效。
- 入站启用 `allow-udp: true` 时自动识别 UoT v1（`sp.udp-over-tcp.arpa:0`）和 v2（`sp.v2.udp-over-tcp.arpa:0`）魔术地址并按包转发，无需额外开关。

入站 `Inbound` 示例（外层类型 `ss`）

```json
{
  "cipher": "chacha20-ietf-poly1305",
  "password": "<口令>",
  "allow-udp": true,
  "transport": {"type": "tcp", "config": {"tfo": true}}
}
```

出站 `Proxy` 示例（外层类型 `ss2022`）

```json
{
  "server": "127.0.0.1",
  "port": 8388,
  "cipher": "2022-blake3-aes-256-gcm",
  "password": "<32 字节密钥的 Base64>",
  "allow-udp": true,
  "transport": {"type": "tcp", "config": {"tfo": true}},
  "udp-over-tcp": true,
  "udp-over-tcp-version": 2
}
```

## 转发约定

TCP 出站通过 `tfo::connect` 建连（内部调用 `calibox_transport::net::check_capacity` 与 `calibox_transport::net::mark`），经可选插件包装后发送目标头并刷新，支持服务端先发数据。UDP 出站在未启用 UoT 时通过原生 UDP 套接字建连并调用 `calibox_transport::net::mark(&socket)`；启用 UoT 时复用 Shadowsocks TCP 通道（含 TFO 与插件）封装 UDP 数据报。域名形式的代理服务器地址使用 Tokio 系统解析，目标域名通过协议交给对端。IPv6 地址使用裸地址。

每个原生 UDP 会话固定一个目标。入站按客户端地址、SS2022 客户端会话 ID 和目标复用上游。上游返回 `Some(association)` 时支持一发多收，要求其 `recv` 能安全取消。上游返回 `None` 时按包调用 `exchange`。核心接口只返回数据，回包地址使用原请求目标。SS2022 按发送端会话 ID 保存 128 个包号的滑动窗口，容许乱序并丢弃重复包。

每个入站最多同时处理 1024 条 TCP 连接、512 个 UDP 转发会话。每个 UDP 会话最多排队 8 包，满时丢弃新包。密文数据报上限为 65507 字节。握手、建连、UDP 发送和单次交换各有 10 秒超时。TCP 双向空闲 600 秒、UDP 空闲 120 秒后回收。

## 回环测试

在包含 calibox-core 的工作区根目录执行以下命令。测试在内存中生成临时密钥，使用本机回环和动态端口。测试处理器将 `echo.test` 映射到回环，不需要外部 DNS。

```sh
cargo fmt -p calibox-ss --check
cargo clippy -p calibox-ss --all-targets -- -D warnings
cargo test -p calibox-ss
```

- `all_ciphers` 覆盖六种算法、TCP 服务端先发、大数据跨帧与半关闭、UDP 空包、同一源端口多次发送、每次两次回包及单次交换回退。
- `tfo_roundtrip` 验证 `tfo: true` 的入站与出站 TCP 往返。
- `uot_v1_and_v2` 验证 UoT v1 与 v2 的长会话收发与 `exchange` 单次交换回退。
- `obfs_http_and_tls` 验证内置 simple-obfs HTTP 与 TLS 混淆及叠加 UoT 的往返。
- `v2ray_plugin_ws_and_wss` 验证内置 v2ray-plugin WebSocket 与 WSS（自签证书）及叠加 UoT 的往返。
- `sip003_external_plugin`（Unix）验证通用外部 SIP003 子进程启动、环境变量传递与转发。
- `shadowsocks_rust_client` 使用上游库的 TCP 和 UDP 客户端直接访问入站并检查 SS2022 会话字段。
- `idle_association_releases_socket_and_restarts` 推进 Tokio 时钟，验证上游端口释放以及后续数据包重新建会话。
- `packet_windows_reorder_reject_duplicates_and_expire` 验证乱序、重放、会话数量上限和过期。
- `strict_config` 和 `tcp_only_and_invalid_targets` 验证配置、插件参数校验、UoT 版本校验、无效密钥、目标边界与关闭 UDP 的行为。
