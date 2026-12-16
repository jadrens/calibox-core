# calibox-ss

Rust 2024 进程内 Shadowsocks 入站和出站。协议加解密使用 shadowsocks-rust 1.24.0，依赖同级的 calibox-transport。入出站注册器按 `type` 调用下列入口。

- `validate(kind, &config)` 校验入站配置。
- `serve(listen, name, kind, config, handler).await` 启动入站，把目标地址、源地址及入站名交给路由处理器。取消此 future 会中止所管理的连接与会话。
- `outbound(kind, config)` 构建 `Arc<dyn Handler>`。TCP 调用 `connect`，UDP 单次请求调用 `exchange`，长会话调用 `associate` 后反复 `send` 和 `recv`。

## 配置

外层传入 `kind`（即 `type`）以及监听地址、名称。下表列出全部合法组合，名称区分大小写，额外字段和别名均会报错。

| kind | cipher | password |
| --- | --- | --- |
| ss | aes-128-gcm | 非空口令 |
| ss | aes-256-gcm | 非空口令 |
| ss | chacha20-ietf-poly1305 | 非空口令 |
| ss2022 | 2022-blake3-aes-128-gcm | 16 字节随机密钥的标准 Base64 |
| ss2022 | 2022-blake3-aes-256-gcm | 32 字节随机密钥的标准 Base64 |
| ss2022 | 2022-blake3-chacha20-poly1305 | 32 字节随机密钥的标准 Base64 |

SS2022 使用单一预共享密钥，两端系统时钟需同步。下面的占位符由调用方替换。两种配置的 `udp` 均默认开启。关闭后，入站只绑定 TCP，出站对 UDP 请求返回错误。

### 可选传输与扩展字段

入站 `Inbound` 和出站 `Proxy` 均支持以下可选字段（kebab-case）：

- `tfo`（布尔值，默认 `false`）：开启 TCP Fast Open。Linux/Android 上入站设置 `TCP_FASTOPEN`（队列 128），出站设置 `TCP_FASTOPEN_CONNECT`；不支持的内核或平台自动回退为普通 TCP。
- `plugin`（字符串，可选）与 `plugin-opts`（SIP003 `k=v;flag` 字符串或 JSON 对象，可选）：
  - `obfs` / `obfs-local` / `obfs-server` / `simple-obfs`（进程内）：`obfs`（`http` / `tls`，默认 `http`）、`obfs-host`（默认 `bing.com`）、`obfs-uri`（默认 `/`）。
  - `v2ray-plugin`（进程内）：`mode`（`websocket`）、`tls`（布尔值）、`host`、`path`（默认 `/`）、`headers`（对象）、`skip-cert-verify`（布尔值）；服务端开启 `tls` 时需提供 `certificate` 与 `private-key`（PEM 文件路径或内联 PEM）。
  - `shadow-tls`（进程内）：`version`（`2` 或 `3`，默认 `3`）、`password`（必填）、`host` / `sni`（默认 `gateway.icloud.com`）、`skip-cert-verify`（布尔值）、`handshake-server`（服务端伪装握手目标 `host:port`，默认 `<host>:443`）、`strict-mode`（布尔值）。
  - 其他插件名：按标准 SIP003 外部子进程运行，传递 `SS_REMOTE_HOST`、`SS_REMOTE_PORT`、`SS_LOCAL_HOST`、`SS_LOCAL_PORT`、`SS_PLUGIN_OPTIONS`。

出站 `Proxy` 另支持 UDP-over-TCP（SagerNet UoT v1/v2）：

- `udp-over-tcp`：默认关闭；支持 `true`/`false`、版本号 `1`/`2`，或对象 `{"enabled": true, "version": 2}`。
- `udp-over-tcp-version`（可选 `1` 或 `2`，默认 `2`）：与布尔形式 `udp-over-tcp: true` 配合使用。
- 入站启用 `udp: true` 时自动识别 UoT v1（`sp.udp-over-tcp.arpa:0`）和 v2（`sp.v2.udp-over-tcp.arpa:0`）魔术地址并按包转发，无需额外开关。

入站 `Inbound` 示例（外层类型 `ss`）

```json
{
  "cipher": "chacha20-ietf-poly1305",
  "password": "<口令>",
  "udp": true,
  "tfo": true
}
```

出站 `Proxy` 示例（外层类型 `ss2022`）

```json
{
  "server": "127.0.0.1",
  "port": 8388,
  "cipher": "2022-blake3-aes-256-gcm",
  "password": "<32 字节密钥的 Base64>",
  "udp": true,
  "tfo": true,
  "udp-over-tcp": true,
  "udp-over-tcp-version": 2,
  "plugin": "shadow-tls",
  "plugin-opts": {
    "version": 3,
    "host": "gateway.icloud.com",
    "password": "<shadow-tls 口令>"
  }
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
- `shadow_tls_v2_and_v3` 验证内置 shadow-tls v2 与 v3（配合本机真实 TLS 1.3 伪装握手服务端）及叠加 UoT 的往返。
- `sip003_external_plugin`（Unix）验证通用外部 SIP003 子进程启动、环境变量传递与转发。
- `shadowsocks_rust_client` 使用上游库的 TCP 和 UDP 客户端直接访问入站并检查 SS2022 会话字段。
- `idle_association_releases_socket_and_restarts` 推进 Tokio 时钟，验证上游端口释放以及后续数据包重新建会话。
- `packet_windows_reorder_reject_duplicates_and_expire` 验证乱序、重放、会话数量上限和过期。
- `strict_config` 和 `tcp_only_and_invalid_targets` 验证配置、插件参数校验、UoT 版本校验、无效密钥、目标边界与关闭 UDP 的行为。
