# calibox-core

支持 Linux、Android ARM64 原生 CLI 和 VpnService 宿主接入的 Rust 代理内核。客户端从 DNS 得到 Fake-IP，连接到达后由内核还原域名、按顺序匹配规则、解析策略组，再把原始目标交给选中的出站。选择结果只属于这条连接。DNS 缓存里只保存地址和域名的对应关系。

全局 `users` 可供多个入站引用并共享字节额度。控制器提供连接管理、策略组持久化、DNS 调试、延迟历史、实时日志和内存曲线。详见[配置与运维](docs/configuration.md#控制器)和[接口表](crates/webapi/README.md#接口)。

## 运行

在工作区根目录使用 Rust 2024 工具链。本机验证版本为 Rust 1.96。示例只监听回环，默认策略组选择 `DIRECT`。

```sh
cargo build --locked
target/debug/calibox-core --check -c examples/linux.yaml
target/debug/calibox-core -c examples/linux.yaml
```

示例默认启用 `dns.enable-ipv6`，A 和 AAAA 各用独立的 Fake-IP 地址池。`dns.cache.algorithm` 选择满容量策略，`dns.hosts.enable` 控制静态解析。将 `enable-dns-hijack` 设为 `true` 可统一接管进入核心的 TCP/UDP 53 请求，支持有 TUN 和无 TUN 两种接入方式。详见[开关组合](docs/configuration.md#dns)。

在另一个终端查看 DNS 应答和控制器状态。

```sh
dig @127.0.0.1 -p 11053 example.org A +short
dig @127.0.0.1 -p 11053 example.org A +tcp +short
curl -fsS http://127.0.0.1:19090/proxies/default
```

HTTP 代理监听 `127.0.0.1:17890`，SOCKS5 监听 `127.0.0.1:17891`。`Ctrl+C` 或 `SIGTERM` 触发正常退出。需要观察选路时用 `RUST_LOG=calibox=debug` 启动，日志包含域名和客户端地址。

Android 可从[原生 CLI 示例](examples/android.yaml)开始。手动设置客户端使用回环 SOCKS5，按连接所属 UID、进程名或可执行路径选路。APK 可通过 [C 接口](include/calibox.h) 传入 TUN 描述符，提供出站保护、连接 UID 和包名回调。构建命令、权限要求和平台限制见 [Android 接入](docs/configuration.md#android)。

## 模块

| 层 | 职责 |
| --- | --- |
| core（calibox-transport）、config | `Flow`、`Handler`、异步流和 YAML 配置模型 |
| inbound、outbound | 协议注册、监听及内置 DIRECT |
| [DNS](crates/dns/README.md)、[route](crates/route/README.md)、[sniffer](crates/sniffer/README.md)、group | Fake-IP 租约、离线规则、TLS/HTTP/QUIC 协议嗅探、嵌套 select 组 |
| [proxy](crates/proxy/README.md)、[HY2](crates/hy2/README.md)、[dirtls](crates/dirtls/README.md) | 两端的协议适配器 |
| [Linux](crates/linux/README.md)、[TUN](crates/tun/README.md) | 进程查找、GNOME 系统代理和三层设备 |
| [Web API](crates/webapi/README.md) | Clash 风格的控制和流量查询 |

根程序在 `src/engine.rs` 统一执行域名还原和选路，按 TCP 连接或 UDP 会话固定出站。HY2 和 VLESS 的配置检查与转发都在 Rust 进程内完成。dirtls 使用 `type: vless` 和 `transport.type: dirtls-reality-vision`，同一节点自动选择 TLS 1.3 直通或 REALITY/Vision 回落。双方支持 UpgradeTag 时，TLS 1.2 和 HelloRetryRequest 可在原连接上升级。XUDP 可在同一认证来源的多个 IP 目标间共享隧道。协议能力和限制见[配置说明](docs/configuration.md#协议后端)。

`mixed` 入站在同一端口接收 HTTP 和 SOCKS5。Linux 另有 `tproxy` TCP/UDP 入站。Linux TUN 支持 `smoltcp`（默认）、`mixed` 和 `system`。`enable-auto-route` 默认关闭，可启用双栈策略路由、TCP 透明重定向、接口与 UID 排除和 DIRECT UDP 端口复用。[协议栈和路由配置](docs/configuration.md#平台接入)

HY2 支持早期 TCP 数据、端口跳跃、Salamander 和 HTTP 反向代理。`quic.congestion` 可选 `brutal` 或 `force-brutal`。两端带宽单位和 BBR 回落见[带宽协商](docs/configuration.md#hy2-brutal)。DIRECT 与 SOCKS5 共用每线程 UDP 接收缓冲。Unix 数据入口耗尽文件描述符时暂缓接入，资源恢复后继续服务。

## 开发

协议处理和配置检查在 Rust 进程内运行。构建依赖包含 AWS-LC 密码库和 SQLite 的原生代码。

```sh
cargo fmt --all --check
cargo check --workspace --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

[配置说明](docs/configuration.md) · [模块契约](docs/contracts.md) · [开发日志](docs/development-log.md) · [调试日志与回环测试](docs/debug-log.md) · [延后需求验收](docs/deferred.md)
