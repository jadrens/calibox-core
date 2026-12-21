---
title: "TUN、Linux 平台集成与本地入站代理"
sidebar_position: 3
---

# calibox-tun

跨平台三层 TUN 入站（Linux / macOS `utun` / Windows `Wintun` / Android `serve_fd`）。`tun-rs` 读写 IPv4/IPv6 包，`etherparse` 解析报文、分片重组并在改写时重算校验和。运行时需要启用网络和计时器的 Tokio，编译需 Rust 1.91 或更新版本。

## 配置与接口

根配置将 `proxy.tun` 中的逻辑入站名和 `calibox_tun::Config` 分别传给 `prepare` / `serve`。

```yaml
proxy:
  tun:
    inbound: local-socks
    device: calibox0
    stack: mixed
    mtu: 1420
    enable-auto-route: true
    enable-auto-redirect: false
    enable-strict-route: false
    enable-auto-route-lan: false
    route-exclude-address: []
    exclude-interface: []
    exclude-uid: []
    exclude-uid-range: []
    routing-mark: 2026
    enable-endpoint-independent-nat: false
    forward-icmp: blackhole
    max-tcp-sessions: 8192
    max-udp-sessions: 2048
    addresses: [172.19.0.1/32, 'fd00:19::1/128']
```

- `stack` 默认为 `smoltcp`，使用 `netstack-smoltcp` 处理 TCP，UDP 直接交给 `calibox_transport::udp::Sessions`。Linux 与 Android `prepare_fd` / `serve_fd` 上 `mixed` 用内核 TCP 取代用户态 TCP，`system` 同时使用内核 TCP 和 UDP 套接字；macOS/Windows 仅支持 `smoltcp`。
- `device` 默认值：Linux/Windows 为 `calibox0`，macOS 为 `utun`（内核自动分配 `utunN`）。
- `mtu` 默认 `1500`，可配置为 `1420` 等值（IPv4 最低 `576`，启用 IPv6 时最低 `1280`）。
- `addresses` 是本机接口的 CIDR 地址列表，默认值为 `["172.19.0.1/32"]`。仅手动路由下的 `smoltcp` 可用空列表让外部管理接口地址。
- `enable-auto-route` 默认 `false`。Linux/Android 使用纯内核 `NETLINK_ROUTE` 策略路由（表 `2026`，优先级 `8795..8801`），无需依赖 `iproute2` 或 `resolvectl` 外部命令：Linux 上启用 `dns.enable` 且检测到 `systemd-resolved` stub（`127.0.0.53`/`127.0.0.54`）时，通过原生 D-Bus 套接字自动在 TUN 上配置非排除对端 DNS、`~.` 与默认路由（含 `systemd-resolved` 重启自愈监听，热重载通过 `TunCache` 复用同一 TUN fd 与 link index，退出时自动 `RevertLink` 回滚）；同时当 `dns.enable && dns.enable-dns-hijack` 开启时，优先级 `8798` 使用 `not dport 53 lookup main suppress_prefixlength 0` 将未打标局域网 `:53` 查询导流进 TUN。macOS 使用 `route` 分裂默认路由；Windows 使用 `netsh` 配置地址与分裂默认路由。所有平台均通过 `Drop` 守卫在服务停止时自动回滚。
- `enable-auto-redirect`（仅 Linux/Android，默认 `false`）：使用纯内核 `NETLINK_NETFILTER`（`nf_tables` 独立表 `inet calibox_auto_redirect`，支持 `NFT_TABLE_F_OWNER` 进程异常退出自动销毁及缺失 `nft_fib_inet` 时显式本机地址排除回退，并实时监听 `NETLINK_ROUTE` 路由变更刷新排除集且保留自定义 `dns.fake-ip` 网段）将 TCP 透明重定向到本地监听器，通过 `SO_ORIGINAL_DST`/`IP6T_SO_ORIGINAL_DST` 还原原始目标并经由 `Handler::open_tcp` 转发（保留取消与源地址 UID）。自动跳过 `routing-mark`、回环/本机/组播、`route-exclude-address`、`exclude-interface`、`exclude-uid`/`exclude-uid-range`，退出时自动删除规则。
- `enable-strict-route`（默认 `false`，需配合 `enable-auto-route`）：Linux/Android 上对未配置地址族在策略路由表中安装 `unreachable default` 防止泄漏（宿主禁用 IPv6 时自动跳过）；macOS 上安装严格分裂路由。
- `enable-auto-route-lan`（仅 Linux，默认 `false`，需配合 `enable-auto-route` 或 `enable-auto-redirect`）：关闭对局域网直连子网的默认豁免（不再安装 `suppress_prefixlength 0` 规则，且 `enable-auto-redirect` 不再自动排除本机直连子网），使所有 LAN 流量同样进入 TUN / 透明重定向。**警告：开启前必须先通过 `route-exclude-address`（例如网关主机路由 `192.168.1.1/32`、`fdxx::1/128`）或 `exclude-interface` 排除网关及必要的管理网段，否则网关管理访问、局域网入向连接回包等会被拉入 TUN 导致断网或路由异常。**
- `exclude-interface`（仅 Linux，需配合 `enable-auto-route` 或 `enable-auto-redirect`）：为热点/下游接口添加 `iif`/`oif <iface> lookup main` 策略规则并在 `enable-auto-redirect` 中跳过。
- `exclude-uid` 与 `exclude-uid-range`（仅 Linux，需配合 `enable-auto-route` 或 `enable-auto-redirect`，范围格式 `start:end` 或 `start-end`）：安装 `uidrange <start>-<end> lookup main` 规则并在 `enable-auto-redirect` 的 `output` 链按 `skuid` / `--uid-owner` 跳过。
- `enable-endpoint-independent-nat` 默认关闭。三栈均支持 TUN DIRECT 数字目标共享外部端口。保留每个目标的路由与计量，按实际来源构造 UDP 回包。
- `forward-icmp`（默认 `blackhole`，别名 `none` 同样表示静默丢弃）：控制 TUN 入向 IPv4/IPv6 ICMP Echo Request 处理策略。可选 `blackhole`/`none`（丢弃）、`local`（栈内直接合成 `ttl=64` 回包）、`proxy`（还原 Fake-IP 后按路由规则走远端 `calibox-core` ICMP 隧道或本地 `DIRECT`）、`direct`（还原 Fake-IP 后本机带 `routing-mark` 直发）、或填具体网卡名如 `wlan0`（本机绑定指定设备直发）。
- `max-tcp-sessions`（默认 `8192`）与 `max-udp-sessions`（默认 `2048`）：分别控制 TCP 与 UDP 并发会话上限，设为 `0` 表示不设硬上限。

```rust
use std::sync::Arc;
use calibox_transport::Handler;
use calibox_tun::{Config, prepare, serve};

async fn start(
    config: Config,
    inbound: String,
    handler: Arc<dyn Handler>,
) -> anyhow::Result<()> {
    let service = prepare(config, inbound, handler).await?;
    service.await
}
```

服务持续运行至设备或协议栈出错。取消该 Future 会释放设备、路由、防火墙规则并取消转发任务。

## 内核中继

Linux `system` 和 `mixed` 选取每个地址族的首个接口地址，用 `SO_BINDTODEVICE` 将中继套接字限制到指定设备，端口由内核分配。Android `VpnService` / 继承 fd（`prepare_fd` / `serve_fd`）模式跳过 `SO_BINDTODEVICE`，直接绑定到配置的 TUN 地址，并在子网前缀 `<= 30`（IPv4）或 `<= 126`（IPv6）时自动选取同子网对端 IP（如 `172.19.0.1/30` -> `172.19.0.2`，`fdfe:dcba:9876::1/126` -> `fdfe:dcba:9876::2`）作为合成 peer 地址，确保内核回包经 TUN 子网路由回到 `tun_fd`（推荐使用 `/30` 和 `/126` 前缀）。内核路径需要非回环接口地址，缺少对应地址族时会丢弃该路径的报文。点对点 IPv6 中继地址使用 `nodad`，以便配置后立即绑定。

每个协议最多保存 32768 条映射，每 10 秒回收空闲至少 90 秒的条目（达到上限时立即先尝试回收过期条目）。正在转发的 TCP 连接一直保留映射，关闭后保留一段时间用于处理尾包。

## 流量约定

- `Flow.inbound` 使用传入的逻辑名，`source` 保留客户端 IP 和源端口，`host` 为原始目的 IP 字面量（IPv6 去掉方括号），`port` 为目的端口，`user` 为 `None`。引擎通过平台接口另行查询来源 UID 和进程。
- TCP 调用 `Handler::open_tcp` 后双向复制（保留 `CancellationToken` 取消能力），连接超时 30 秒。UDP 通过 `Handler::associate` 持续转发，空闲 60 秒后释放。Handler 错误向上传至当前转发任务边界，禁止回退直连。
- 目的端口 53 的 TCP/UDP 同样送入 `Handler`。根引擎按 `dns.enable-dns-hijack` 决定是否接管。
- 支持 IPv4 与 IPv6 入向分片重组（有界缓冲与 30 秒超时清理）以及按配置 `mtu` 的出向自动分片；支持 ICMPv4/ICMPv6 Echo 应答；忽略组播与受限广播。

## 测试与平台说明

```sh
cargo test -p calibox-tun
cargo clippy -p calibox-tun --all-targets -- -D warnings
```

- 默认单测使用 Unix 数据报对模拟 TUN 设备，覆盖 TCP 双向传输、IPv4/IPv6 UDP、DNS、MTU=1420 分片重组与出向分片、ICMPv4/ICMPv6 Echo、配置校验与公开契约。
- `tests/netns.rs` 提供 `#[ignore]` 的 Linux 隔离网络命名空间实测（需在 `unshare --user --map-root-user --net` 中运行），验证真实 `mtu 1420` 设备、`enable-auto-route` + `enable-strict-route` + `exclude-interface` + `exclude-uid`、`enable-auto-redirect` 真实 TCP 透明重定向与 `CancellationToken` 以及 Drop 完整回滚。
- macOS (`src/macos.rs`) 与 Windows (`src/windows.rs`) 均通过统一 `prepare` 入口使用 `tun-rs` + `smoltcp` 实现；已在 Linux 交叉检查 Windows GNU CLI 和 macOS ARM64 TUN，设备和路由仍需在对应平台实测。
- Android 的 VpnService 通过 `prepare_fd` / `serve_fd` 传入非阻塞 TUN fd，支持 `smoltcp`、`mixed` 和 `system` 栈（`mixed`/`system` 跳过 `SO_BINDTODEVICE` 并基于 TUN 子网合成对端 IP，推荐 `/30` 和 `/126` 前缀），支持可配 `mtu`、分片重组、ICMP、会话上限与 `enable-endpoint-independent-nat`（拒绝宿主外路由选项）。


---

# calibox-linux

Linux 和 Android 共用本机源套接字归属查询。Linux 另外提供 GNOME 桌面代理管理。同步查询在阻塞工作线程执行，只需要源地址与协议。

## 用法

```rust,no_run
use std::net::SocketAddr;
use anyhow::Result;
use calibox_linux::socket_owner;

fn process_name(source: SocketAddr, network: &str) -> Option<String> {
    socket_owner(source, network, true)?.name
}

#[cfg(target_os = "linux")]
fn serve(listen: SocketAddr, run_until_shutdown: impl FnOnce() -> Result<()>) -> Result<()> {
    let _guard = calibox_linux::system_proxy("http", listen)?;
    run_until_shutdown()
}
```

### 进程匹配

`socket_owner(source, network, inspect_process)` 接收 TCP 入站对端或 UDP 数据报来源，`network` 取 `tcp` 或 `udp`。返回 `Option<SocketOwner>`。传 `false` 只查套接字 UID。传 `true` 还会查找持有者，读取可执行路径和进程名后复核同一 fd 仍指向目标 inode。`process(source, network)` 只返回可执行路径。

原生程序取可执行文件名。Android 的 `app_process`、`app_process32`、`app_process64` 或路径不可读时，读取 `/proc/<pid>/cmdline` 的首个 NUL 结尾字段，最多读取 1024 字节，保留 `:worker` 等后缀。名称无效或不可读时留空。详见 Android 接入。

查询读取当前网络命名空间的 `/proc/net/{tcp,tcp6,udp,udp6}`，通过 socket inode 查找 `/proc/<pid>/fd` 和 `/proc/<pid>/exe`。支持 IPv4、IPv6 和 IPv4 映射地址。UDP 优先精确匹配。只有源地址是回环地址或本机接口地址时，才会考虑同一地址族的通配绑定。未指定的源地址返回 `None`。

同一优先级命中多个 inode、找不到套接字或协议未知时返回 `None`。持有进程不可见或已退出时仍可返回套接字表记录的 UID。多个进程共享同一 socket 时，返回第一个可读取的持有者。排查时检查客户端是否仍在运行、是否处于相同网络命名空间、当前用户能否读取对应的 fd 和 exe 链接，以及 procfs 的 `hidepid` 选项。

### GNOME 系统代理

`system_proxy(kind: &str, listen: SocketAddr) -> anyhow::Result<Guard>` 使用当前用户会话的 `gsettings`。请在监听成功后传入实际地址和非零端口。`0.0.0.0` 和 `::` 分别转换成 `127.0.0.1` 和 `::1`。

- `http` 同时设置 HTTP、HTTPS，临时关闭 HTTP 身份验证，清空 SOCKS、FTP 的主机项。
- `socks5` 设置 SOCKS，清空优先级更高的 HTTP、HTTPS、FTP 主机项。

先读取所有相关键，再逐项写入并回读验证，最后启用手动模式。配置失败或 `Guard` 析构时按逆序写回保存的 GVariant 值。恢复以 `gsettings get` 的原有效值为准，继承的默认值可能变成相同的显式值。某项恢复失败时会向标准错误输出诊断并继续恢复其余项。

同一进程同时只允许一个代理守卫。持有守卫直到服务结束，处理 Ctrl+C 和 SIGTERM 后正常返回，让 Rust 执行析构。调用 `std::process::exit`、进程中止或被 SIGKILL 强制结束会跳过析构。运行期间请避免其他程序同时改写这些键。

若出现读取或回读失败，在目标用户的图形会话中确认 `gsettings`、GNOME 桌面 schema、D-Bus 会话和 dconf 写入权限。可用以下只读命令检查模式及可写性。

```sh
gsettings get org.gnome.system.proxy mode
gsettings writable org.gnome.system.proxy mode
gsettings get org.gnome.system.proxy.http host
gsettings get org.gnome.system.proxy.socks host
```

## 开发检查

在工作区根目录执行。代理测试使用内存模拟命令，进程测试使用本地套接字和模拟的 procfs 记录。

```sh
cargo build -p calibox-linux
cargo test -p calibox-linux
cargo fmt -p calibox-linux --check
cargo clippy -p calibox-linux --all-targets -- -D warnings
```


---

# calibox-proxy

为 calibox-core 提供 HTTP/1、HTTPS、SOCKS5 和单端口 `mixed`（HTTP + SOCKS5）入站及出站。库只处理协议，根程序持有监听地址、路由表和 Fake-IP 映射。

## 接入

根程序先提取 `name` 和 `listen`，绑定 Tokio TCP 监听器，再把剩余配置作为 `serde_json::Value` 传入。以下两个函数展示入站启动和出站注册。

```rust
use std::sync::Arc;
use anyhow::Result;
use calibox_transport::Handler;
use calibox_proxy::{Inbound, Outbound, Proxy, serve};
use serde_json::{Value, from_value};
use tokio::net::TcpListener;

async fn start(listener: TcpListener, name: String, value: Value,
               router: Arc<dyn Handler>) -> Result<()> {
    let config: Inbound = from_value(value)?;
    serve(listener, name, config, router).await
}

fn build(value: Value) -> Result<Arc<dyn Handler>> {
    let config: Proxy = from_value(value)?;
    Ok(Arc::new(Outbound::new(config)?))
}
```

`serve` 持续接收连接，每个连接独立运行。配置或监听器出错时返回错误。每次入站调用提交 `Flow`，其中 `inbound` 是监听器名称，`source` 是 TCP 对端或 UDP 数据报的实际来源，`host` 是域名或不带方括号的 IP，`port` 是目标端口。根程序负责还原 Fake-IP、选择路由及调用出站。适配器透传目标域名，仅代理服务器和 SOCKS5 中继地址可能需要本地解析。

## 配置

入站示例

```json
{"type":"https","tls":{"cert":"certs/proxy.pem","key":"certs/proxy.key"}}
```

出站示例

```json
{"type":"https","server":"127.0.0.1","port":8443,"tls":{"server-name":"proxy.example","ca-file":"certs/ca.pem"}}
```

SOCKS5 入站和出站分别可用 `{"type":"socks5"}` 和 `{"type":"socks5","server":"127.0.0.1","port":1080}`。明文 HTTP 使用 `"type":"http"`。单端口混合入站使用 `"type":"mixed"`（按首字节 `0x05` 识别 SOCKS5，其余按明文 HTTP 处理，仅支持通过 `users` 配置认证，省略 `users` 表示免认证）。

| 字段 | 适用范围 | 规则 |
| --- | --- | --- |
| `type` | 两端必填 | `http`、`https`、`socks5`、`mixed`（仅入站） |
| 入站 `users` | 入站可选 | 含非空 `username`、`password` 的对象数组（不可为空数组，用户名不得重复）；省略表示免认证 |
| 出站 `auth` | 出站可选 | 含非空字符串 `username`、`password` 的对象。省略表示免认证。HTTP Basic 用户名不能含冒号，SOCKS5 按 RFC 1929 限制每项为 1–255 字节；`mixed` 同时满足两项约束 |
| `server`、`port` | 出站必填 | 代理主机名或无方括号 IP，端口为 1–65535 的整数 |
| `tls.cert`、`tls.key` | HTTPS 入站必填 | PEM 证书链和 PEM 私钥路径 |
| `tls.server-name` | HTTPS 出站可选 | 证书校验名称，域名用于 SNI，默认取 `server`。 |
| `tls.ca-file` | HTTPS 出站可选 | 在 WebPKI 根证书基础上追加的 PEM CA 文件 |

配置键采用 kebab-case。从 YAML 启动时，根程序相对配置文件目录解析证书路径。直接调用 crate 时，相对路径以进程工作目录为准。仅 `https` 接受 `tls`。HTTPS 为客户端到代理的 HTTP/1 over TLS，CONNECT 建立后原样双向传输。

## 协议与排查

- HTTP 入站支持 CONNECT 和普通请求。普通请求按每次请求的绝对 URI 或 Host 选择目标，转为源站路径，移除代理认证和逐跳头，流式转发请求体和响应体。HTTP/HTTPS 出站的 `connect` 通过 CONNECT 返回字节流，上游须允许对应端口。
- SOCKS5 支持 CONNECT 和 UDP ASSOCIATE。TCP 控制连接决定 UDP 关联的生命周期。客户端端口为 0 时，首个合法数据报确定来源端口。分片和不匹配的来源会被丢弃。每个控制连接最多 64 个目标会话。
- SOCKS5 出站的 `associate` 为同一流复用 TCP 控制连接和 UDP 套接字，支持连续发包与多回包。控制连接关闭会结束关联。HTTP/HTTPS 出站拒绝 UDP。核心会话空闲 60 秒释放。
- 出站直接向调用者返回错误。入站 HTTP 认证失败返回 407，连接目标失败返回 502，SOCKS5 通过状态码报告失败。失败时不回退到直连。
- 根程序启用支持环境过滤的 tracing 订阅器后，可用 `RUST_LOG=calibox_proxy=debug` 查看连接错误。HTTPS 校验失败时核对证书 SAN、`server-name` 和 CA 文件。UDP 无应答时核对控制连接、客户端源端口及中继端口可达性。

## 本地验证

在工作区根目录执行。测试使用回环监听器、运行时生成的临时证书及 `.invalid` 域名，覆盖公开接口、认证、TLS 校验、HTTP 多目标复用、早到隧道数据和 UDP 转发。

```sh
cargo fmt -p calibox-proxy --check
cargo clippy -p calibox-proxy --all-targets -- -D warnings
cargo test -p calibox-proxy
```
