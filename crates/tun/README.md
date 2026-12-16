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
    auto-route: true
    auto-redirect: false
    strict-route: false
    route-exclude-address: []
    exclude-interface: []
    exclude-uid: []
    exclude-uid-range: []
    routing-mark: 2022
    endpoint-independent-nat: false
    icmp: true
    max-tcp-sessions: 8192
    max-udp-sessions: 2048
    addresses: [172.19.0.1/32, 'fd00:19::1/128']
```

- `stack` 默认为 `smoltcp`，使用 `netstack-smoltcp` 处理 TCP，UDP 直接交给 `calibox_transport::udp::Sessions`。Linux 上 `mixed` 用内核 TCP 取代用户态 TCP；`system` 同时使用 Linux TCP 和 UDP 套接字。macOS/Windows/Android 仅支持 `smoltcp`。
- `device` 默认值：Linux/Windows 为 `calibox0`，macOS 为 `utun`（内核自动分配 `utunN`）。
- `mtu` 默认 `1500`，可配置为 `1420` 等值（IPv4 最低 `576`，启用 IPv6 时最低 `1280`）。
- `addresses` 是本机接口的 CIDR 地址列表，默认值为 `["172.19.0.1/32"]`。仅手动路由下的 `smoltcp` 可用空列表让外部管理接口地址。
- `auto-route` 默认 `false`。Linux 使用 `iproute2` 策略路由；macOS 使用 `route` 分裂默认路由；Windows 使用 `netsh` 配置地址与分裂默认路由。所有平台均通过 `Drop` 守卫在服务停止时自动回滚。
- `auto-redirect`（仅 Linux，默认 `false`）：使用 `nftables`（独立表 `inet calibox_auto_redirect`）或回退 `iptables`/`ip6tables`（独立链 `CALIBOX_REDIRECT_OUT`/`CALIBOX_REDIRECT_PRE`）将 TCP 透明重定向到本地监听器，通过 `SO_ORIGINAL_DST`/`IP6T_SO_ORIGINAL_DST` 还原原始目标并经由 `Handler::open_tcp` 转发（保留取消与源地址 UID）。自动跳过 `routing-mark`、回环/本机/组播、`route-exclude-address`、`exclude-interface`、`exclude-uid`/`exclude-uid-range`，退出时自动删除规则。
- `strict-route`（默认 `false`，需配合 `auto-route`）：Linux 上对未配置地址族在策略路由表中安装 `unreachable default` 防止泄漏，并取消对 `/etc/resolv.conf` 上游 DNS 的自动直连放行；macOS 上安装严格分裂路由。
- `exclude-interface`（仅 Linux，需配合 `auto-route` 或 `auto-redirect`）：为热点/下游接口添加 `iif`/`oif <iface> lookup main` 策略规则并在 `auto-redirect` 中跳过。
- `exclude-uid` 与 `exclude-uid-range`（仅 Linux，需配合 `auto-route` 或 `auto-redirect`，范围格式 `start:end` 或 `start-end`）：安装 `uidrange <start>-<end> lookup main` 规则并在 `auto-redirect` 的 `output` 链按 `skuid` / `--uid-owner` 跳过。
- `endpoint-independent-nat` 默认关闭。三栈均支持 TUN DIRECT 数字目标共享外部端口。保留每个目标的路由与计量，按实际来源构造 UDP 回包。
- `icmp`（默认 `true`）：在 TUN 栈内应答 IPv4/IPv6 ICMP Echo Request（支持分片包），使 `ping` 可通；设为 `false` 时丢弃。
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

Linux `system` 和 `mixed` 选取每个地址族的首个接口地址，用 `SO_BINDTODEVICE` 将中继套接字限制到指定设备，端口由内核分配。内核路径需要非回环接口地址，缺少对应地址族时会丢弃该路径的报文。点对点 IPv6 中继地址使用 `nodad`，以便配置后立即绑定。

每个协议最多保存 32768 条映射，每 10 秒回收空闲至少 90 秒的条目（达到上限时立即先尝试回收过期条目）。正在转发的 TCP 连接一直保留映射，关闭后保留一段时间用于处理尾包。

## 流量约定

- `Flow.inbound` 使用传入的逻辑名，`source` 保留客户端 IP 和源端口，`host` 为原始目的 IP 字面量（IPv6 去掉方括号），`port` 为目的端口，`user` 为 `None`。引擎通过平台接口另行查询来源 UID 和进程。
- TCP 调用 `Handler::open_tcp` 后双向复制（保留 `CancellationToken` 取消能力），连接超时 30 秒。UDP 通过 `Handler::associate` 持续转发，空闲 60 秒后释放。Handler 错误向上传至当前转发任务边界，禁止回退直连。
- 目的端口 53 的 TCP/UDP 同样送入 `Handler`。根引擎按 `dns.dns-hijack` 决定是否接管。
- 支持 IPv4 与 IPv6 入向分片重组（有界缓冲与 30 秒超时清理）以及按配置 `mtu` 的出向自动分片；支持 ICMPv4/ICMPv6 Echo 应答；忽略组播与受限广播。

## 测试与平台说明

```sh
cargo test -p calibox-tun
cargo clippy -p calibox-tun --all-targets -- -D warnings
```

- 默认单测使用 Unix 数据报对模拟 TUN 设备，覆盖 TCP 双向传输、IPv4/IPv6 UDP、DNS、MTU=1420 分片重组与出向分片、ICMPv4/ICMPv6 Echo、配置校验与公开契约。
- `tests/netns.rs` 提供 `#[ignore]` 的 Linux 隔离网络命名空间实测（需在 `unshare --user --map-root-user --net` 中运行），验证真实 `mtu 1420` 设备、`auto-route` + `strict-route` + `exclude-interface` + `exclude-uid`、`auto-redirect` 真实 TCP 透明重定向与 `CancellationToken` 以及 Drop 完整回滚。
- macOS (`src/macos.rs`) 与 Windows (`src/windows.rs`) 均通过统一 `prepare` 入口使用 `tun-rs` + `smoltcp` 实现；已在 Linux 交叉检查 Windows GNU CLI 和 macOS ARM64 TUN，设备和路由仍需在对应平台实测。
- Android 的 VpnService 通过 `prepare_fd` / `serve_fd` 传入非阻塞 TUN fd，支持可配 `mtu`、分片重组、ICMP、会话上限与 `endpoint-independent-nat`（拒绝宿主外路由选项）。
