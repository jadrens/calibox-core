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
    strict-route: false
    auto-route-lan: false
    route-exclude-address: []
    linux: # 仅 Linux / Android
      route-mode: black
      auto-redirect: false
      include-interface: []
      exclude-interface: []
      exclude-uid: []
      exclude-uid-range: []
      routing-mark: 2026
      auto-redirect-input-mark: 0x2023
    fullcone: false
    forward-icmp: blackhole
    max-tcp-sessions: 8192
    max-udp-sessions: 2048
    addresses: [172.19.0.1/32, 'fd00:19::1/128']
```

- `stack` 默认为 `smoltcp`，使用内置 `smoltcp` TCP 栈（按 `perf.checksum` 启用 SIMD/标量校验和）与批量收发路径处理 TCP，UDP 直接交给 `calibox_transport::udp::Sessions`。Linux、Windows Wintun 与 Android `prepare_fd` / `serve_fd` 上 `mixed` 用内核 TCP 取代用户态 TCP，`system` 同时使用内核 TCP 和 UDP 套接字；macOS 仅支持 `smoltcp`。
- `device` 默认值：Linux/Windows 为 `calibox0`，macOS 为 `utun`（内核自动分配 `utunN`）。
- `mtu` 默认 `1500`，可配置为 `1420` 等值（IPv4 最低 `576`，启用 IPv6 时最低 `1280`）。
- `addresses` 是本机接口的 CIDR 地址列表，默认值为 `["172.19.0.1/32", "fdfe:dcba:9876::1/126"]`，系统禁用 IPv6 时只有前一个。仅手动路由下的 `smoltcp` 可用空列表让外部管理接口地址。
- `auto-route` 默认 `false`。Linux/Android 使用纯内核 `NETLINK_ROUTE` 策略路由（表 `2026`，优先级 `8795..8801`），无需依赖 `iproute2` 或 `resolvectl` 外部命令：Linux 上启用 `dns.enable` 且检测到 `systemd-resolved` stub（`127.0.0.53`/`127.0.0.54`）时，通过原生 D-Bus 套接字自动在 TUN 上配置非排除对端 DNS、`~.` 与默认路由（含 `systemd-resolved` 重启自愈监听，热重载通过 `TunCache` 复用同一 TUN fd 与 link index，退出时自动 `RevertLink` 回滚）；同时当 `dns.enable && dns.hijack-dns` 开启时，优先级 `8798` 使用 `not dport 53 lookup main suppress_prefixlength 0` 跳过局域网直连，IPv4 在 8800 查表、IPv6 在 8799 跳至 8800 检查标记，避免物理源地址旁路漏掉本机 DNS 查询。macOS 使用 `route` 分裂默认路由；Windows 加载同目录经 SHA-256 校验的官方 Wintun 0.14.1 `wintun.dll`（专用读线程 + 收发各 4 MiB 环形缓冲），并通过 `iphlpapi` 配置分裂默认路由、`SetInterfaceDnsSettings` 与动态 WFP 53 端口防泄漏。所有平台均通过 `Drop` 守卫在服务停止时自动回滚。
- Linux 对已配置地址族先跳过 TUN 回注流量。IPv4 跳过带 `routing-mark` 的包，仅接管转发、未选源、TUN 网段源地址流量。IPv6 先匹配 TUN 源网段，再用两个 `/1` 跳过其他已选源的本机流量。源网段从 `addresses` 去重生成（`/0` 只取接口 IP），应避免与物理网络重叠。主动绑定其他本机地址的流量和入站回包一样沿用系统路由。独立的 nftables 重定向策略不变。
- `linux.auto-redirect`（仅 Linux/Android，默认 `false`）：使用纯内核 `NETLINK_NETFILTER`（`nf_tables` 独立表 `inet calibox_auto_redirect`，支持 `NFT_TABLE_F_OWNER` 进程异常退出自动销毁，自动探针回退 `nft_ct` / `nft_fib_inet`，并实时监听 `NETLINK_ROUTE` 路由变更刷新排除集且保留自定义 `dns.fake-ip` 网段）实现全协议防火墙接管：
  - `output` 与 `prerouting`（`type nat` `-100`）：将 TCP 透明重定向到本地监听器（`SO_ORIGINAL_DST` 还原目标并经 `Handler::open_tcp` 转发）；启用 `dns.hijack-dns` 且 TUN 配置了接口地址时，在局域网直连网段排除前对端口 53 的 TCP/UDP 执行 `dnat` 至 TUN DNS 对端地址（如 `172.19.0.2:53` / `fd00:19::2:53`），配合策略路由表 `2026` 接管发往局域网网关或容器网桥的 DNS 请求。
  - `output_udp_icmp`（`type route` `-150`）与 `prerouting_udp_icmp`（`type filter` `-150`）：MarkMode 防火墙打标导流，对非豁免 UDP 与 ICMP/ICMPv6 Echo 请求打上 `auto-redirect-input-mark`（默认 `0x2023`，自动豁免 DHCPv4/v6、非 Echo ICMP/ICMPv6 控制报文如 NDP/MLD/PMTUD 及 `ct direction reply` 入站服务回包）并经策略路由优先级 `8794` 导入 TUN（即使 `auto-route: false` 或套接字显式绑定物理网卡源 IP 也能工作）。
  - `forward`（`type filter` `-10`）：当开启 `allow-lan` 或配置了 `linux.include-interface` 时显式放行进出 TUN 网卡的转发流量，兼容 Docker 等 `FORWARD policy drop` 宿主环境。
- `strict-route`（默认 `false`，需配合 `auto-route`）：Linux/Android 上对未配置地址族在策略路由表中安装 `unreachable default` 防止泄漏（宿主禁用 IPv6 时自动跳过）；macOS 上安装严格分裂路由。Windows 上另用动态 WFP 会话阻断其他程序经带默认路由的物理网卡主动发起的 TCP/UDP（`windows_wfp.rs` 的 `StrictGuard`），网络变化时在一个事务内更新。
- `linux.route-mode` 默认 `black`。`white` 需要 `auto-route`，除局域网、显式排除和带 `routing-mark` 的流量外全部进入 TUN，不保证公网入站连接的回包。选择 `contra-tun` 需要 `auto-route` 和 nftables conntrack。已选物理源地址的主动连接也受 TUN 路由约束，已跟踪的服务回包通过 OUTPUT 链读取连接方向、设置包标记并重新查路。
- `linux.route-mode: all-tun`（`alltun.rs`）：nftables 在 `prerouting` 给外部发起且目的为本机的 TCP/UDP/Echo 打 `auto-redirect-input-mark`，优先级 8791 导入 TUN，`local` 表规则移至 8792。设备包装层记录入站连接，入站包写回 TUN，回包经带 `routing-mark` 的原始套接字按原源地址发出。需要 `CAP_NET_RAW`。运行期间开启内核转发、关闭 `ip_early_demux`（内核拒绝转发已关联套接字的包）。对宿主设置的改动统一登记到 `restore.rs` 的 `Restore`，销毁时按相反顺序恢复，新增改动用 `sysctl` 或 `on_drop`。
- `auto-route-lan`（Linux 和 Windows；Windows 只接管默认路由所在网卡的网段，默认 `false`，需配合 `auto-route` 或 `linux.auto-redirect`）：关闭对局域网直连子网的默认豁免（不再安装 `suppress_prefixlength 0` 规则，且 `linux.auto-redirect` 不再自动排除本机直连子网），使所有 LAN 流量同样进入 TUN / 透明重定向。**警告：开启前必须先通过 `route-exclude-address`（例如网关主机路由 `192.168.1.1/32`、`fdxx::1/128`）或 `linux.exclude-interface` 排除网关及必要的管理网段，否则网关管理访问、局域网入向连接回包等会被拉入 TUN 导致断网或路由异常。**
- `linux.exclude-interface`（仅 Linux，需配合 `auto-route` 或 `linux.auto-redirect`）：为热点/下游接口添加 `iif`/`oif <iface> lookup main` 策略规则并在 `linux.auto-redirect` 中跳过。
- `linux.include-interface`（仅 Linux/Android，需配合 `linux.auto-redirect`）：未开启 `allow-lan` 时，`linux.auto-redirect` 的 `prerouting` 链默认仅接收 `device` 网卡的流量，可通过该项额外放行容器或虚拟机网桥（如 `docker0`、`virbr0`）。
- `linux.exclude-uid` 与 `linux.exclude-uid-range`（仅 Linux，需配合 `auto-route` 或 `linux.auto-redirect`，范围格式 `start:end` 或 `start-end`）：安装 `uidrange <start>-<end> lookup main` 规则并在 `linux.auto-redirect` 的 `output` 链按 `skuid` / `--uid-owner` 跳过。
- `fullcone` 默认关闭。三栈均支持 TUN DIRECT 数字目标共享外部端口。保留每个目标的路由与计量，按实际来源构造 UDP 回包。
- `forward-icmp`（默认 `blackhole`）：ping 的处理方式。可选 `blackhole`（丢弃）、`local`（栈内直接回包）、`route`（交给 Handler，按规则选择出站）。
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
- 目的端口 53 的 TCP/UDP 同样送入 `Handler`。根引擎按 `dns.hijack-dns` 决定是否接管。
- 支持 IPv4 与 IPv6 入向分片重组（有界缓冲与 30 秒超时清理）以及按配置 `mtu` 的出向自动分片；支持 ICMPv4/ICMPv6 Echo 应答；忽略组播与受限广播。

## 测试与平台说明

```sh
cargo test -p calibox-tun
cargo clippy -p calibox-tun --all-targets -- -D warnings
```

- 默认单测使用 Unix 数据报对模拟 TUN 设备，覆盖 TCP 双向传输、IPv4/IPv6 UDP、DNS、MTU=1420 分片重组与出向分片、ICMPv4/ICMPv6 Echo、配置校验与公开契约。
- `tests/netns.rs` 提供 `#[ignore]` 的 Linux 隔离网络命名空间实测（需在 `unshare --user --map-root-user --net` 中运行），验证真实 `mtu 1420` 设备、`auto-route` + `strict-route` + `exclude-interface` + `exclude-uid`、`linux.auto-redirect` 真实 TCP 透明重定向与 `CancellationToken` 以及 Drop 完整回滚。
- macOS (`src/macos.rs`) 使用 `tun-rs` + `smoltcp`；Windows (`src/windows.rs`) 支持 `smoltcp`、`mixed` 和 `system`（`mixed`/`system` 通过合成对端 IP、原地 RFC 1624 校验和改写与动态 WFP 会话隔离中继端口）。
- Android 的 VpnService 通过 `prepare_fd` / `serve_fd` 传入非阻塞 TUN fd，支持 `smoltcp`、`mixed` 和 `system` 栈（`mixed`/`system` 跳过 `SO_BINDTODEVICE` 并基于 TUN 子网合成对端 IP，推荐 `/30` 和 `/126` 前缀），支持可配 `mtu`、分片重组、ICMP、会话上限与 `fullcone`（拒绝宿主外路由选项）。
