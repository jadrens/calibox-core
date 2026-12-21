---
title: TUN 与透明代理
sidebar_position: 5
---

# TUN 与透明代理

`proxy.tun` 提供三层 TUN 透明流量接管（Linux / macOS `utun` / Windows `Wintun` / Android `VpnService` 继承 fd）。`proxy.system-proxy` 仅在 Linux GNOME 桌面可用（`gsettings`，仅接受 `http` / `socks5` / `mixed` 入站，正常退出时按逆序恢复）。

## `proxy.tun` 参数表

| 字段 | 类型 | 默认值 | 取值/约束 | 说明 |
| --- | --- | --- | --- | --- |
| `inbound` | `string` | 必填 | 引用 `inbounds` 中已声明名称 | 写入 `Flow.inbound`，供记账与 `IN-NAME` 规则匹配 |
| `device` | `string` | `calibox0`（macOS `utun`） | `1..=15` 字节合法网卡名 | 创建或复用的 TUN 设备名（需 `/dev/net/tun` 与 `CAP_NET_ADMIN`） |
| `file-descriptor` | `int32` | 无 | 预打开的非阻塞原始 IP TUN fd | 继承外部 fd（如 Android `VpnService`）；无需 root |
| `stack` | `string` | `smoltcp` | `smoltcp` / `mixed` / `system` | 协议栈实现（不支持 `gvisor`，`--check` 直接报错） |
| `mtu` | `uint16` | `1500` | 仅 IPv4 >= `576`；含 IPv6 >= `1280` | TUN 接口 MTU，支持双栈入向分片重组与出向分片 |
| `addresses` | `string[]` | `['172.19.0.1/32']` | 单播 CIDR，禁落入 Fake-IP 池 | `mixed`/`system` 与 `enable-auto-route` 下须含非回环地址 |
| `enable-auto-route` | `bool` | `false` | 布尔（需 `CAP_NET_ADMIN`） | 纯内核 `NETLINK_ROUTE` 自动安装策略路由（不依赖 `iproute2`） |
| `enable-auto-redirect` | `bool` | `false` | 布尔（仅 Linux/Android，需 `CAP_NET_ADMIN`） | 纯内核 `NETLINK_NETFILTER` `nf_tables` TCP 透明重定向 |
| `enable-strict-route` | `bool` | `false` | 依赖 `enable-auto-route` | 对未配置地址族安装 `unreachable default` 防泄漏（宿主禁用 IPv6 时跳过） |
| `enable-auto-route-lan` | `bool` | `false` | 仅 Linux；依赖 `auto-route` 或 `auto-redirect` | 关闭对 LAN 直连子网的默认豁免（见下方警告） |
| `route-exclude-address` | `string[]` | `[]` | 唯一、非 `/0`、无主机位的 CIDR；依赖 `auto-route`/`auto-redirect` | 排除的目标网段；`auto-route` 下须存在同族 TUN 地址 |
| `exclude-interface` | `string[]` | `[]` | `1..=15` 字节合法网卡名；依赖 `auto-route`/`auto-redirect` | 豁免热点/下游接口（`iif`/`oif` 走 `main`） |
| `exclude-uid` | `uint32[]` | `[]` | 依赖 `auto-route`/`auto-redirect` | 豁免单个 UID |
| `exclude-uid-range` | `string[]` | `[]` | `'start:end'` 或 `'start-end'`，`start <= end` | 豁免 UID 闭区间 |
| `routing-mark` | `uint32` | `2026` | `1..=2147483647` | 注入出站与内置 DNS 套接字的防回环 `SO_MARK` |
| `enable-endpoint-independent-nat` | `bool` | `false` | 布尔 | 为命中 `DIRECT` 的 TUN UDP 会话启用 Fullcone NAT |
| `forward-icmp` | `string` | `blackhole` | `blackhole`（别名 `none`）/ `local` / `proxy` / `direct` / `<网卡名>` | ICMPv4/ICMPv6 Echo Request 处理策略 |
| `max-tcp-sessions` | `usize` | `8192` | `0` 表示不限 | 最大并发 TCP 会话数（与 `auto-redirect` 共享） |
| `max-udp-sessions` | `usize` | `2048` | `0` 表示不限 | 最大并发 UDP 会话数 |

`forward-icmp` 语义：

- `blackhole` / `none`：静默丢弃。
- `local`：本地协议栈合成 `ttl=64` Echo Reply。
- `proxy`：还原 Fake-IP 后按 `route` 分流（远端 `calibox-core` ICMP 隧道或本地 `DIRECT`）。
- `direct`：还原 Fake-IP 后本机带 `routing-mark` 直发（无 `ping_group_range` 时回退 `SOCK_RAW` 需 `CAP_NET_RAW`）。
- `<网卡名>`：绑定指定物理网卡直发（需 `CAP_NET_RAW`）。

## 三栈对比

| `stack` | TCP | UDP | 适用平台与约束 |
| --- | --- | --- | --- |
| `smoltcp`（默认） | Rust 用户态 `netstack-smoltcp` | Rust 用户态拆组包 | 全平台通用；`addresses` 在手动路由下可为空；缓冲大小受 `perf.tun-tcp-buffer-kb` 控制 |
| `mixed` | Linux 内核 TCP 套接字 | Rust 用户态拆组包 | Linux / Android；至少需一个非回环 TUN 地址 |
| `system` | Linux 内核 TCP 套接字 | Linux 内核 UDP 套接字 | Linux / Android；至少需一个非回环 TUN 地址 |

内核中继（`mixed` / `system`）行为：

- Linux 原生设备模式下，为每个地址族选取首个接口地址并用 `SO_BINDTODEVICE` 限定到 TUN 设备，点对点 IPv6 地址使用 `nodad`。
- Android `VpnService` / `file-descriptor` 模式下跳过 `SO_BINDTODEVICE`，并在子网前缀 `<= 30`（IPv4）或 `<= 126`（IPv6）时自动推导相邻对端 IP（如 `172.19.0.1/30` -> `172.19.0.2`，`fdfe:dcba:9876::1/126` -> `fdfe:dcba:9876::2`）作为合成 peer 地址，确保内核回包经子网路由写回 `tun_fd`。
- 每个协议最多保留 32768 条映射，每 10 秒清理空闲至少 90 秒的条目。

会话超时：TCP 建连超时 30 秒，UDP 空闲 60 秒回收。三种栈均忽略组播与受限广播。

## `enable-auto-route`：表 2026 与优先级 8795–8801

Linux/Android 启用 `enable-auto-route: true` 时使用纯内核 `NETLINK_ROUTE` 在路由表 **`2026`** 建立默认路由（按 `addresses` 所含地址族安装），并按如下优先级安装策略路由规则：

| 优先级 | 规则语义（Linux） | 规则语义（Android） |
| --- | --- | --- |
| `8795` | `route-exclude-address` 走 `table 2026` `throw` 路由（不安装 8795 规则） | `dst <excluded>` -> `goto 8801` |
| `8796` | `iif`/`oif <exclude-interface>` -> `lookup main` | `iif`/`oif <exclude-interface>` -> `goto 8801` |
| `8797` | `uidrange <start>-<end>` -> `lookup main` | `uidrange <start>-<end>` -> `goto 8801` |
| `8798` | `lookup main suppress_prefixlength 0`（当 `dns.enable && dns.enable-dns-hijack` 时使用 `not dport 53 lookup main suppress_prefixlength 0`，内核不支持时自动回退） | `lookup main suppress_prefixlength 0`（另对 Android local network 表安装同优先级规则） |
| `8800` | `not fwmark <routing-mark>` -> `lookup 2026` | `not fwmark <android_fwmark>` -> `lookup 2026` |
| `8801` | 保留 | `nop`（旁路跳转锚点） |

- 启动时若发现表 `2026` 或优先级 `8795–8801` 存在残留规则/路由，会先清理再安装。
- 正常退出通过 `Drop` 守卫逆序回滚；若遭遇 `SIGKILL` 残留，请通过 `ip -4 rule`、`ip -6 rule` 与 `ip route show table 2026` 排查清理。
- 修改 `routing-mark` 需重启进程。
- 开启 `enable-strict-route: true` 时，对未配置地址族在表 `2026` 中写入 `unreachable default`。
- 开启 `dns.enable` 且检测到 `systemd-resolved` stub 时，自动通过 D-Bus 接管 TUN DNS 并在退出时 `RevertLink`（详见 [DNS](/docs/config/dns#systemd-resolved-dbus-自动接管与恢复)）。

## `enable-auto-route-lan` 与 `route-exclude-address`

- 默认 `enable-auto-route-lan: false` 时，优先级 `8798` 规则会保留 `main` 表中所有非默认路由（LAN、Docker 网桥、SSH 直连子网等），`enable-auto-redirect` 也会自动排除本机直连子网。
- 设为 `true` 时，**移除 `8798` 的 `suppress_prefixlength 0` 规则，且 `enable-auto-redirect` 停止自动排除直连子网**，使全部局域网流量进入 TUN / 透明重定向。
- **警告**：开启 `enable-auto-route-lan: true` 前，**必须**先在 `route-exclude-address`（如网关主机路由 `192.168.1.1/32`）或 `exclude-interface` 中排除网关及必要管理网段，否则会导致网关不可达、局域网入向回包异常或断网。

## `enable-auto-redirect`（Netlink `nf_tables`）

仅 Linux/Android 支持。启用后通过纯内核 `NETLINK_NETFILTER` 创建独立表 `inet calibox_auto_redirect`，将 TCP 流量透明重定向到本地监听器并通过 `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` 还原原始目标：

- 支持 `NFT_TABLE_F_OWNER`：进程异常崩溃时内核自动销毁该表。
- 若内核缺少 `nft_fib_inet` 模块，自动回退为显式本机地址排除集合。
- 实时订阅 `NETLINK_ROUTE` 动态刷新直连子网排除集，同时**绝不排除 `dns.fake-ip` 网段**。
- 自动跳过 `routing-mark`、回环/本机/组播、`route-exclude-address`、`exclude-interface`、`exclude-uid` / `exclude-uid-range`。
- 重定向后保留取消令牌（`CancellationToken`）与源地址 UID 归属查询，并共享 `max-tcp-sessions` 上限。

## Fullcone NAT（`enable-endpoint-independent-nat`）

- 默认 `false`。
- 开启后，最终命中 `DIRECT` 的 TUN UDP 流按 `(客户端源, 地址族, 绑定参数)` 共享同一个出站 UDP 套接字，允许映射存续期间接收来自任意第三方对端的新报文。
- 主目标为 Fake-IP 或域名时，主目标回包保留客户端原目的地址，仅第三方对端回包透传真实来源地址。
- 每个目标仍独立执行路由匹配、计量与会话配额占用；同源命中同一目标时回退独立套接字；最后一个关联会话关闭时回收共享映射。
- DNS 劫持与代理出站不受影响，仍走原有路径。

## `TunCache` 热重载

Linux 下 `calibox_tun::TunCache` 在进程内热重载（`PUT /configs` / `POST /restart` / `SIGHUP`）时，若 `device`、`mtu` 与 `addresses` 保持不变，将直接复用已打开的 TUN 文件描述符与内核 link index，实现零网卡重建平滑重载。

## Linux 完整示例

```yaml
proxy:
  tun:
    inbound: local-mixed
    device: calibox0
    stack: mixed
    mtu: 1420
    addresses: ['172.19.0.1/30', 'fdfe:dcba:9876::1/126']
    enable-auto-route: true
    enable-auto-redirect: false
    enable-strict-route: false
    enable-auto-route-lan: false
    route-exclude-address:
      - '192.0.2.0/24'
      - '2001:db8:1::/48'
    exclude-interface: ['docker0']
    exclude-uid: []
    exclude-uid-range: []
    routing-mark: 2026
    enable-endpoint-independent-nat: false
    forward-icmp: blackhole
    max-tcp-sessions: 8192
    max-udp-sessions: 2048
  system-proxy:
    inbound: local-mixed
```

## Android CLI 与 `VpnService` C ABI v1 宿主接入

### Android 原生 CLI

- 独立 CLI 在 `--check` 阶段拒绝 `proxy.tun` 与 `proxy.system-proxy`（Root 守护进程模式 `device` + `enable-auto-route: true` 需 root / `CAP_NET_ADMIN`）。
- 进程与 UID 匹配读取连接表及目标 `/proc/<pid>/{fd,cmdline,exe}`；普通 APK 受沙箱与 SELinux 限制，信息缺失时跳过对应条件。

### `VpnService` C ABI v1（`include/calibox.h`）

宿主通过 JNI 加载 `libcalibox.so`，调用阻塞入口 `calibox_run_v1`（每个库实例同时仅允许运行一个核心）：

```c
typedef struct {
    void *context;
    int32_t (*protect)(void *, int32_t fd);
    int32_t (*resolve_uid)(void *, int32_t protocol, const char *source, const char *target);
    size_t (*resolve_package)(void *, uint32_t uid, uint8_t *buffer, size_t capacity);
    void (*release)(void *);
} CaliboxHostV1;

int32_t calibox_run_v1(const char *path, int32_t tun, int32_t stop, const CaliboxHostV1 *host);
```

回调、权限与参数约定：

| 回调/参数 | 必填 | 语义与约束 |
| --- | --- | --- |
| `path` | 是 | UTF-8 YAML 配置文件路径 |
| `tun` | 是 | `VpnService.Builder.establish()` 返回的非阻塞原始 IP TUN fd（与 `proxy.tun.mtu` 一致，如 `1500` 或 `1420`）；调用期间宿主保持打开，核心仅关闭自身副本 |
| `stop` | 是 | 停止管道读端；向写端写 1 字节触发优雅停止，等待函数返回后再关闭原始 fd |
| `protect` | 是 | 对借用出站套接字调用 `VpnService.protect(fd)`；成功返回 `1`，失败返回 `0`（核心将中止该出站）；**无 root 下 `forward-icmp: proxy` 命中 `DIRECT` 时受 netd SELinux 限制无法 protect ICMP 套接字** |
| `resolve_uid` | 否 | `protocol` 为 `6`（TCP）或 `17`（UDP），端点为 `IPv4:port` 或 `[IPv6]:port`；可调用 Android 10+ `ConnectivityManager.getConnectionOwnerUid`，未知返回负数 |
| `resolve_package` | 否 | 写入最多 `capacity` 字节无 NUL 结尾的 UTF-8 包名（`PackageManager.getPackagesForUid`）；歧义、未知或缓冲不足返回 `0` |
| `release` | 否 | 每次传入非空回调表时**精确调用一次**（含启动失败路径）；`context` 须存活至 `release` 返回 |

返回值：`0` 正常停止、`-1` 参数非法、`-2` 资源冲突、`-3` 配置或运行时错误、`-4` 捕获到 Rust panic。

线程安全要求：所有回调可能在 Rust 工作线程上并发调用；JNI 宿主须先将工作线程附加到 JVM，禁止长期持有借用字符串/fd，禁止跨 C 边界展开异常。

`VpnService` 模式配置要点：

- 保持 `enable-auto-route: false`、`enable-auto-redirect: false`、`route-exclude-address: []`，省略 `proxy.system-proxy`。
- 推荐 `/30`（IPv4）与 `/126`（IPv6）地址并确保与 `VpnService.Builder.addAddress` 一致且在 VPN 路由内。
- 通过 `file-descriptor` 字段或 `CALIBOX_TUN_FD` 环境变量传入 fd。
- 将待劫持 DNS 地址路由进入 VPN 并按需开启 `dns.enable-dns-hijack: true`，且确保底层解析器走物理网络避免回环。
