---
title: tun / 虚拟网卡
sidebar_position: 8
---

# tun / 虚拟网卡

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
    route-exclude-address: ['192.0.2.0/24', '2001:db8:1::/48']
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

`proxy.tun` 提供三层 TUN 透明接管（Linux、macOS `utun`、Windows `Wintun`、Android `VpnService`）。

## `proxy.tun` 字段

**`inbound`**: `string`

必填。引用的已声明入站名称，写入 `Flow.inbound`。

**`device`**: `string`

默认 `calibox0`。`1..=15` 字节网卡名。创建/配置网卡需 `CAP_NET_ADMIN`。

**`file-descriptor`**: `int32`

可选。继承外部预打开的非阻塞原始 IP TUN fd（免 root）。不可与 `enable-auto-route` 或 `enable-auto-redirect` 同用。

**`stack`**: `string`

默认 `smoltcp`。协议栈：`smoltcp` | `mixed` | `system`（不支持 `gvisor`）。

**`mtu`**: `uint16`

默认 `1500`。仅 IPv4 时 `>= 576`，含 IPv6 时 `>= 1280`。

**`addresses`**: `[string]`

默认 `['172.19.0.1/32']`。单播 CIDR，禁落入 Fake-IP 池；`mixed`/`system` 或 `enable-auto-route` 开启时须含非回环地址。

**`enable-auto-route`**: `bool`

默认 `false`。通过 `NETLINK_ROUTE` 自动安装策略路由（需 `CAP_NET_ADMIN`）。

**`enable-auto-redirect`**: `bool`

默认 `false`。仅 Linux / Android，通过 `nf_tables` 启用内核级 TCP 透明重定向（需 `CAP_NET_ADMIN`）。

**`enable-strict-route`**: `bool`

默认 `false`。对未配置地址族写入 `unreachable default`，依赖 `enable-auto-route`。

**`enable-auto-route-lan`**: `bool`

默认 `false`。仅 Linux，关闭对局域网直连子网的默认豁免。

> 注意：开启 `enable-auto-route-lan: true` 前，必须在 `route-exclude-address` 中排除网关及必要管理网段，否则会导致断网。

**`route-exclude-address`**: `[string]`

默认 `[]`。豁免的目标 CIDR（唯一、非 `/0`、无主机位），依赖 `enable-auto-route` 或 `enable-auto-redirect`。

**`exclude-interface`**: `[string]`

默认 `[]`。豁免的入站网卡名（如 `docker0`、`ap0`）。

**`exclude-uid`**: `[uint32]`

默认 `[]`。豁免单个 UID。

**`exclude-uid-range`**: `[string]`

默认 `[]`。豁免 UID 闭区间，格式 `'start:end'` 或 `'start-end'`（`start <= end`）。

**`routing-mark`**: `uint32`

默认 `2026`。范围 `1..=2147483647`，注入出站与 DNS 套接字的防回环 `SO_MARK`。修改后需重启进程。

**`enable-endpoint-independent-nat`**: `bool`

默认 `false`。为命中 `DIRECT` 的 TUN UDP 会话启用 Fullcone NAT。

**`forward-icmp`**: `string`

默认 `blackhole`。取值：`blackhole`（`none`）丢弃 | `local` 合成 `ttl=64` 回包 | `proxy` 按 `route` 分流 | `direct` 带 `routing-mark` 直发 | `<网卡名>` 绑定指定网卡直发（需 `CAP_NET_RAW`）。

**`max-tcp-sessions`**: `usize`

默认 `8192`。最大并发 TCP 会话数（`0` 不限，与 `auto-redirect` 共享）。

**`max-udp-sessions`**: `usize`

默认 `2048`。最大并发 UDP 会话数（`0` 不限）。

### SystemProxyObject

```yaml
proxy:
  system-proxy:
    inbound: local-mixed
```

仅支持 Linux GNOME（`gsettings`），正常退出时恢复原设置。

**`inbound`**: `string`

必填。引用的本地入站名，仅接受 `http`、`socks5`、`mixed` 类型。

## 协议栈与路由表 2026

| `stack` | TCP | UDP | 约束 |
| --- | --- | --- | --- |
| `smoltcp`（默认） | 用户态 `netstack-smoltcp` | 用户态拆组包 | 全平台；受 `perf.tun-tcp-buffer-kb` 控制 |
| `mixed` | 内核 TCP 套接字 | 用户态拆组包 | Linux / Android；需非回环 TUN 地址 |
| `system` | 内核 TCP 套接字 | 内核 UDP 套接字 | Linux / Android；需非回环 TUN 地址 |

- Linux 原生设备模式下对每地址族选首个地址并用 `SO_BINDTODEVICE` 绑定 TUN。
- `file-descriptor` / `VpnService` 模式下跳过 `SO_BINDTODEVICE`，前缀 `<= 30`（v4）/ `<= 126`（v6）时推导相邻 peer IP（如 `.1/30` → `.2`）。
- 热重载时若 `device`、`mtu`、`addresses` 未变，`TunCache` 直接复用已有 fd 与 link index。
- 会话超时：TCP 建连 `30s`，UDP 空闲 `60s`。

| 优先级 | Linux | Android |
| --- | --- | --- |
| `8795` | `table 2026` 中写 `throw` 路由 | `dst <excluded>` → `goto 8801` |
| `8796` | `iif`/`oif <exclude-interface>` → `lookup main` | 同右 → `goto 8801` |
| `8797` | `uidrange` → `lookup main` | `uidrange` → `goto 8801` |
| `8798` | `lookup main suppress_prefixlength 0`（开 `dns-hijack` 时附加 `not dport 53`） | 同左 |
| `8800` | `not fwmark <routing-mark>` → `lookup 2026` | `not fwmark <android_fwmark>` → `lookup 2026` |
| `8801` | 保留 | `nop` |

- `enable-auto-redirect: true` 创建 `inet calibox_auto_redirect` 表（`NFT_TABLE_F_OWNER` 崩溃自动销毁），动态跟踪直连子网并绝不排除 `dns.fake-ip` 网段。
- 正常退出逆序回滚；`SIGKILL` 残留用 `ip rule` 与 `ip route show table 2026` 清理。
- 检测到 `systemd-resolved` stub 且 `dns.enable: true` 时自动经 D-Bus 接管，详见 [dns](/docs/config/dns/#systemd-resolved-接管)。

## Android VpnService C ABI v1

头文件：`include/calibox.h`；动态库：`libcalibox.so`。每个实例同时仅允许运行一个核心。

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

- 返回值：`0` 正常停止、`-1` 参数非法、`-2` 资源冲突、`-3` 配置或运行错误、`-4` 捕获 panic。
- `protect` 成功返回 `1`、失败返回 `0`（中止该次出站）；`release` 精确调用一次（含启动失败）。
- `stop` 为管道读端，写端写入 1 字节触发优雅停止。
- 回调可能在 Rust 工作线程并发调用，JNI 宿主须先 attach 线程。
- 配置保持 `enable-auto-route: false`、`enable-auto-redirect: false`、`route-exclude-address: []`，省略 `proxy.system-proxy`，用 `file-descriptor` 或 `CALIBOX_TUN_FD` 传入 fd。
- Android 独立 CLI 在 `--check` 阶段拒绝 `proxy.tun` 与 `proxy.system-proxy`。
