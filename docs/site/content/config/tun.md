---
title: tun
sidebar_position: 4
---

# tun

`proxy.tun` 提供三层 TUN 透明接管（Linux、macOS `utun`、Windows `Wintun`、Android `VpnService`）。`proxy.system-proxy` 仅支持 Linux GNOME（`gsettings`），只接受 `http` / `socks5` / `mixed` 入站，正常退出时恢复。

## `proxy.tun` 参数表

| 字段 | 类型 | 默认 | 约束 / 说明 |
| --- | --- | --- | --- |
| `inbound` | `string` | 必填 | 已声明的入站名，写入 `Flow.inbound` |
| `device` | `string` | `calibox0` | `1..=15` 字节网卡名（需 `CAP_NET_ADMIN`） |
| `file-descriptor` | `int32` | — | 继承外部非阻塞原始 IP TUN fd（免 root） |
| `stack` | `string` | `smoltcp` | `smoltcp` / `mixed` / `system`（不支持 `gvisor`） |
| `mtu` | `uint16` | `1500` | 仅 IPv4 `>= 576`；含 IPv6 `>= 1280` |
| `addresses` | `string[]` | `['172.19.0.1/32']` | 单播 CIDR，禁落入 Fake-IP 池；`mixed`/`system`/`auto-route` 需非回环地址 |
| `enable-auto-route` | `bool` | `false` | `NETLINK_ROUTE` 自动路由（需 `CAP_NET_ADMIN`） |
| `enable-auto-redirect` | `bool` | `false` | Linux/Android `nf_tables` TCP 透明重定向（需 `CAP_NET_ADMIN`） |
| `enable-strict-route` | `bool` | `false` | 对未配置地址族写入 `unreachable default`（依赖 `enable-auto-route`） |
| `enable-auto-route-lan` | `bool` | `false` | 仅 Linux；关闭 LAN 直连子网默认豁免（开启前须排除网关） |
| `route-exclude-address` | `string[]` | `[]` | 唯一、非 `/0`、无主机位 CIDR（依赖 `auto-route`/`auto-redirect`） |
| `exclude-interface` | `string[]` | `[]` | 豁免接口名（如 `docker0`、`ap0`） |
| `exclude-uid` | `uint32[]` | `[]` | 豁免单个 UID |
| `exclude-uid-range` | `string[]` | `[]` | `'start:end'` 或 `'start-end'`，`start <= end` |
| `routing-mark` | `uint32` | `2026` | `1..=2147483647`，出站与 DNS 防回环 `SO_MARK` |
| `enable-endpoint-independent-nat` | `bool` | `false` | 直连 `DIRECT` 的 UDP 会话启用 Fullcone NAT |
| `forward-icmp` | `string` | `blackhole` | `blackhole`(`none`) / `local` / `proxy` / `direct` / `<网卡名>` |
| `max-tcp-sessions` | `usize` | `8192` | 最大并发 TCP 会话（`0` 不限，与 `auto-redirect` 共享） |
| `max-udp-sessions` | `usize` | `2048` | 最大并发 UDP 会话（`0` 不限） |

`forward-icmp`：`blackhole` 丢弃；`local` 合成 `ttl=64` Echo Reply；`proxy` 还原 Fake-IP 后按 `route` 分流；`direct` 带 `routing-mark` 直发（回退 `SOCK_RAW` 时需 `CAP_NET_RAW`）；`<网卡名>` 绑定指定网卡直发（需 `CAP_NET_RAW`）。

## 协议栈对比

| `stack` | TCP | UDP | 约束 |
| --- | --- | --- | --- |
| `smoltcp`（默认） | 用户态 `netstack-smoltcp` | 用户态拆组包 | 全平台；受 `perf.tun-tcp-buffer-kb` 控制 |
| `mixed` | 内核 TCP 套接字 | 用户态拆组包 | Linux / Android；需非回环 TUN 地址 |
| `system` | 内核 TCP 套接字 | 内核 UDP 套接字 | Linux / Android；需非回环 TUN 地址 |

- Linux 原生设备模式下对每地址族选首个地址并用 `SO_BINDTODEVICE` 绑定 TUN。
- `file-descriptor` / `VpnService` 模式下跳过 `SO_BINDTODEVICE`，前缀 `<= 30`（v4）/ `<= 126`（v6）时推导相邻 peer IP（如 `.1/30` → `.2`）。
- 热重载时若 `device`、`mtu`、`addresses` 未变，`TunCache` 直接复用已有 fd 与 link index。
- 会话超时：TCP 建连 `30s`，UDP 空闲 `60s`。

## 自动路由（表 `2026`，优先级 `8795–8801`）

| 优先级 | Linux | Android |
| --- | --- | --- |
| `8795` | `table 2026` 中写 `throw` 路由 | `dst <excluded>` → `goto 8801` |
| `8796` | `iif`/`oif <exclude-interface>` → `lookup main` | 同右 → `goto 8801` |
| `8797` | `uidrange` → `lookup main` | `uidrange` → `goto 8801` |
| `8798` | `lookup main suppress_prefixlength 0`（开 `dns-hijack` 时附加 `not dport 53`） | 同左 |
| `8800` | `not fwmark <routing-mark>` → `lookup 2026` | `not fwmark <android_fwmark>` → `lookup 2026` |
| `8801` | 保留 | `nop` |

- `enable-auto-route-lan: true` 会移除 `8798` 的 `suppress_prefixlength 0` 并停用重定向直连子网排除，**开启前必须在 `route-exclude-address` 中排除网关**。
- `enable-auto-redirect: true` 创建 `inet calibox_auto_redirect` 表（`NFT_TABLE_F_OWNER` 崩溃自动销毁），动态跟踪直连子网并绝不排除 `dns.fake-ip` 网段。
- 正常退出逆序回滚；`SIGKILL` 残留用 `ip rule` 与 `ip route show table 2026` 清理。
- 修改 `routing-mark` 需重启进程。
- 若 `/etc/resolv.conf` 指向 `systemd-resolved` stub 且 `dns.enable: true`，自动经 D-Bus 接管并在退出时 `RevertLink`，详见 [dns](/docs/config/dns/#systemd-resolved-接管)。

## 示例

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
    routing-mark: 2026
    enable-endpoint-independent-nat: false
    forward-icmp: blackhole
    max-tcp-sessions: 8192
    max-udp-sessions: 2048
  system-proxy:
    inbound: local-mixed
```

## Android `VpnService` C ABI v1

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
- 配置中保持 `enable-auto-route: false`、`enable-auto-redirect: false`、`route-exclude-address: []`，省略 `proxy.system-proxy`，用 `file-descriptor` 或 `CALIBOX_TUN_FD` 传入 fd。
- Android 独立 CLI 在 `--check` 阶段拒绝 `proxy.tun` 与 `proxy.system-proxy`。
