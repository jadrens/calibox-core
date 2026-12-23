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

`proxy.tun` 通过三层 TUN 网卡透明接管流量．支持 Linux、macOS（`utun`）、Windows（`Wintun`）和 Android（`VpnService`）．

## `proxy.tun` 字段

**`inbound`**: `string`

TUN 流量所属的入站名称，写入 `Flow.inbound`．必填，必须是已声明的入站．

**`device`**: `string`

TUN 网卡名，长度为 `1–15` 字节．默认为 `calibox0`．创建和配置网卡需要 `CAP_NET_ADMIN`．

**`file-descriptor`**: `integer`

继承由外部打开的 TUN fd，无需 root．可选．该 fd 必须是非阻塞的原始 IP TUN．不能与 `enable-auto-route` 或 `enable-auto-redirect` 同时使用．

**`stack`**: `string`

TUN 使用的协议栈．可选值为 `smoltcp`、`mixed` 和 `system`．默认为 `smoltcp`．不支持 `gvisor`．

**`mtu`**: `integer`

TUN 网卡的 MTU．默认为 `1500`．仅使用 IPv4 时必须 `>= 576`，包含 IPv6 时必须 `>= 1280`．

**`addresses`**: `字符串列表`

TUN 网卡的地址，由单播 CIDR 组成．默认为 `['172.19.0.1/32']`．不能落在 Fake-IP 池内．

使用 `mixed` 或 `system` 协议栈，或者开启 `enable-auto-route` 时，必须包含非回环地址．

**`enable-auto-route`**: `boolean`

是否通过 `NETLINK_ROUTE` 自动安装策略路由．默认为 `false`．需要 `CAP_NET_ADMIN`．

**`enable-auto-redirect`**: `boolean`

是否通过 `nf_tables` 在内核中透明重定向 TCP．默认为 `false`．仅支持 Linux 和 Android，需要 `CAP_NET_ADMIN`．

**`enable-strict-route`**: `boolean`

是否为未配置的地址族写入 `unreachable default` 路由．默认为 `false`．依赖 `enable-auto-route`．

**`enable-auto-route-lan`**: `boolean`

是否同时接管局域网直连子网．默认为 `false`，即豁免这些子网．仅支持 Linux．

> 注意：设置 `enable-auto-route-lan: true` 之前，必须先在 `route-exclude-address` 中排除网关和必要的管理网段，否则会断网．

**`route-exclude-address`**: `字符串列表`

不接管的目标 CIDR 列表．默认为 `[]`．条目不能重复，不能为 `/0`，也不能包含主机位．依赖 `enable-auto-route` 或 `enable-auto-redirect`．

**`exclude-interface`**: `字符串列表`

不接管的入站网卡名，如 `docker0` 和 `ap0`．默认为 `[]`．

**`exclude-uid`**: `整数列表`

不接管的 UID 列表．默认为 `[]`．

**`exclude-uid-range`**: `字符串列表`

不接管的 UID 闭区间列表．默认为 `[]`．格式为 `'start:end'` 或 `'start-end'`，要求 `start <= end`．

**`routing-mark`**: `integer`

为出站与 DNS 套接字设置的 `SO_MARK`，用于防止流量回环．默认为 `2026`，取值范围为 `1–2147483647`．修改后需要重启进程．

**`enable-endpoint-independent-nat`**: `boolean`

是否为命中 `DIRECT` 的 TUN UDP 会话启用 Fullcone NAT．默认为 `false`．

**`forward-icmp`**: `string`

ICMP 的处理方式．默认为 `blackhole`．

- `blackhole`（别名 `none`）：丢弃．
- `local`：在本地合成 `ttl=64` 的回包．
- `proxy`：按 `route` 分流．
- `direct`：带上 `routing-mark` 直接发送．
- `<网卡名>`：绑定指定网卡直接发送，需要 `CAP_NET_RAW`．

**`max-tcp-sessions`**: `integer`

并发 TCP 会话数上限，与 `auto-redirect` 共享．默认为 `8192`，`0` 表示不限制．

**`max-udp-sessions`**: `integer`

并发 UDP 会话数上限．默认为 `2048`，`0` 表示不限制．

### `proxy.system-proxy`

```yaml
proxy:
  system-proxy:
    inbound: local-mixed
```

设置桌面系统代理．仅支持 Linux GNOME，通过 `gsettings` 修改，正常退出时恢复原设置．

**`inbound`**: `string`

系统代理指向的本地入站名称．必填．入站类型只能是 `http`、`socks5` 或 `mixed`．

## 协议栈与路由表 2026

| `stack` | TCP | UDP | 约束 |
| --- | --- | --- | --- |
| `smoltcp`（默认） | 用户态 `netstack-smoltcp` | 用户态拆包和组包 | 全平台；受 `perf.tun-tcp-buffer-kb` 控制 |
| `mixed` | 内核 TCP 套接字 | 用户态拆包和组包 | Linux / Android；需要非回环 TUN 地址 |
| `system` | 内核 TCP 套接字 | 内核 UDP 套接字 | Linux / Android；需要非回环 TUN 地址 |

- 使用 Linux 原生设备时，每个地址族选取首个地址，并用 `SO_BINDTODEVICE` 绑定 TUN．
- 使用 `file-descriptor` 或 `VpnService` 时，不调用 `SO_BINDTODEVICE`．IPv4 前缀 `<= 30` 或 IPv6 前缀 `<= 126` 时，会推导相邻的 peer IP，例如由 `.1/30` 得到 `.2`．
- 热重载时，如果 `device`、`mtu` 和 `addresses` 都没有变化，`TunCache` 会复用已有的 fd 与 link index．
- TCP 建立连接的超时为 `30s`，UDP 会话的空闲超时为 `60s`．

| 优先级 | Linux | Android |
| --- | --- | --- |
| `8795` | `table 2026` 中写 `throw` 路由 | `dst <excluded>` → `goto 8801` |
| `8796` | `iif`/`oif <exclude-interface>` → `lookup main` | 同右 → `goto 8801` |
| `8797` | `uidrange` → `lookup main` | `uidrange` → `goto 8801` |
| `8798` | `lookup main suppress_prefixlength 0`（开启 `dns-hijack` 时附加 `not dport 53`） | 同左 |
| `8800` | `not fwmark <routing-mark>` → `lookup 2026` | `not fwmark <android_fwmark>` → `lookup 2026` |
| `8801` | 保留 | `nop` |

- `enable-auto-redirect: true` 会创建 `inet calibox_auto_redirect` 表．该表带有 `NFT_TABLE_F_OWNER`，进程崩溃时自动销毁．内核会动态跟踪直连子网，但不会排除 `dns.fake-ip` 网段．
- 正常退出时按相反顺序撤销路由和规则．进程被 `SIGKILL` 终止时会有残留，请使用 `ip rule` 与 `ip route show table 2026` 检查并清理．
- 检测到 `systemd-resolved` stub 且 `dns.enable: true` 时，会自动通过 D-Bus 接管，详见 [dns](/docs/config/dns/#systemd-resolved-jie-guan)．

## Android VpnService C ABI v1

头文件为 `include/calibox.h`，动态库为 `libcalibox.so`．每个实例同时只能运行一个核心．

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

- 返回值 `0` 表示正常停止，`-1` 表示参数非法，`-2` 表示资源冲突，`-3` 表示配置或运行错误，`-4` 表示捕获到 panic．
- `protect` 成功时返回 `1`，失败时返回 `0`．失败会中止该次出站．
- `release` 只调用一次，启动失败时也会调用．
- `stop` 为管道读端．向写端写入 1 字节即可触发正常停止．
- 回调可能在 Rust 工作线程中并发调用，JNI 宿主必须先 attach 线程．
- 配置中请保持 `enable-auto-route: false`、`enable-auto-redirect: false` 和 `route-exclude-address: []`，并省略 `proxy.system-proxy`．fd 通过 `file-descriptor` 或 `CALIBOX_TUN_FD` 传入．
- Android 独立 CLI 在 `--check` 阶段拒绝 `proxy.tun` 与 `proxy.system-proxy`．
