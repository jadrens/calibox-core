---
title: tun
sidebar_position: 8
---

# tun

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

`proxy.tun` captures Layer-3 traffic on Linux, macOS (`utun`), Windows (`Wintun`), and Android (`VpnService`).

## `proxy.tun` Fields

**`inbound`**: `string`

Required. Name of a declared inbound assigned to `Flow.inbound`.

**`device`**: `string`

Default `calibox0`. Interface name (`1..=15` bytes). Requires `CAP_NET_ADMIN`.

**`file-descriptor`**: `int32`

Optional. Inherit a pre-opened non-blocking raw IP TUN fd (unprivileged). Mutually exclusive with `enable-auto-route` and `enable-auto-redirect`.

**`stack`**: `string`

Default `smoltcp`. Values: `smoltcp` | `mixed` | `system` (`gvisor` is unsupported).

**`mtu`**: `uint16`

Default `1500`. Minimum `576` (IPv4 only) or `1280` (with IPv6).

**`addresses`**: `[string]`

Default `['172.19.0.1/32']`. Unicast CIDRs outside Fake-IP pools; non-loopback required for `mixed`, `system`, or `enable-auto-route`.

**`enable-auto-route`**: `bool`

Default `false`. Install policy routing via `NETLINK_ROUTE` (`CAP_NET_ADMIN`).

**`enable-auto-redirect`**: `bool`

Default `false`. Linux/Android `nf_tables` TCP transparent redirect (`CAP_NET_ADMIN`).

**`enable-strict-route`**: `bool`

Default `false`. Install `unreachable default` for unconfigured families; requires `enable-auto-route`.

**`enable-auto-route-lan`**: `bool`

Default `false`. Linux only; disables default LAN subnet bypass.

> Warning: Before setting `enable-auto-route-lan: true`, exclude your gateway and management subnets in `route-exclude-address` to avoid losing connectivity.

**`route-exclude-address`**: `[string]`

Default `[]`. Unique, non-`/0`, host-zero CIDRs excluded from auto-route/redirect.

**`exclude-interface`**: `[string]`

Default `[]`. Bypassed inbound interfaces (e.g. `docker0`, `ap0`).

**`exclude-uid`**: `[uint32]`

Default `[]`. Individual bypassed UIDs.

**`exclude-uid-range`**: `[string]`

Default `[]`. Closed UID ranges formatted as `'start:end'` or `'start-end'`.

**`routing-mark`**: `uint32`

Default `2026`. Range `1..=2147483647`. Loop-prevention `SO_MARK` applied to outbound and DNS sockets; restart required to change.

**`enable-endpoint-independent-nat`**: `bool`

Default `false`. Fullcone NAT for UDP flows hitting `DIRECT`.

**`forward-icmp`**: `string`

Default `blackhole`. Values: `blackhole` (`none`) | `local` (`ttl=64`) | `proxy` | `direct` | `<iface>` (`CAP_NET_RAW`).

**`max-tcp-sessions`**: `usize`

Default `8192` (`0` = unlimited, shared with `auto-redirect`).

**`max-udp-sessions`**: `usize`

Default `2048` (`0` = unlimited).

### SystemProxyObject

```yaml
proxy:
  system-proxy:
    inbound: local-mixed
```

Linux GNOME only (`gsettings`), restored on clean exit.

**`inbound`**: `string`

Required. Must reference an `http`, `socks5`, or `mixed` inbound.

## Stacks & Table 2026

| `stack` | TCP | UDP | Constraints |
| --- | --- | --- | --- |
| `smoltcp` (default) | Userspace `netstack-smoltcp` | Userspace | Cross-platform; sized by `perf.tun-tcp-buffer-kb` |
| `mixed` | Kernel TCP socket | Userspace | Linux / Android; non-loopback address required |
| `system` | Kernel TCP socket | Kernel UDP socket | Linux / Android; non-loopback address required |

| Priority | Linux | Android |
| --- | --- | --- |
| `8795` | `throw` routes in `table 2026` | `dst <excluded>` → `goto 8801` |
| `8796` | `iif`/`oif <exclude-interface>` → `lookup main` | Same → `goto 8801` |
| `8797` | `uidrange` → `lookup main` | `uidrange` → `goto 8801` |
| `8798` | `lookup main suppress_prefixlength 0` (`not dport 53` when hijacking DNS) | Same |
| `8800` | `not fwmark <routing-mark>` → `lookup 2026` | `not fwmark <android_fwmark>` → `lookup 2026` |
| `8801` | Reserved | `nop` |

- `enable-auto-redirect: true` creates `inet calibox_auto_redirect` with `NFT_TABLE_F_OWNER` (auto-deleted on crash) and never excludes `dns.fake-ip` ranges.
- `TunCache` reuses the existing fd and link index on reload when `device`, `mtu`, and `addresses` are unchanged.

## Android VpnService C ABI v1

Header: `include/calibox.h`; library: `libcalibox.so`. One running instance per library copy.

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

Return codes: `0` clean stop, `-1` invalid arg, `-2` conflict, `-3` config/runtime error, `-4` panic. Keep `enable-auto-route: false`, `enable-auto-redirect: false`, `route-exclude-address: []`, omit `proxy.system-proxy`, and pass the fd via `file-descriptor` or `CALIBOX_TUN_FD`.
