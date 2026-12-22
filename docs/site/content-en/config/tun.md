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

`proxy.tun` captures layer 3 traffic. It is available on Linux, macOS (`utun`), Windows (`Wintun`) and Android (`VpnService`).

## `proxy.tun` Fields

**`inbound`**: `string`

The name of an existing inbound. TUN traffic is assigned to it through `Flow.inbound`. Required.

**`device`**: `string`

The name of the TUN interface, `1–15` bytes long. Default value is `calibox0`. Requires `CAP_NET_ADMIN`.

**`file-descriptor`**: `integer`

A non-blocking raw IP TUN file descriptor that is already open. Optional. It needs no privileges. It cannot be used with `enable-auto-route` or `enable-auto-redirect`.

**`stack`**: `string`

The network stack. Available values: `smoltcp`, `mixed`, `system`. Default value is `smoltcp`. `gvisor` is not supported.

**`mtu`**: `integer`

The MTU of the interface. Default value is `1500`. The minimum is `576` with IPv4 only and `1280` with IPv6.

**`addresses`**: `list of strings`

The addresses of the interface, as unicast CIDRs outside the Fake-IP pools. Default value is `['172.19.0.1/32']`. A non-loopback address is required for `mixed`, `system` and `enable-auto-route`.

**`enable-auto-route`**: `boolean`

Whether to install policy routing through `NETLINK_ROUTE`. Default value is `false`. Requires `CAP_NET_ADMIN`.

**`enable-auto-redirect`**: `boolean`

Whether to redirect TCP transparently with `nf_tables`. Default value is `false`. Linux and Android only. Requires `CAP_NET_ADMIN`.

**`enable-strict-route`**: `boolean`

Whether to install `unreachable default` for address families that are not configured. Default value is `false`. Requires `enable-auto-route`.

**`enable-auto-route-lan`**: `boolean`

Whether to capture LAN subnets, which are bypassed by default. Default value is `false`. Linux only.

> Warning: Before setting `enable-auto-route-lan: true`, add the gateway and management subnets to `route-exclude-address`. Otherwise the host may lose connectivity.

**`route-exclude-address`**: `list of strings`

CIDRs excluded from auto-route and auto-redirect. Default value is `[]`. Each CIDR must be unique, must not be `/0`, and must have its host bits set to zero.

**`exclude-interface`**: `list of strings`

Inbound interfaces that bypass TUN, such as `docker0` or `ap0`. Default value is `[]`.

**`exclude-uid`**: `list of integers`

UIDs that bypass TUN. Default value is `[]`.

**`exclude-uid-range`**: `list of strings`

UID ranges that bypass TUN, written as `'start:end'` or `'start-end'`. Both ends are included. Default value is `[]`.

**`routing-mark`**: `integer`

The `SO_MARK` set on outbound and DNS sockets to prevent routing loops. Default value is `2026`. The valid range is `1–2147483647`. Changing it requires a restart.

**`enable-endpoint-independent-nat`**: `boolean`

Whether to use Fullcone NAT for UDP flows routed to `DIRECT`. Default value is `false`.

**`forward-icmp`**: `string`

How ICMP is handled. Available values: `blackhole` (alias `none`), `local` (`ttl=64`), `proxy`, `direct`, `<iface>` (requires `CAP_NET_RAW`). Default value is `blackhole`.

**`max-tcp-sessions`**: `integer`

The maximum number of TCP sessions, shared with `auto-redirect`. Default value is `8192`. `0` means unlimited.

**`max-udp-sessions`**: `integer`

The maximum number of UDP sessions. Default value is `2048`. `0` means unlimited.

### `proxy.system-proxy`

```yaml
proxy:
  system-proxy:
    inbound: local-mixed
```

Sets the GNOME system proxy through `gsettings`. Linux only. The previous settings are restored on a clean exit.

**`inbound`**: `string`

The name of the inbound to use as the system proxy. Required. It must be an `http`, `socks5` or `mixed` inbound.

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

- `enable-auto-redirect: true` creates the table `inet calibox_auto_redirect` with `NFT_TABLE_F_OWNER`, so the kernel deletes it if the core crashes. The `dns.fake-ip` ranges are never excluded.
- On reload, `TunCache` reuses the existing file descriptor and link index if `device`, `mtu` and `addresses` have not changed.

## Android VpnService C ABI v1

The header is `include/calibox.h` and the library is `libcalibox.so`. Each loaded copy of the library can run one instance.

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

Return codes:

- `0`: clean stop.
- `-1`: invalid argument.
- `-2`: conflict.
- `-3`: configuration or runtime error.
- `-4`: panic.

On Android, keep `enable-auto-route: false`, `enable-auto-redirect: false` and `route-exclude-address: []`, and omit `proxy.system-proxy`. Pass the file descriptor through `file-descriptor` or `CALIBOX_TUN_FD`.
