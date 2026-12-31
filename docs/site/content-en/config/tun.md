---
title: tun
sidebar_position: 8
---

# tun

```yaml typical
proxy:
  tun:
    inbound: local-mixed      # Inbound that the traffic belongs to
    auto-route: true          # Send the traffic of this device to the TUN
```

```yaml full
proxy:
  tun:
    inbound: local-mixed                              # Inbound that the traffic is assigned to. Required
    auto-route: true                                  # Send the traffic of this machine to TUN. Default: false
    # device: calibox0                                # Name of the interface. Default: calibox0, utun on macOS
    # file-descriptor: 3                              # Use an open TUN device. Not with the route options. Default: none
    # stack: smoltcp                                  # smoltcp | mixed | system. Default: smoltcp
    # mtu: 1500                                       # At least 576, with IPv6 1280. Default: 1500
    # addresses: ['172.19.0.1/30', 'fd00:19::1/126']  # Default: ['172.19.0.1/32', 'fdfe:dcba:9876::1/126']
    # strict-route: false                             # Block IPv4 or IPv6 if TUN has no address for it. Default: false
    # auto-route-lan: false                           # Also capture traffic to the LAN. Default: false
    # route-exclude-address: ['192.0.2.0/24']         # Destinations that bypass TUN. Default: []
    # fullcone: false                                 # Full cone NAT for UDP through DIRECT. Default: false
    # forward-icmp: blackhole                         # blackhole | local | route. Default: blackhole
    # max-tcp-sessions: 8192                          # 0: unlimited. Default: 8192
    # max-udp-sessions: 2048                          # 0: unlimited. Default: 2048
    # linux:                                          # Linux and Android only
    #   route-mode: black                             # Linux source routing policy. Choose black, white, contra-tun or all-tun.
    #   auto-redirect: false                          # Redirect TCP, mark UDP/ICMP & DNAT DNS with nf_tables. Default: false
    #   include-interface: ['docker0']                # Bridges redirected when allow-lan is off. Default: []
    #   exclude-interface: ['ap0']                    # Interfaces that bypass TUN. Default: []
    #   exclude-uid: [1001]                           # Users that bypass TUN. Default: []
    #   exclude-uid-range: ['2000:2999']              # Ranges of users that bypass TUN. Default: []
    #   routing-mark: 2026                            # Mark of the core's own sockets, 1-2147483647. Default: 2026
    #   auto-redirect-input-mark: 0x2023              # Packet mark for auto-redirect UDP/ICMP steering, 1-2147483647. Default: 0x2023 (8227)
  # system-proxy:                                     # Linux (GNOME), macOS (networksetup), and Windows (WinINET). Default: not set
  #   inbound: local-mixed                            # An http, socks5 or mixed inbound. Required
```

`proxy.tun` captures layer 3 traffic. It is available on Linux, macOS (`utun`), Windows (`Wintun`) and Android (`VpnService`).

## `proxy.tun` Fields

**`inbound`**: `string`

The name of an existing inbound. TUN traffic counts as traffic of this inbound, for example for `IN-NAME` rules. Required.

**`device`**: `string`

The name of the TUN interface, `1–15` bytes long (up to `128` on Windows). Default value is `calibox0`. On macOS it is `utun`, which takes the next free number; `utun` with a number, such as `utun7`, is also possible. Requires `CAP_NET_ADMIN` on Linux.

**`file-descriptor`**: `integer`

The file descriptor of a raw IP TUN device that is already open. Optional. Linux and Android only. It needs no privileges. The program that opened the device manages the routes, so none of the route options (`auto-route` to `route-exclude-address`, and `route-mode`, `auto-redirect`, `include-interface` and `exclude-*` in `linux`) can be used.

**`stack`**: `string`

The network stack. Available values: `smoltcp`, `mixed`, `system`. Default value is `smoltcp`, the only one on macOS. See [the comparison](#stacks-table-2026).

**`mtu`**: `integer`

The MTU of the interface. Default value is `1500`. The minimum is `576` with IPv4 only and `1280` with IPv6.

**`addresses`**: `list of strings`

The addresses of the interface, as unicast CIDRs outside the Fake-IP pools. Default value is `['172.19.0.1/32', 'fdfe:dcba:9876::1/126']`, or only the first one if IPv6 is disabled on this system. It does not matter whether the network has IPv6 at the moment. Set only an IPv4 address if you need no IPv6, or if `mtu` is below `1280`. `auto-route`, `mixed` and `system` need at least one address, and `mixed` and `system` do not accept loopback addresses. On Windows, only one IPv4 address is possible.

**`auto-route`**: `boolean`

Whether to install the routes that send the traffic of this machine to TUN. Default value is `false`. On Linux and Android these are policy rules, see [the table](#stacks-table-2026), and need `CAP_NET_ADMIN`.

**`strict-route`**: `boolean`

Whether to block IPv4 or IPv6 if `addresses` has no address of that family, so that its traffic does not bypass TUN. Default value is `false`. Requires `auto-route`.

On Windows, it also uses the firewall platform of the system (WFP) to block programs that bind to a physical interface or its address. The routing table does not apply to them, so they would bypass TUN. Only TCP and UDP that other programs on this machine start through an interface with a default route are blocked. The LAN, `route-exclude-address`, DHCP and connections that other hosts open to this machine still work. With `auto-route-lan`, the LAN is blocked too. Other VPN clients may fail to connect, so add their servers to `route-exclude-address`. The rules disappear when the process exits or crashes, and the settings of Windows Firewall stay as they are.

**`auto-route-lan`**: `boolean`

Whether to capture LAN traffic too. Default value is `false`: the LAN that the host is connected to and other networks in the routing table are excluded automatically. Linux, macOS and Windows only.

On macOS and Windows, `true` only captures the networks of the interface that has the default route, and follows network changes. Networks of other interfaces, such as those of Hyper-V, WSL and VPNs, stay excluded. The connections of the core are bound to the default interface and could not reach them.

> Warning: Before setting `auto-route-lan: true`, add the gateway and management subnets to `route-exclude-address`. Otherwise the host may lose connectivity.

**`route-exclude-address`**: `list of strings`

Destinations that bypass TUN, as CIDRs. Default value is `[]`. Each CIDR must be unique, must not be `/0`, and must have its host bits set to zero. With `auto-route`, `addresses` needs an address of the same family.

`auto-route-lan`, `route-exclude-address` and the `linux.exclude-*` options require `auto-route` or `linux.auto-redirect`. On macOS and Windows, `auto-route`, `strict-route`, `auto-route-lan` and `route-exclude-address` are available.

**`fullcone`**: `boolean`

Whether to use Fullcone NAT for UDP flows routed to `DIRECT`. Default value is `false`.

**`forward-icmp`**: `string`

What happens to pings (ICMP echo requests). Default value is `blackhole`.

- `blackhole`: they are dropped.
- `local`: the core answers them itself, whether the target is reachable or not.
- `route`: [`route`](/docs/config/route/) chooses an outbound, as for TCP and UDP. Only outbounds of [level `L3`](/docs/config/outbounds/#traffic-levels) can carry pings. With any other outbound, they are dropped.

Pings through a `direct` outbound use its `interface-name` and `bind-address`. On Linux, they need `CAP_NET_RAW` if `net.ipv4.ping_group_range` does not include the group of the core.

**`max-tcp-sessions`**: `integer`

The maximum number of TCP sessions, shared with `linux.auto-redirect`. Default value is `8192`. `0` means unlimited.

**`max-udp-sessions`**: `integer`

The maximum number of UDP sessions. Default value is `2048`. `0` means unlimited. [`perf.udp-session-idle-secs`](/docs/config/perf/) sets when an idle session is closed.

**`linux`**: `object`

Options for Linux and Android. Other systems ignore them.

**`linux.route-mode`**: `black` | `white` | `contra-tun` | `all-tun`

The Linux default, `black`, preserves host routing for physical source addresses except for intercepted DNS queries. `contra-tun` requires `auto-route: true`, `CAP_NET_ADMIN`, nftables route chains with owner-bound tables and `nft_ct`. It works with or without `linux.auto-redirect`.

`white` requires `auto-route: true`. Everything enters TUN except local addresses, the LAN, explicit exclusions and traffic with the `routing-mark`. That includes connections bound to a physical source address and the replies of local services. It does not need nftables. When a host on the internet connects to a service on this machine, the replies do not go back the way they came and the connection usually fails, so use it only on machines that serve nothing to the internet.

`contra-tun` keeps local delivery, LAN policy and explicit exclusions. Other local connections enter TUN even when bound to a physical source address. For local service replies that would enter TUN, the output route chain at priority `-151` reads the cached conntrack direction and sets the packet's `routing-mark` for a new host route lookup. It preserves the connection mark and the original transport connection. Untracked, expired or unmatched tuples follow normal outbound routing. Existing untracked sessions may need to reconnect. Startup fails if rule installation fails.

`all-tun` does what `white` does and also passes the TCP connections, UDP packets and pings that other hosts send to this machine through TUN. Calibox remembers the connections that the other side opened, hands the inbound packets back to the kernel unchanged, and sends the replies of the local services out unchanged through the physical interface that the address belongs to. Both ends keep the same TCP connection. The rules and outbounds do not apply to these connections. Connections that this machine opens go through the rules as usual.

- It needs `auto-route: true`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, nftables with owner-bound tables, `nft_ct` and `nft_fib`.
- It turns on `net.ipv4.conf.all.forwarding`, and `net.ipv6.conf.all.forwarding` if TUN has an IPv6 address. Startup fails if it cannot. While it runs, this machine forwards packets of other devices like a router, so restrict that in the firewall if you do not want it. A forwarding kernel ignores IPv6 router advertisements by default, so interfaces with `accept_ra` at `1` are set to `2`.
- While it runs, `net.ipv4.ip_early_demux` is off and the rule for the `local` table is at priority 8792 instead of 0.
- All of this is restored on exit, including the forwarding settings of each interface. Settings that were already on stay on, and values that another program changed in the meantime are left alone. A killed process cannot restore kernel settings. The rule for the `local` table comes back at the next start with `auto-route`.
- The firewall sees an inbound connection in the `FORWARD` chain first, and then in the `INPUT` chain as coming from the TUN interface. If `FORWARD` drops by default, allow traffic to TUN. `INPUT` rules that restrict ports by physical interface no longer match, so make them cover the TUN interface too.
- Inbound packets from the LAN pass through TUN, and the replies use the LAN route directly. Connections from `route-exclude-address` and `linux.exclude-interface`, connections rewritten by DNAT, link-local addresses, multicast and broadcast stay out of TUN. A service bound to a physical interface (`SO_BINDTODEVICE`) does not receive packets that come back from TUN, so exclude that interface.

> Note: If you also use Docker, Podman or virtual machines, turn forwarding on permanently before you start `all-tun`. If `all-tun` was the one that turned it on, programs that start later find it on already, and `all-tun` turns it off when it exits or reloads. Containers and virtual machines then lose their network. Set `net.ipv4.ip_forward=1` in `/etc/sysctl.d/`, and `net.ipv6.conf.all.forwarding=1` if you use IPv6. Docker can also make the `FORWARD` chain drop by default. In that case, allow traffic to the TUN interface, or other hosts cannot reach the services on this machine.

In `white`, `contra-tun` and `all-tun`, the route back to a host on the internet points to TUN. If `rp_filter` of a physical interface is `1` (strict), the kernel drops what the internet sends, so set it to `2`. Calibox warns about such interfaces when it starts.

**`linux.auto-redirect`**: `boolean`

Whether to use `nf_tables` to redirect TCP transparently, steer UDP and ICMP echo requests into TUN by packet mark (`output_udp_icmp` / `prerouting_udp_icmp`), and DNAT port-53 TCP/UDP queries when `dns.hijack-dns` is enabled. It supports IPv4 and IPv6, and handles only the families in `addresses`. If `addresses` is empty, it redirects only TCP, for both families. Default value is `false`. Linux and Android only. Requires `CAP_NET_ADMIN`. When it is on, connections through `lfp` and `wireguard` outbounds do not keep [the TCP fingerprint of the system](/docs/protocols/lfp/#tcp-fingerprint).

**`linux.include-interface`**: `list of strings`

Additional ingress interfaces (such as container or VM bridges like `docker0`, `cni0` or `virbr0`) whose forwarded TCP traffic is accepted by `linux.auto-redirect` in `prerouting` when `allow-lan` is off. Default value is `[]`. Requires `linux.auto-redirect`; Linux and Android only. To accept forwarded traffic on all non-excluded LAN interfaces, bind a local proxy inbound to a non-loopback address or enable `allow-lan` through the API.

**`linux.exclude-interface`**: `list of strings`

Interfaces whose traffic bypasses TUN, such as `ap0`. Default value is `[]`. Must not overlap with `linux.include-interface`.

**`linux.exclude-uid`**: `list of integers`

UIDs that bypass TUN. Default value is `[]`.

**`linux.exclude-uid-range`**: `list of strings`

UID ranges that bypass TUN, written as `'start:end'` or `'start-end'`. Both ends are included. Default value is `[]`.

**`linux.routing-mark`**: `integer`

The `SO_MARK` set on outbound and DNS sockets to prevent routing loops. It is only set with `auto-route` or `linux.auto-redirect`. Default value is `2026`. The valid range is `1–2147483647`.

**`linux.auto-redirect-input-mark`**: `integer`

The firewall packet mark stamped by `linux.auto-redirect`'s `output_udp_icmp` and `prerouting_udp_icmp` chains on qualifying UDP and ICMP echo packets so policy routing steers them into table `2026`. Default value is `0x2023` (`8227`). The valid range is `1–2147483647`, and it must differ from `routing-mark`.

### `proxy.system-proxy`

```yaml
proxy:
  system-proxy:
    inbound: local-mixed
```

Sets the system proxy through `gsettings` (Linux GNOME), `networksetup` (macOS) or HKCU WinINET registry settings (Windows). Previous settings are restored on a clean exit. On macOS and Windows, the previous snapshot is also saved to `<data-dir>/.system-proxy-backup.json` and restored on the next startup after a crash.

**`inbound`**: `string`

The name of the inbound to use as the system proxy. Required. It must be an `http`, `socks5` or `mixed` inbound.

## macOS utun Notes

- Requires root (`sudo`) to open `utun` and modify BSD routes or DNS.
- Supports `stack: smoltcp` (the only stack on macOS) along with `auto-route`, `strict-route`, `auto-route-lan`, and `route-exclude-address`.
- Outbound sockets bind to the physical default interface via `IP_BOUND_IF` / `IPV6_BOUND_IF` and follow network changes detected over `PF_ROUTE` (including sleep-wake transitions). Virtual tunnel interfaces (`utun*`, etc.) are ignored.
- On macOS, the BSD routing table forbids duplicate connected prefixes, so `auto-route-lan` splits each LAN `/N` prefix of the physical default interface into two `/(N+1)` halves directed to `utun` (pinning the gateway route first when on-link). Link-local IPv6 gateways are scoped as `fe80::...%<iface>`.
- Orphaned split-default routes from a killed process are swept on startup.
- When `dns.enable` or `dns.hijack-dns` is enabled with `auto-route`, DNS servers on active `networksetup` services are pointed at the TUN DNS peers, flushed via `dscacheutil`/`mDNSResponder`, backed up to `/tmp/calibox-tun-dns-backup.json` for crash recovery, and restored on exit.
- Pings through a `direct` outbound work unprivileged via `IPPROTO_ICMP` datagram sockets when allowed by macOS.

## Windows Wintun Notes

- Requires Administrator privileges and the official Wintun `0.14.1` `wintun.dll` for the same processor type (amd64 or arm64) placed next to `calibox-core.exe`; its SHA-256 is verified before loading, and `System32`, `PATH`, and the current working directory are never searched.
- Supports `stack: smoltcp` (default and usually faster on Windows), `mixed`, and `system`, along with `auto-route`, `auto-route-lan`, `strict-route`, and `route-exclude-address`. `mixed` and `system` bind only to the TUN address and use a dynamic WFP session (destroyed automatically if the process exits or crashes) to permit only rewritten Wintun packets while blocking direct external or local connections. Routes and interface metric (`Metric=1`) are managed directly via `iphlpapi` without `netsh.exe`, and orphaned routes from an unclean exit are swept on startup. Without an IPv6 default gateway on the host, IPv6 entries in `route-exclude-address` are skipped with a warning.
- When `dns.enable` or `dns.hijack-dns` is enabled, Wintun adapter DNS is configured via dynamically resolved `SetInterfaceDnsSettings` (Windows 10 1809+) and cleared on exit. With `hijack-dns`, a dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`) blocks non-Wintun port-53 SMHNR leaks and is automatically removed by the kernel if the process exits or crashes. See [DNS leaks on Windows](/docs/config/dns/leak/).
- Pings through a `direct` outbound use `IcmpSendEcho2Ex` / `Icmp6SendEcho2` and do not require Administrator privileges.

## Stacks & Table 2026

| `stack` | TCP | UDP | Constraints |
| --- | --- | --- | --- |
| `smoltcp` (default) | Userspace `smoltcp` | Userspace | Cross-platform; sized by `perf.tun-tcp-buffer-kb` |
| `mixed` | Kernel TCP socket | Userspace | Linux / Android / Windows; non-loopback address required |
| `system` | Kernel TCP socket | Kernel UDP socket | Linux / Android / Windows; non-loopback address required |

`mixed` and `system` use the first address of each family. With `file-descriptor` or `VpnService`, they also need a second address in the same subnet, so use for example `/30` or `/126` instead of `/32` or `/128`.

| Priority | Linux | Android |
| --- | --- | --- |
| `8793` | `linux.auto-redirect` only: skip to 8801 for TUN input and `routing-mark` | `linux.auto-redirect` only: `android_fwmark(routing-mark)` → `goto 8801` |
| `8794` | `linux.auto-redirect` only: `fwmark <auto-redirect-input-mark>` and (with `hijack-dns`) `to <TUN DNS peer>` → `lookup 2026` | `linux.auto-redirect` only: `android_fwmark(auto-redirect-input-mark)` and `to <TUN DNS peer>` → `lookup 2026` |
| `8795` | `throw` routes in `table 2026` | `dst <excluded>` → `goto 8801` |
| `8796` | `iif`/`oif <exclude-interface>` → `lookup main` | Same → `goto 8801` |
| `8797` | `uidrange` → `lookup main` | `uidrange` → `goto 8801` |
| `8798` | `lookup main suppress_prefixlength 0`, with `not dport 53` if `hijack-dns` is on | `lookup main` and `lookup local_network`, both with `suppress_prefixlength 0` |
| `8799` | Skip to 8801 for TUN input and marked IPv4 packets. See below for IPv6 source selection. | — |
| `8800` | IPv4 selects forwarded, unbound and TUN-sourced traffic for table 2026. IPv6 looks up 2026 with `not fwmark <routing-mark>`. | `not fwmark <android_fwmark>` → `lookup 2026` |
| `8801` | `nop` | `nop` |

- The source selectors at 8799 and 8800 apply to `black`. In `white`, `contra-tun` and `all-tun`, 8799 skips TUN reinjection and 8800 uses `not fwmark <routing-mark> lookup 2026` for both families.
- `all-tun` also looks up table 2026 at 8791 for inbound packets with the `auto-redirect-input-mark`, and the `local` table at 8792 instead of priority 0.
- Linux installs 8799 only for configured address families. IPv4 matches `not iif lo`, `from 0.0.0.0/32 iif lo` and `from <TUN prefix> iif lo` at 8800. IPv6 sends local TUN sources to 8800 first, then skips to 8801 for other local sources matching `::/1` or `8000::/1`. Initial IPv6 lookups without a source skip those prefix tests.
- Linux derives unique TUN prefixes from `addresses` and uses only the interface address for a `/0`. Avoid overlap with physical networks. Local replies and sockets bound to sources outside these prefixes follow host routing. The separate nftables redirect policy still applies.
- With `auto-route` and `hijack-dns`, local port 53 queries take precedence over the physical source bypass. IPv4 looks up table 2026 at 8800. IPv6 jumps from 8799 to 8800 for the mark check. This covers resolvers bound to a physical source even without a DNS DNAT peer for that family. Explicit exclusions and upstream bypass marks still apply.
- `linux.auto-redirect: true` creates the table `inet calibox_auto_redirect` with `NFT_TABLE_F_OWNER`, so the kernel deletes it if the core crashes. The table contains `output` / `prerouting` (`nat` chains for TCP transparent redirect and port-53 TCP/UDP `dnat` when `hijack-dns` is enabled), `output_udp_icmp` / `prerouting_udp_icmp` (`route`/`filter` chains stamping `auto-redirect-input-mark` on non-exempt UDP and ICMP echo packets so priority `8794` steers them into TUN even when `auto-route` is off), and a `forward` accept chain when forwarding is enabled. When `allow-lan` is off, the `output` chains handle local host traffic while the `prerouting` chains only handle traffic from `linux.include-interface` (and `device`); enabling `allow-lan` opens `prerouting` to other non-excluded interfaces. The `dns.fake-ip` ranges are never excluded.
- With `auto-route-lan: true`, the rule with priority `8798` is left out.
- The rules and routes are removed on a clean exit. If the core was killed, they stay until it starts again with `auto-route`. Use `ip rule` and `ip route show table 2026` to find them.
- A reload keeps the interface if `device`, `mtu` and `addresses` have not changed.
- If the system uses the `systemd-resolved` stub, the core also configures it, see [`dns`](/docs/config/dns/#systemd-resolved).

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

- `calibox_run_v1` blocks until the core stops. It returns `0` after a clean stop, `-1` for an invalid argument, `-2` for a resource conflict, `-3` for a configuration or runtime error and `-4` for a caught panic.
- `protect` returns `1` on success and `0` on failure. On failure, the outbound connection is canceled.
- `resolve_uid`, `resolve_package` and `release` are optional. `release` is called exactly once, also if the start fails.
- `stop` is the read end of a pipe. Write one byte to the other end to stop the core.
- Callbacks can run on several worker threads at once. A JNI host must attach the thread first.

With `VpnService`, the app manages the routes: do not set any of the route options (`auto-route` to `route-exclude-address`, and `route-mode`, `auto-redirect`, `include-interface` and `exclude-*` in `linux`) and omit `proxy.system-proxy`. Outside this interface, the file descriptor can also be passed through `file-descriptor` or the environment variable `CALIBOX_TUN_FD`.
