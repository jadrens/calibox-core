---
title: tun / 虚拟网卡
sidebar_position: 8
---

# tun / 虚拟网卡

```yaml typical
proxy:
  tun:
    inbound: local-mixed      # 流量所属的入站
    auto-route: true          # 将本机流量导入 TUN
```

```yaml full
proxy:
  tun:
    inbound: local-mixed                              # 流量所属的入站．必填
    auto-route: true                                  # 将本机流量导入 TUN．默认：false
    # device: calibox0                                # 网卡名．默认：calibox0，macOS 为 utun
    # file-descriptor: 3                              # 使用已打开的 TUN 设备．不能与路由选项同用．默认：无
    # stack: smoltcp                                  # smoltcp | mixed | system．默认：smoltcp
    # mtu: 1500                                       # 至少 576，使用 IPv6 时至少 1280．默认：1500
    # addresses: ['172.19.0.1/30', 'fd00:19::1/126']  # 默认：['172.19.0.1/32', 'fdfe:dcba:9876::1/126']
    # strict-route: false                             # TUN 没有 IPv4 或 IPv6 地址时阻断该协议．默认：false
    # auto-route-lan: false                           # 同时接管局域网流量．默认：false
    # route-exclude-address: ['192.0.2.0/24']         # 不经过 TUN 的目标．默认：[]
    # fullcone: false                                 # 经 DIRECT 的 UDP 使用 Fullcone NAT．默认：false
    # forward-icmp: blackhole                         # blackhole | local | route．默认：blackhole
    # max-tcp-sessions: 8192                          # 0：不限．默认：8192
    # max-udp-sessions: 2048                          # 0：不限．默认：2048
    # linux:                                          # 仅对 Linux 和 Android 有效
    #   route-mode: black                             # Linux 选源策略．可选 black、white、contra-tun 或 all-tun
    #   auto-redirect: false                          # 用 nf_tables 接管 TCP 重定向、UDP/ICMP 打标与 DNS DNAT．默认：false
    #   include-interface: ['docker0']                # 未开启 allow-lan 时允许透明转发的网桥．默认：[]
    #   exclude-interface: ['ap0']                    # 不经过 TUN 的网卡．默认：[]
    #   exclude-uid: [1001]                           # 不经过 TUN 的用户．默认：[]
    #   exclude-uid-range: ['2000:2999']              # 不经过 TUN 的用户范围．默认：[]
    #   routing-mark: 2026                            # 内核自身套接字的标记，1-2147483647．默认：2026
    #   auto-redirect-input-mark: 0x2023              # auto-redirect UDP/ICMP 打标导流标记，1-2147483647．默认：0x2023 (8227)
  # system-proxy:                                     # 支持 Linux (GNOME)、macOS (networksetup) 与 Windows (WinINET)．默认：不设置
  #   inbound: local-mixed                            # http、socks5 或 mixed 入站．必填
```

`proxy.tun` 通过三层 TUN 网卡透明接管流量．支持 Linux、macOS（`utun`）、Windows（`Wintun`）和 Android（`VpnService`）．

## `proxy.tun` 字段

**`inbound`**: `string`

已有入站的名称．TUN 流量视为该入站的流量，例如用于 `IN-NAME` 规则．必填．

**`device`**: `string`

TUN 网卡名，长度为 `1–15` 字节，在 Windows 上最长 `128` 字节．默认为 `calibox0`．在 macOS 上默认为 `utun`，自动使用下一个空闲编号，也可以指定编号，如 `utun7`．在 Linux 上需要 `CAP_NET_ADMIN`．

**`file-descriptor`**: `integer`

已经打开的原始 IP TUN 设备的文件描述符．可选．仅支持 Linux 和 Android，无需特权．路由由打开设备的程序管理，因此不能使用任何路由选项（`auto-route` 至 `route-exclude-address`，以及 `linux` 中的 `route-mode`、`auto-redirect`、`include-interface` 和 `exclude-*`）．

**`stack`**: `string`

TUN 使用的协议栈．可选值为 `smoltcp`、`mixed` 和 `system`．默认为 `smoltcp`，macOS 只支持该值．参见[对比表](#xie-yi-zhan-yu-lu-you-biao-2026)．

**`mtu`**: `integer`

TUN 网卡的 MTU．默认为 `1500`．仅使用 IPv4 时必须 `>= 576`，包含 IPv6 时必须 `>= 1280`．

**`addresses`**: `字符串列表`

TUN 网卡的地址，由单播 CIDR 组成．默认为 `['172.19.0.1/32', 'fdfe:dcba:9876::1/126']`，本机系统禁用 IPv6 时只有前一个．网络暂时没有 IPv6 不影响默认值．只需要 IPv4，或 `mtu` 小于 `1280` 时，请只填 IPv4 地址．不能落在 Fake-IP 池内．

使用 `auto-route`、`mixed` 或 `system` 时至少需要一个地址，其中 `mixed` 和 `system` 不接受回环地址．在 Windows 上只能设置一个 IPv4 地址．

**`auto-route`**: `boolean`

是否安装路由，将本机流量导入 TUN．默认为 `false`．在 Linux 和 Android 上使用策略路由，见[下表](#xie-yi-zhan-yu-lu-you-biao-2026)，需要 `CAP_NET_ADMIN`．

**`strict-route`**: `boolean`

`addresses` 中没有 IPv4 或 IPv6 地址时，是否阻断该协议的流量，防止其绕过 TUN．默认为 `false`．依赖 `auto-route`．

在 Windows 上还会用系统防火墙平台（WFP）阻断绑定物理网卡或其地址的程序，它们不受路由表约束，否则会绕过 TUN．只阻断本机其他程序经带默认路由的网卡主动发起的 TCP 和 UDP．局域网、`route-exclude-address`、DHCP 和外部主动访问本机的连接不受影响，开启 `auto-route-lan` 时局域网也会阻断．其他 VPN 客户端可能因此无法连接，请将其服务器加入 `route-exclude-address`．规则随进程退出或崩溃自动消失，不修改 Windows 防火墙的设置．

**`auto-route-lan`**: `boolean`

是否同时接管局域网流量．默认为 `false`，即自动排除当前直连的局域网，以及路由表中已配置的其他网段．支持 Linux、macOS 和 Windows．

在 macOS 和 Windows 上，`true` 只接管默认路由所在网卡的网段，并随网络变化更新．其他网卡（如 Hyper-V、WSL 和 VPN）的网段仍然排除，因为核心的出站连接绑定在默认网卡上，无法到达这些网段．

> 注意：设置 `auto-route-lan: true` 之前，必须先在 `route-exclude-address` 中排除网关和必要的管理网段，否则会断网．

**`route-exclude-address`**: `字符串列表`

不经过 TUN 的目标 CIDR．默认为 `[]`．条目不能重复，不能为 `/0`，主机位必须为零．使用 `auto-route` 时，`addresses` 中必须有同一地址族的地址．

`auto-route-lan`、`route-exclude-address` 和 `linux.exclude-*` 依赖 `auto-route` 或 `linux.auto-redirect`．macOS 与 Windows 支持 `auto-route`、`strict-route`、`auto-route-lan` 和 `route-exclude-address`．

**`fullcone`**: `boolean`

是否为命中 `DIRECT` 的 TUN UDP 会话启用 Fullcone NAT．默认为 `false`．

**`forward-icmp`**: `string`

ping（ICMP Echo 请求）的处理方式．默认为 `blackhole`．

- `blackhole`：丢弃．
- `local`：由内核直接应答，无论目标是否可达．
- `route`：与 TCP 和 UDP 一样按 [`route`](/docs/config/route/) 选择出站．只有 [`L3` 级别](/docs/config/outbounds/#ke-chuan-shu-de-liu-liang)的出站能传输 ping，选中其他出站时丢弃．

经 `direct` 出站发送的 ping 使用该出站的 `interface-name` 和 `bind-address`．Linux 上，`net.ipv4.ping_group_range` 不包含当前用户组时需要 `CAP_NET_RAW`．

**`max-tcp-sessions`**: `integer`

并发 TCP 会话数上限，与 `linux.auto-redirect` 共享．默认为 `8192`，`0` 表示不限制．

**`max-udp-sessions`**: `integer`

并发 UDP 会话数上限．默认为 `2048`，`0` 表示不限制．空闲会话何时关闭由 [`perf.udp-session-idle-secs`](/docs/config/perf/) 决定．

**`linux`**: `object`

仅对 Linux 和 Android 有效的选项，其他系统忽略．

**`linux.route-mode`**: `black` | `white` | `contra-tun` | `all-tun`

Linux 默认使用 `black`，保留已选物理源地址的主机路由，启用劫持的 DNS 查询除外．`contra-tun` 需要 `auto-route: true`、`CAP_NET_ADMIN`、支持所有者绑定的 nftables 路由链和 `nft_ct`．它可以独立于 `linux.auto-redirect` 使用．

`white` 需要 `auto-route: true`．除本机地址、局域网、显式排除和带 `routing-mark` 的流量外，其余流量都进入 TUN，绑定物理源地址的连接和本机服务的回包也不例外．它不依赖 nftables．外网主动访问本机服务时，回包不会从原路返回，连接通常会失败，因此只适合不对外提供服务的机器．

`contra-tun` 保留本机地址、局域网和显式排除规则．其余本机连接即使绑定物理源地址也进入 TUN．对原本会进入 TUN 的本机服务回包，`output` 路由链在优先级 `-151` 读取内核缓存的连接方向，为回复方向设置 `routing-mark`，重新查主机路由．不修改连接标记，不重新建立代理连接．未跟踪、已过期或未命中反向元组的包按普通出站处理．启用前已建立但未被跟踪的连接可能需要重连．无法安装规则时启动失败．

`all-tun` 在 `white` 的基础上，让外部主动访问本机的 TCP、UDP 和 ping 也先经过 TUN．Calibox 记住由对方发起的连接，把入站包原样交还内核，再把本机服务的回包从该地址所属的物理接口原样发出，双方仍是同一条 TCP 连接．这些连接不经过规则和出站．本机主动发起的连接照常匹配规则．

- 需要 `auto-route: true`、`CAP_NET_ADMIN`、`CAP_NET_RAW`、支持所有者绑定的 nftables 表、`nft_ct` 和 `nft_fib`．
- 启动时自动开启 `net.ipv4.conf.all.forwarding`，TUN 配置了 IPv6 地址时也开启 `net.ipv6.conf.all.forwarding`，无法开启则启动失败．运行期间本机会像路由器一样转发其他设备的包，不需要时请用防火墙限制．内核在转发时默认忽略 IPv6 路由通告，因此还会把 `accept_ra` 为 `1` 的接口改为 `2`．
- 运行期间会关闭 `net.ipv4.ip_early_demux`，并把 `local` 表的规则从优先级 0 移到 8792．
- 以上改动在退出时恢复，各接口原有的转发设置也会恢复．原本已开启的设置不变，运行期间被其他程序改过的值也不会覆盖．进程被强制结束时无法恢复内核设置，`local` 表的规则会在下次启用 `auto-route` 启动时恢复．
- 防火墙会先在 `FORWARD` 链看到入站连接，再在 `INPUT` 链看到它来自 TUN 网卡．`FORWARD` 默认丢弃时要放行到 TUN 的流量，按物理接口限制端口的 `INPUT` 规则也要改为同时匹配 TUN 网卡，否则不再生效．
- 局域网对端的入站包经过 TUN，回包按局域网路由直接发出．来自 `route-exclude-address` 和 `linux.exclude-interface` 的连接、被 DNAT 改写的连接、链路本地地址、组播和广播不经过 TUN．绑定到物理接口（`SO_BINDTODEVICE`）的服务收不到经 TUN 交还的包，请排除该接口．

> 注意：同时使用 Docker、Podman 或虚拟机时，请在启动 `all-tun` 之前永久开启转发．如果转发是由 `all-tun` 开启的，之后启动的程序会以为它本来就开着，而 `all-tun` 退出或重载时会将它关闭，容器和虚拟机随即断网．可以在 `/etc/sysctl.d/` 中设置 `net.ipv4.ip_forward=1`，使用 IPv6 时再设置 `net.ipv6.conf.all.forwarding=1`．Docker 还可能将 `FORWARD` 链的默认策略设为丢弃，此时需要放行到 TUN 网卡的流量，否则外部无法访问本机服务．

`white`、`contra-tun` 和 `all-tun` 会让公网来源的反向路由指向 TUN．物理接口的 `rp_filter` 为 `1`（严格）时，内核会丢弃公网发来的包，请改为 `2`．启动时会对这样的接口给出警告．

**`linux.auto-redirect`**: `boolean`

是否通过 `nf_tables` 在内核中透明重定向 TCP、通过防火墙打标（`output_udp_icmp` / `prerouting_udp_icmp`）将 UDP 与 ICMP Echo 导流进 TUN，并在启用 `dns.hijack-dns` 时对 53 端口 TCP/UDP 执行防火墙 `dnat`．IPv4 和 IPv6 都支持，只处理 `addresses` 中已有的地址族．`addresses` 为空时只重定向 TCP，包括两种地址族．默认为 `false`．仅支持 Linux 和 Android，需要 `CAP_NET_ADMIN`．启用后，经 `lfp` 和 `wireguard` 出站的连接不再保留[系统的 TCP 指纹](/docs/protocols/lfp/#tcp-zhi-wen)．

**`linux.include-interface`**: `字符串列表`

未开启局域网访问（`allow-lan`）时，允许由 `linux.auto-redirect` 在 `prerouting` 链中透明转发的额外入站网卡（如容器网桥 `docker0`、`cni0` 或虚拟机网桥 `virbr0`）．默认为 `[]`．依赖 `linux.auto-redirect`，仅支持 Linux 和 Android．需要转发整张局域网的流量时，也可以把本地代理入站监听在非回环地址或通过控制接口开启 `allow-lan`．

**`linux.exclude-interface`**: `字符串列表`

流量不经过 TUN 的网卡，如 `ap0`．默认为 `[]`．不能与 `linux.include-interface` 包含同一张网卡．

**`linux.exclude-uid`**: `整数列表`

不接管的 UID 列表．默认为 `[]`．

**`linux.exclude-uid-range`**: `字符串列表`

不接管的 UID 闭区间列表．默认为 `[]`．格式为 `'start:end'` 或 `'start-end'`．

**`linux.routing-mark`**: `integer`

为出站与 DNS 套接字设置的 `SO_MARK`，用于防止流量回环．仅在启用 `auto-route` 或 `linux.auto-redirect` 时设置．默认为 `2026`，取值范围为 `1–2147483647`．

**`linux.auto-redirect-input-mark`**: `integer`

`linux.auto-redirect` 的 `output_udp_icmp` 与 `prerouting_udp_icmp` 链为待接管 UDP 和 ICMP Echo 数据包打上的防火墙标记，策略路由据此将其送入表 `2026`．默认为 `0x2023`（`8227`），取值范围为 `1–2147483647`，且不能与 `routing-mark` 相同．

### `proxy.system-proxy`

```yaml
proxy:
  system-proxy:
    inbound: local-mixed
```

通过 `gsettings`（Linux GNOME）、`networksetup`（macOS）或 HKCU WinINET 注册表（Windows）设置系统代理．正常退出时自动恢复原设置；macOS 和 Windows 额外将原配置写入 `<data-dir>/.system-proxy-backup.json`，进程异常崩溃后下次启动自动恢复．

**`inbound`**: `string`

系统代理指向的本地入站名称．必填．入站类型只能是 `http`、`socks5` 或 `mixed`．

## macOS utun 说明

- 打开 `utun` 以及修改 BSD 路由或 DNS 需要 root 权限（`sudo`）．
- 支持 `stack: smoltcp`（macOS 上唯一可用协议栈），以及 `auto-route`、`strict-route`、`auto-route-lan` 和 `route-exclude-address`．
- 出站套接字通过 `IP_BOUND_IF` / `IPV6_BOUND_IF` 绑定到当前物理默认网卡，并通过 `PF_ROUTE` 监听网络变化与休眠唤醒，自动忽略 `utun*` 等虚拟网卡．
- BSD 路由表不允许与物理网卡直连路由重复的 `(dest, mask)` 条目，因此 `auto-route-lan` 会把默认网卡的每个 `/N` 局域网子网拆成两个 `/(N+1)` 半区导入 `utun`（直连网关会先固定到物理网卡）；链路本地 IPv6 网关会自动带上 `%<iface>` 作用域．
- 启动时自动清理上次异常退出残留的分裂默认路由或 `strict-route` 阻断路由．
- 在 `auto-route` 下启用 `dns.enable` 或 `dns.hijack-dns` 时，通过 `networksetup` 将活跃网络服务的 DNS 指向 TUN DNS 对端，调用 `dscacheutil`/`mDNSResponder` 刷新缓存，并备份至 `/tmp/calibox-tun-dns-backup.json` 以便崩溃后恢复，退出时原样还原．
- 经 `direct` 出站的 ping 使用 `IPPROTO_ICMP` 数据报套接字发送（视系统权限而定，无需 root）．

## Windows Wintun 说明

- 需以管理员权限运行，并将处理器类型相同（amd64 或 arm64）的官方 Wintun `0.14.1` 的 `wintun.dll` 放在 `calibox-core.exe` 同目录；加载前会核对文件 SHA-256，不会从 `System32`、`PATH` 或当前工作目录加载．
- 支持 `stack: smoltcp`（默认，通常更快）、`mixed` 和 `system`，以及 `auto-route`、`auto-route-lan`、`strict-route` 和 `route-exclude-address`．`mixed` 和 `system` 只监听 TUN 地址，并通过动态 WFP 会话（进程退出或崩溃时自动销毁）仅放行来自 Wintun 的改写流量，阻断外部和本机其他程序直连．路由与接口跃点数（`Metric=1`）直接通过 `iphlpapi` 管理，不调用 `netsh.exe`，启动时自动清扫上次崩溃残留的路由．主机没有 IPv6 默认网关时，跳过 `route-exclude-address` 中的 IPv6 网段并记录警告．
- 启用 `dns.enable` 或 `dns.hijack-dns` 时，通过动态加载的 `SetInterfaceDnsSettings`（Windows 10 1809+）配置 Wintun 网卡 DNS 并在退出时清除；启用 `hijack-dns` 时还会开启 WFP 动态会话（`FWPM_SESSION_FLAG_DYNAMIC`），阻断非 Wintun 网卡的 53 端口 SMHNR 泄漏（进程崩溃时由内核自动销毁规则）．参见 [Windows 上的 DNS 泄漏](/docs/config/dns/leak/)．
- 经 `direct` 出站的 ping 通过 `IcmpSendEcho2Ex` / `Icmp6SendEcho2` 发送，无需管理员权限．

## 协议栈与路由表 2026

| `stack` | TCP | UDP | 约束 |
| --- | --- | --- | --- |
| `smoltcp`（默认） | 用户态 `smoltcp` | 用户态拆包和组包 | 全平台；受 `perf.tun-tcp-buffer-kb` 控制 |
| `mixed` | 内核 TCP 套接字 | 用户态拆包和组包 | Linux / Android / Windows；需要非回环 TUN 地址 |
| `system` | 内核 TCP 套接字 | 内核 UDP 套接字 | Linux / Android / Windows；需要非回环 TUN 地址 |

`mixed` 和 `system` 使用每个地址族的首个地址．使用 `file-descriptor` 或 `VpnService` 时，还需要同一子网中的另一个地址，因此请使用 `/30` 或 `/126` 等前缀，不要使用 `/32` 或 `/128`．

| 优先级 | Linux | Android |
| --- | --- | --- |
| `8793` | 仅 `linux.auto-redirect`：TUN 回注流量与 `routing-mark` 跳至 8801 | 仅 `linux.auto-redirect`：`android_fwmark(routing-mark)` → `goto 8801` |
| `8794` | 仅 `linux.auto-redirect`：`fwmark <auto-redirect-input-mark>` 与（启用 `hijack-dns` 时）`to <TUN DNS 对端>` → `lookup 2026` | 仅 `linux.auto-redirect`：`android_fwmark(auto-redirect-input-mark)` 与 `to <TUN DNS 对端>` → `lookup 2026` |
| `8795` | `table 2026` 中写 `throw` 路由 | `dst <excluded>` → `goto 8801` |
| `8796` | `iif`/`oif <exclude-interface>` → `lookup main` | 同左 → `goto 8801` |
| `8797` | `uidrange` → `lookup main` | `uidrange` → `goto 8801` |
| `8798` | `lookup main suppress_prefixlength 0`，启用 `hijack-dns` 时附加 `not dport 53` | `lookup main` 和 `lookup local_network`，均为 `suppress_prefixlength 0` |
| `8799` | TUN 回注流量跳至 8801；IPv4 的 `routing-mark` 也跳至 8801．IPv6 本机源地址见下文 | — |
| `8800` | IPv4 转发、未选源和 TUN 网段源地址查表 2026．IPv6 使用 `not fwmark <routing-mark>` 查表 2026 | `not fwmark <android_fwmark>` → `lookup 2026` |
| `8801` | `nop` | `nop` |

- 表中 8799 和 8800 的源地址选择只适用于 `black`．`white`、`contra-tun` 和 `all-tun` 在 8799 排除 TUN 回注流量，双栈均在 8800 使用 `not fwmark <routing-mark> lookup 2026`．
- `all-tun` 另外在 8791 将带 `auto-redirect-input-mark` 的入站包查表 2026，并在 8792 查 `local` 表，取代优先级 0 的规则．
- Linux 仅对已配置的地址族安装 8799．IPv4 在 8800 依次匹配 `not iif lo`、`from 0.0.0.0/32 iif lo` 和 `from <TUN 网段> iif lo`．IPv6 在 8799 先将本机 TUN 网段源地址送往 8800，再用 `::/1` 和 `8000::/1` 将其他已选源的本机流量送往 8801．未选源的 IPv6 查路会跳过源前缀匹配．
- 源网段来自 `addresses`，同网段只安装一次，`/0` 仅取接口地址．请避免与物理接口网段重叠．源地址在这些网段外的本机回包及显式绑定该地址的出站流量沿用主机路由．独立的 nftables 重定向仍然生效．
- 启用 `auto-route` 和 `hijack-dns` 后，本机发往端口 53 的查询优先于物理源地址旁路．IPv4 在 8800 查表，IPv6 在 8799 跳至 8800 检查标记．即使该地址族没有可用的 DNS DNAT 对端，已绑定物理源地址的查询也能进入 TUN．显式排除和上游绕行标记仍生效．
- `linux.auto-redirect: true` 会创建 `inet calibox_auto_redirect` 表．该表带有 `NFT_TABLE_F_OWNER`，进程崩溃时由系统删除．表中包含 `output` / `prerouting`（`nat`：TCP 透明重定向与 `hijack-dns` 下的 53 端口 TCP/UDP `dnat`）、`output_udp_icmp` / `prerouting_udp_icmp`（`route`/`filter`：为非豁免 UDP 与 ICMP Echo 打上 `auto-redirect-input-mark` 并经优先级 `8794` 导入 TUN，即使未开启 `auto-route` 也能接管 UDP/ICMP）以及转发启用时的 `forward` 放行链．未开启 `allow-lan` 时，`output` 系列链处理本机发出的流量，`prerouting` 系列链只处理来自 `linux.include-interface`（及 `device`）的流量；开启 `allow-lan` 后才会接管其余非豁免网卡的转发流量．`dns.fake-ip` 网段始终不会被排除．
- `auto-route-lan: true` 时，不安装优先级为 `8798` 的规则．
- 正常退出时会删除规则和路由．进程被强制终止时会残留，直到下次以 `auto-route` 启动．可以用 `ip rule` 和 `ip route show table 2026` 查看．
- 重载时，如果 `device`、`mtu` 和 `addresses` 没有变化，会保留网卡．
- 系统使用 `systemd-resolved` stub 时，内核还会对其进行设置，见 [`dns`](/docs/config/dns/#systemd-resolved-jie-guan)．

## Android VpnService C ABI v1

头文件为 `include/calibox.h`，动态库为 `libcalibox.so`．每个加载的动态库只能运行一个实例．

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

- `calibox_run_v1` 会阻塞到内核停止．返回 `0` 表示正常停止，`-1` 表示参数无效，`-2` 表示资源冲突，`-3` 表示配置或运行错误，`-4` 表示捕获到 panic．
- `protect` 成功时返回 `1`，失败时返回 `0`．失败时取消该出站连接．
- `resolve_uid`、`resolve_package` 和 `release` 可选．`release` 只调用一次，启动失败时也会调用．
- `stop` 是管道的读端．向写端写入一个字节即可停止内核．
- 回调可能在多个工作线程中同时运行．JNI 宿主必须先 attach 线程．

使用 `VpnService` 时，路由由应用管理：不要设置任何路由选项（`auto-route` 至 `route-exclude-address`，以及 `linux` 中的 `route-mode`、`auto-redirect`、`include-interface` 和 `exclude-*`），并省略 `proxy.system-proxy`．不使用此接口时，也可以通过 `file-descriptor` 或环境变量 `CALIBOX_TUN_FD` 传入文件描述符．
