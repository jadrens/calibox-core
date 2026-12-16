# 调试日志

## 2026-12-15 · Linux 本机联调

以下命令从工作区根目录执行。Rust 1.96.0。运行时默认使用 `info`，调试时可临时开启 `RUST_LOG=calibox=debug`。调试日志包含查询域名与连接地址。

### Fake-IP 与策略切换

```sh
cargo build --locked
cargo test -p calibox-dns
cargo test -p calibox --test contract
```

UDP 和 TCP DNS 为同一域名返回同一 IPv4 地址。两条 SOCKS5 连接在切组前后分别到达 A、B，两端收到同一目标域名和端口。旧连接仍能向 A 发送数据。清除映射后旧地址被拒绝，再查域名获得另一地址。16 个并发同名请求复用一个槽位。`--check` 能拒绝指向缺失入站的 TUN 和系统代理。

排查时先找 `fake-ip lease`，再通过 `route` 的 `host`、`target` 和 `name` 确认还原结果、规则目标及最终出站。`Fake-IP rejected` 表示反查失败，检查租约保留时间、缓存清除和数据库路径。`SERVFAIL` 需对照 `DNS lease failed` 检查容量和保留槽位。

### 路由数据与 Linux 进程

用现有 Mihomo 的 `GeoIP.dat`、`GeoSite.dat` 通过配置检查，包含 `GEOIP,CN`、`GEOSITE,gfw` 和 `AND` 中的两个 GeoSite 分类。另用真实回环 TCP 套接字验证 `PROCESS-NAME`、`GEOIP,LAN` 与 `DST-PORT` 同时命中后到达 `DIRECT`。仅有域名时使用域名规则，目标 IP 规则需要真实 IP 元数据。

### Linux TUN 与桌面代理

```sh
python3 tests/interop/linux_netns.py
```

需支持用户和网络命名空间，提供 `/dev/net/tun`、`unshare`、`ip`、`gsettings` 与 GNOME 代理 schema。测试在独立网络命名空间内创建真实 TUN 和测试路由，GSettings 使用临时 keyfile。验证 UDP/TCP DNS、Fake-IP 还原、逻辑入站匹配、TCP 回显，以及 SIGTERM 后设备释放与代理设置恢复。实际桌面 dconf 会话未参与测试。

最初 DNS TCP 客户端正常关闭后出现连接失败日志。读取长度前缀时区分帧间 EOF 与不完整帧，复测正常关闭无误报。

### HY2

模块互测记录显示，官方 v2.14.0 的双向 TCP 和 32、3000 字节 UDP 通过。v2.6.5 双向 TCP 和 32、1100 字节 UDP 通过，3000 字节 UDP 超时。这批旧版本互测只覆盖单次收发。持续会话另见下文。当前拥塞控制选项见 [HY2 模块说明](../crates/hy2/README.md)。


### 2026-12-15 DNS 入口与开关

`cargo test --locked -p calibox --test contract` 启动实际进程，在无 TUN 的 SOCKS5 入站检查四种组合。开启拦截后，多次 TCP 查询与 UDP ASSOCIATE 应答一致。关闭内置 DNS 时预占 TCP 监听端口仍能启动，UDP 端口可绑定，租约文件未创建。`GET /configs` 返回对应的布尔值与模式。

`python3 tests/interop/linux_netns.py` 在真实 TUN 中测试相同组合。截获 `localhost` 查询时，内置 DNS 返回池内地址，系统解析器返回回环地址。关闭拦截时 TCP 和 UDP 53 均命中 `MATCH,REJECT`。第一次测试把地址池误写成只匹配 198.18，实际分配到了 198.19，改为按 `198.18.0.0/15` 校验后通过。每轮退出检查设备释放和代理设置恢复。

### 2026-12-15 双栈回环

在同一端口分别绑定 `127.0.0.1` 和 `::1`，用 SOCKS5 CONNECT 和 UDP ASSOCIATE 访问 `localhost`，规则 `DOMAIN,localhost,DIRECT`。`prefer: ipv4` 的 TCP/UDP 均到 IPv4，`ipv6` 均到 IPv6。省略字段和 `default` 均遵循此机的 IPv6 优先顺序。只在另一地址族监听的 TCP 测试也成功。控制器值符合配置，非法值通过 `--check` 验证会被拒绝。`cargo test -p calibox-dns preference_preserves_order` 复测同族地址排序。

关闭拦截的 TUN 回归中，TCP 53 命中 `REJECT` 后，客户端有时立即断开，有时等待超时。测试同时检查 TCP/UDP 53 的目标、拒绝规则和客户端无应答，连续四轮共 16 组通过。

### 2026-12-15 Fake-IP 分配与迁移

`cargo test --locked -p calibox-dns` 覆盖多段分配、耗尽、过期回绕、隔离、并发复用和旧库迁移。真实 UDP 测试以 `198.19.0.0/30`、`198.18.0.0/29` 为顺序地址池，首两个 A 应答为 `198.19.0.2`、`198.18.0.2`，第七个新域名返回 `SERVFAIL`。双栈切换到随机模式后重启，已分配的六个 IPv4 和两个 IPv6 均复用。新库省略分配模式后分别发起 32 个 A 和 AAAA 查询，每族地址均唯一，重复查询全部命中原租约。仅 IPv6 配置下 A 返回空应答，AAAA 正常分配。

## DNS 开关、静态解析与淘汰

`cargo test -p calibox-dns --locked` 验证同秒访问下的 FIFO、LRU、LFU 顺序，反查即使关闭滑动续期也会更新访问统计。单地址池已满时分配失败，原域名仍可反查。hosts 用例覆盖总开关、两类来源、同名覆盖、系统别名和单栈缺失。将静态 IP 放入活动假地址池会触发配置错误。

实际 UDP 监听下，默认随机模式每族 32 个地址均唯一且复查一致。两个 `/30` 和两个 `/126` 顺序分配后，额外查询返回 `SERVFAIL`。关闭 `dns.ipv6` 后，控制器显示空 IPv6 地址池和默认偏好，hosts 与 Fake-IP 的 AAAA 都返回空应答。再启用并切换分配模式，旧库仍返回原地址。验证了 Linux 系统 hosts 的 localhost 和配置的双栈域名。

`python3 tests/interop/linux_netns.py` 通过 `enable`、`dns-hijack` 和 `ipv6` 的八组组合。截获时检查 TCP/UDP 的 A 和 AAAA，关闭截获时核对拒绝规则。每次退出均释放 TUN 并恢复隔离的 GSettings。

## 2026-12-16 ARM64 真实出站验证（历史构建）

在 `172.31.2.1`（x3399，Linux aarch64）临时启动静态 calibox 调试构建。两个回环 SOCKS5 入站分别通过 `IN-NAME` 固定到 `hkal1_hy2` 和 `twpq1_dirtls`，末条规则为 `MATCH,REJECT`。使用现有客户端 `hy2_hkal1` 的标准 Hysteria 2 参数和 `land_vl_twpq1` 的 ECH-splice 参数。节点认证配置仅在内存中传递。

每站查询一次 A 记录，把同一 Fake-IP 交给两个入站。`curl` 通过 SOCKS5 发送 IP，TLS 1.3 按原域名校验证书。路由日志均还原出原域名并选中预期出站。下表为单次端到端总耗时，含首次建连，单位为秒。

| 出站 | Cloudflare trace | 出口地区 | gstatic generate_204 |
| --- | --- | --- | --- |
| `hkal1_hy2` | 200，2.911 | HK | 204，0.153 |
| `twpq1_dirtls` | 200，3.299 | TW | 204，0.466 |

四次证书校验结果均为 0。测试范围为 TCP 上的 HTTPS。探活仅建立并关闭回环 TCP 连接，因此启动后出现一次 `unexpected end of file`，早于四条实际选路。进程退出码 0，远端临时目录已清理。

## 2026-12-16 · 三种 TUN 栈的真实设备测试

在工作区构建后运行 `python3 tests/interop/linux_netns.py`。本机独立 Linux 网络命名空间内，`system`、`mixed`、`smoltcp` 分别遍历 `dns.enable`、`dns.dns-hijack`、`dns.ipv6` 八种组合，共 24 组通过。每轮核对 `GET /configs`，并从 `/proc/net/tcp`、`/proc/net/udp` 检查 TUN IPv4 地址上实际存在的内核监听。三种模式依次为 TCP 与 UDP、仅 TCP、无内核中继监听。

开启截获时验证 UDP 与 TCP 的 A / AAAA 应答，关闭时核对拒绝规则。Fake-IP 生效时验证 IPv4 和启用后的 IPv6 目标、逻辑入站及域名规则、32 KiB 双向 TCP 回显，同一个 UDP 源端口向两个目标端口发送后逆序回复。所有轮次退出后 TUN 均释放，临时 GSettings 均恢复。

最初 Python 超时套接字单次 `recv` 的大流量断言失败。改用循环读取并校验完整字节序列后通过。配置回归还发现 serde 展开的选项会忽略拼错的字段，已在外层 `Tun` 增加未知字段校验，并在 `--check` 测试中覆盖拼写错误与空地址列表。

工作区首次全量测试中，`dns_switches_without_tun` 和 `fake_ip_route_group_and_flush` 超时，单独运行通过。随后四轮全量回归均为 69 项通过、1 项忽略，超时原因尚未定位。单独执行忽略的 Xray dirtls 互测通过，已有 TLS 回显、格式化检查、构建、Clippy 和两份配置检查也通过。

## 2026-12-16 · route 校验

`--check` 接受非空 `route`，拒绝 `rule`、`rules`、空列表和新旧字段混用。Linux 示例、Geo 数据和进程路由配置均通过检查。工作区 69 项通过、1 项忽略，Clippy、24 组真实 TUN 与 TLS 回显均通过。

- 本机和 ARM64 都在隔离网络命名空间中跑完 24 组 DNS 组合和 3 组双栈自动路由，逐次核对设备和策略清理。第二块 TUN 模拟真实上行，验证包含网段、排除网段、标记选路和实际 DIRECT 出包。表 2022、优先级 8999 和 9000 分别冲突时启动失败，已有路由及规则保持原值。ARM64 缺少 gsettings，GNOME 设置启用和恢复仅在本机验证。
- 无 TUN 的并发 CLI 测试曾在首次读取控制器响应时连接重置，另有启动失败。仅同时预留 DNS 的 TCP 和 UDP 端口后仍能复现。将测试子进程启动与端口交接串行化后，两个 Tokio 工作线程下连续 100 轮通过，默认线程数下再通过 20 轮。尚未直接捕获导致重置的系统调用。CLI 配置回归覆盖自动路由空地址、手动模式排除网段、默认网段和错误地址族。

## 2026-12-16 · 单进程 Rust 回归

从工作区根目录运行。Python 驱动依赖 cryptography 与支持 HTTP/3 的 curl，协议两端均为 calibox。`linux_netns.py` 需要可创建用户、网络命名空间和 TUN 设备。

```sh
cargo build --workspace --locked
python3 tests/interop/tls_echo.py
python3 tests/interop/native.py
python3 tests/interop/linux_netns.py
```

- Linux 本机格式、编译、Clippy（拒绝警告）、示例配置和 133 项工作区测试通过，0 项忽略。协议脚本给 calibox 的 `PATH` 设为空，覆盖 `--check` 和启动。48 个 HY2 与 48 个 VLESS 模拟出站启动后，在所有线程的 children 列表中观察到 0 个子进程。单次空闲 VmRSS 为 25740 KiB，未测负载峰值。
- TLS 回显第一次按单次读取判断完整性，遇到 TCP 分段会误报。改为累计读取后通过。dirtls 验证 Fake-IP、TLS 1.3 直通、TLS 1.2 和明文回落、服务端先发、错误用户拒绝、逐用户种子及 128 KiB 跨记录传输。限定源站最高 TLS 1.2 或仅接受 P-384 时，日志确认重新拨号后回落并通过证书验证。
- HY2 和 VLESS 均通过连续 UDP、同一源端口复用、多回包和独立源站 HTTP/3。额外在隔离网络启用回环并设置 `TEST_H3_PORT=443` 复测。验证了 HY2 多用户、BBR 配置和开启 0-RTT 时的连接，未独立验证早期数据是否命中。旧实现验证过的扩展特性以当前[配置说明](configuration.md#协议后端)为准。
- 本机和 ARM64 静态构建在隔离网络分别通过 27 组 TUN 用例，含三种栈的双栈自动路由、冲突拒绝、回滚及设备清理。ARM64 缺少 gsettings，GNOME 系统代理恢复仅在本机测试。此前真实节点访问结果来自历史版本。
- `172.31.2.1` 的 ARM64 回环复测通过。临时测试驱动改用 OpenSSL 生成证书与密钥。96 个模拟节点启动后 0 个子进程，单次空闲 VmRSS 为 17092 KiB。Fake-IP、TLS 1.3、TLS 1.2、降级、HRR、明文、持续 UDP 和 HTTP/3 通过。HTTP/3 目标端口动态分配。远端临时目录已删除。

## 2026-12-16 · 完整示例校验

- 在工作区根目录运行 `target/debug/calibox --check -c examples/linux.yaml` 通过。隔离网络启动默认示例，四个 TCP 监听、SOCKS5 握手、UDP Fake-IP 查询和正常退出通过。
- 将注释模板展开到临时配置，临时生成内存证书、身份、Geo 数据与本地规则集。全量组合覆盖 5 种入站、5 种出站、2 个策略组和 27 条路由，包含解析器的全部 24 个关键字。另 3 组分别验证单用户与文件证书、内联证书与别名、用户列表及证书别名，覆盖三种 TUN 栈。4 组均通过 `--check`。
- HY2 重复认证来源、重复证书来源、VLESS 单用户和列表并存、短标识单值与列表并存、节点顶层 vision-seed 共 5 组均被拒绝。可选节点只验证配置加载，未连接示例域名。

## 2026-12-16 · Android ARM64 归属与回环验证

- 首次交叉构建发现 `Native` 和 `shutdown_signal` 只在 Linux 编译。接入 Android 分支后，NDK API 29 链接、ARM64 构建和 Android Clippy 通过。工作区格式、编译、严格 Clippy 和 135 项测试通过。
- Android 15（API 35）真机，adb shell UID 2000。临时 Android Runtime 客户端与 calibox 同用户，测试流量只走回环。SOCKS5 以 `MATCH,REJECT` 兜底，分别验证 UID 单值、进程名与路径精确匹配加 UID、两种正则加 UID 范围。三组 TCP 和 UDP 双向回显均通过。同一 UID 和路径的 `org.calibox.test:worker` 命中，两组名称测试换成 `:other` 后 TCP 目标均未收到连接。
- 默认 Android 示例与展开路由均通过设备 `--check`，默认示例 SOCKS5 握手成功。TUN 与系统代理分别在配置检查时被拒绝。手机 nc 的 UDP 读取等待超时，改用带接收超时的 DatagramSocket 验证。仅开启系统 hosts 来源时，`localhost` 的 A 记录为 `127.0.0.1`，`sample.invalid` 返回 Fake-IP 池内地址。
- SIGINT 和 SIGTERM 均以状态 0 退出，设备临时目录已清理。本轮仅覆盖 CLI。后续 C 宿主验证见本文的 VpnService 记录。

## 2026-12-16 · 延后需求梳理

静态核对 `Stats`、`TrackedUdp` 和控制器接口，确认全局流量包含 TCP 和 UDP，活跃明细只登记 TCP。核对配置、HY2、HTTPS 以及入出站分发中的别名，按层级列入[延后需求](deferred.md)。本次仅整理验收方案，尚无中转性能实测数据。

## HY2 QUIC · 2026-12-16

`cargo test -p calibox-hy2 --locked` 通过 26 项单测、5 项集成测试。回环实测 Initial 长度 1250，目标/源 CID 分别为 8/0，关闭或开启 0-RTT 时源 CID 非空。三档客户端各完成 2 MiB TCP 和 32 × 4096 字节 UDP 回显。Android ARM64 构建成功。

## 延后需求与跨实现回归

2026-12-16

- `cargo fmt --all --check`、锁定依赖的工作区 check、Clippy（所有目标、警告视为错误）、test 和调试版构建通过。工作区共 173 项通过，0 失败、0 忽略。Linux 与 Android 示例均通过 `--check`。将 Linux 模板中的 SS、SS2022 入出站展开，三种 Lua 元数据模式分别通过检查。
- Lua 并发测试以 8 个线程重复选路。移除文件后仍可调用已加载闭包。控制器测试核对 UDP 组切换、活跃明细与关闭后累计。TCP 部分写只累计成功写入量。单独验证六种 SS、SS2022 算法的 TCP、持续 UDP 和错误口令拒绝。
- Android ARM64 的 Clippy 与构建通过。Android 15 真机 adb shell 复测 `UID`、`LUA` 和 `PROCESS-NAME` 的 TCP、UDP、DNS 及拒绝对照，设备临时文件已清理。普通 APK 跨 UID 权限仍待验证。
- `twpq1` 初次启动遇到系统 AWS-LC 动态库和 glibc 版本差异，改用静态 x86-64 musl 产物。`172.31.2.1` 使用静态 aarch64 musl 产物。两机在临时目录和回环端口运行协议测试和基准，结束后清理。两机均通过 HY2、SS、SS2022 和 dirtls 回环。本机及 ARM64 通过经 HY2 和 VLESS 转发的 HTTP/3，`twpq1` 的 curl 缺少 HTTP/3 支持，跳过这三项。
- `twpq1` 的独立 Xray 26.11.9 测试对端最初拒绝回环目标。将临时对端的出口限制到 127.0.0.1 后，互换 calibox 与 Xray 的客户端和服务端，HY2、SS `aes-128-gcm`、SS2022 `2022-blake3-aes-128-gcm` 的 TCP、UDP 都通过。calibox HY2 客户端使用 Chrome Parrot 和 aggressive BBR。另有单测检查实际生成的 ClientHello 扩展。完整指纹一致性和 0-RTT 会话恢复仍待实测。

### 中转测量

三台主机各自使用本机回环源站。release 预热一轮、采样五轮、并发 4。表中吞吐单位为 Mbps，取每组五轮中位数。往返列为各轮 TCP p50 的中位数。最后一列只切换 Lua 选路。[复现步骤](../tests/interop/relay_bench.md)

| 主机 | 直连 TCP | 单跳 TCP | 双跳 TCP | 双跳 TCP 往返 μs | 双跳 UDP | Lua 双跳 TCP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 本机 x86-64 | 4576.8 | 3421.2 | 2810.6 | 78.4 | 367.6 | 3038.4 |
| twpq1 | 1695.4 | 1921.7 | 1541.8 | 180.6 | 84.8 | 1467.7 |
| 172.31.2.1 | 854.7 | 745.1 | 669.2 | 366.6 | 65.4 | 682.9 |

双跳链路的入口记录 `hop`，出口记录 `DIRECT`。在开启计数的版本上，两端各记录 65,536 字节上传与下载。11 份 JSON 的 UDP 多回包、延迟和吞吐样本合计丢包为零。单跳到双跳，三台主机 TCP 往返中位数分别增加 21.8、90.9 和 135.9 μs。`twpq1` 的单跳吞吐高于直连，跨轮波动会影响吞吐比较。

本机另建临时 release 对照，仅移除 `Meter` 的四次原子字节累加，保留会话表与路径检查。关闭和开启计数时，双跳 TCP 分别为 2891.4 和 2724.3 Mbps，五轮范围分别为 2630.9–2999.0 和 2718.1–3033.8 Mbps。单跳分别为 3253.6 和 3356.7 Mbps，双跳 UDP 分别为 366.2 和 365.2 Mbps。样本范围重叠，Lua 的吞吐变化方向也随主机而异。保留当前中转逻辑。上述测量仅覆盖回环 SOCKS5 中转，跨机链路及加密协议吞吐需单独测量。

原始数据归档 `calibox-relay-complete.zip`，包含本机基线、快速测试、静态与 Lua、最终 release、两台远端各两组和本机计数对照两组。`counter-off.json` 来自临时对照构建，正式版本始终计量。

## 2026-12-16 · UDP、资源压力、VpnService 与 Brutal 回归

### Linux x86-64 回环

工作区格式、锁定依赖检查、全目标 Clippy（警告视为错误）、179 项测试、CLI 构建、Linux 和 Android 示例校验通过。展开 Android 示例中的 TUN 和 DNS 截获后也通过 Linux 配置校验。TLS、协议回环、三种栈共 27 组 Linux TUN 回归通过。96 个模拟节点启动时子进程数为零。

正式 release 与改动前基线交替运行，预热一轮后取八轮中位数。首次采样期间 release 尚在链接，整组作废，以下仅含链接完成后重新采集的数据。Tokio 使用四个工作线程。RSS 在每个代理进程确认有 256 个活跃 UDP 会话后测量。吞吐单独测量，四路各发送 4096 个 1200 字节数据报，窗口 16。CPU 为吞吐阶段各代理进程 CPU 时间之和。延迟每轮采样 500 次。

| 路径 | 版本 | 256 会话 RSS (MiB) | CPU (s) | UDP (Mbps) | RTT p99 (µs) |
|---|---|---:|---:|---:|---:|
| 单跳 | 基线 | 30.21 | 0.515 | 234.19 | 161.97 |
| 单跳 | 集成后 | 15.68 | 0.450 | 237.85 | 145.24 |
| 双跳合计 | 基线 | 61.45 | 1.105 | 223.69 | 244.31 |
| 双跳合计 | 集成后 | 31.67 | 0.990 | 223.98 | 220.07 |

所有延迟和吞吐样本零丢包，三次回包和 1、1200、32000、65497 字节回显通过。单跳和双跳 RSS 分别下降约 48.1% 和 48.5%。吞吐接近基线。

早期双跳压测曾在 1024 个描述符的软限制下触发 EMFILE，导致入口退出。现在 `python3 tests/interop/fd_pressure.py` 将子进程的 `RLIMIT_NOFILE` 限制为 48，实际占满后确认出现告警、进程存活、释放连接后同一进程再次完成 SOCKS5 握手。单测覆盖 EMFILE、ENFILE、ENOBUFS、ENOMEM、退避到期和普通错误透传。

### VpnService C 宿主与 Android CLI

以下命令从工作区根目录执行，在临时目录运行宿主测试。

```sh
cargo rustc --locked --lib --crate-type cdylib
libdir="$PWD/target/debug"
workdir=$(mktemp -d)
cc -Wall -Wextra -Werror -Iinclude tests/interop/vpn_host.c -Ltarget/debug -lcalibox -pthread -o "$workdir/vpn-host"
(cd "$workdir" && LD_LIBRARY_PATH="$libdir" ./vpn-host)
rm "$workdir/vpn-host"
rmdir "$workdir"
```

Linux 和 Android 15 ARM64 实机通过 C 宿主测试。Android 端 Clippy、CLI 和共享库构建通过，动态符号表包含 `calibox_run_v1`，宿主连续运行三轮通过。用 socketpair 模拟 TUN，覆盖原始 IPv4 UDP 三次回包、DNS、TCP 保护成功与拒绝、UDP 保护、UID、包名、重复注册、停止、释放和原始 fd 所有权。实际 APK 的授权、`VpnService.protect`、系统连接归属和跨 UID 包名查询还需在 APK 中验证。

设备端 CLI 测试改用 UID 2000 同时运行核心与测试客户端，LuaJIT、UID、带子进程后缀的名称匹配、反例、TCP、UDP 和 DNS 通过。CLI 单独配置 TUN 时报告需要 VpnService 宿主。设备临时目录已清理。

### HY2 与远端部署

低 RTT 回环初版窗口过小，HY2 回环套件耗时 8.74 秒。将最小窗口扩到至少容纳 4 ms 发包量和四个 MTU 后，同组耗时 1.17 秒。覆盖 2 MiB TCP、32 轮分片 UDP、多回包、带宽单位、错误组合和丢包补偿。回环耗时只用于定位发包停顿。

静态构建分别在 `twpq1` 与 `172.31.2.1` 的临时目录运行。两机通过原生 HY2 四组配置、SS、SS2022、VLESS 回环和 48 描述符恢复。`twpq1` 的 curl 缺少 HTTP/3，独立源站 HTTP/3 在本机和 ARM64 通过。`twpq1` 临时 Xray 对端仅放行 `127.0.0.1`，使用 `localhost` 时三组 TCP 均超时，改用 IPv4 回环地址后 HY2 Brutal、SS 与 SS2022 互换两端均通过 TCP 和持续 UDP。互通测试只验证数据传输，未对照广域网丢包下的实际带宽。

各机独立回环，预热一轮、采样五轮。表中为 TCP / UDP 吞吐中位数，单位 Mbps。UDP 零丢包。两机测试进程和临时目录均已清理。

| 主机 | 直连 | 单跳 | 双跳 |
|---|---:|---:|---:|
| twpq1 | 1899.11 / 226.38 | 1747.21 / 201.93 | 1490.06 / 133.10 |
| 172.31.2.1 | 872.11 / 90.78 | 728.88 / 86.18 | 674.31 / 89.94 |

## 2026-12-16 · 控制器与用户计量

- 重新构建 calibox-route 后，工作区格式、check、严格 Clippy、249 项测试、两个示例 --check、tls_echo.py、native.py、fd_pressure.py 通过。Lua UDP 的旧断言只校验出站，改为同时校验完整策略链和脚本路径。
- python3 tests/interop/controller.py 通过。真实 HTTP CONNECT 和 SOCKS5 UDP 共享 12 字节额度，验证了单条与批量取消、半关闭、重启保留用量、配置冲突回滚、WebSocket 鉴权及重载终止、选择跨进程恢复和两类 DNS 缓存隔离。
- native.py 在六种 SS/SS2022 算法、HY2、VLESS 上分别用名称和数字 ID 引用同一用户，验证上下行精确字节、剩余额度和接口脱敏。
- 临时可执行副本与回环更新源测试通过。Geo 加载器忽略大小写，更新沿用目录中已有文件名，避免大小写不同的两份数据库并存。替换后新程序可加载 GEOSITE 与 GEOIP 规则。

## 2026-12-16 · TUN DIRECT 端口与第三方回包

- 补齐公开配置解构中的新字段和默认关闭断言。`cargo clippy --workspace --all-targets --locked -- -D warnings` 恢复通过。
- `python3 tests/interop/linux_netns.py` 在隔离网络模拟第二个 TUN 上行，三栈均验证访问两个目标复用端口、第三方响应保留来源、Fake-IP 及冲突回滚。Android ARM64 真机通过三轮 socketpair C 宿主测试，本轮采用默认 MTU。

## dirtls 与 XUDP 互通

2026-12-16，独立本机 fork 与 calibox 互换客户端、服务端。每个方向的 TCP、TLS 1.3、TLS 1.2、TLS 1.2 升级、HRR、UDP、多目标 UDP、HTTP/3 共 8 项通过。反向用例启用测试对端的 FakeDNS 后，两端日志合计 4 次原地升级成功、0 次失败。另以 Firefox 客户端运行 8 项通过，观察到 2 次升级。升级用例要求源站只接受一次 TCP。互通结果只覆盖这些用例，完整握手字段尚未逐项比较。

- `python3 tests/interop/native.py` 新增等源站接受连接后再发送 ClientHello 的用例。在同一条 TLS 1.3 连接中完成 48 轮回显。独立运行 `vision()` 时分别观察到一次普通拼接和一次 Vision 下行 splice。系统调用检查确认非零 splice、TCP_FASTOPEN 和 TCP_FASTOPEN_CONNECT。测试主机 `tcp_fastopen=1`，服务端 SYN 数据未实测。
- `stats::tests::splice_counts_both_directions_and_cancels_after_half_close` 核对上传 262145 字节、半关闭后下载 4 字节、取消及连接移除。只有裸 DIRECT TCP 可借出，账号包装继续由原始读写层计量。
- XUDP 和 Fullcone 验证同源多目标、第三方来源、用户和入站隔离、不同 GlobalID、重连保留端口。修正原先按哈希表遍历顺序选择第三方回包计量目标的问题，精确回包仍归原目标。

## 2026-12-16 · Linux、Android 和静态版本

- 升级 etherparse 到 0.21.1 并增加 RFC 8200 字节断言，修复旧分片 M 位错误导致的 IPv6 长包超时。`python3 tests/interop/linux_netns.py` 通过 27 组，包括三栈 MTU 1420 和双栈分片 Echo。musl 的 `msg_controllen` 宽度差异已修正，控制消息缓冲区按要求对齐。具备 nftables 模块的独立网络命名空间已通过 TPROXY TCP/UDP 和 strict-route、排除规则及 auto-redirect 两项特权测试。
- `controller.py`、`native.py`、`tls_echo.py`、`fd_pressure.py` 通过。HY2 回环覆盖早期数据、拒绝重放、反代、证书校验、窗口和跳端口。Android Clippy 对已有 const 初始化的线程局部缓冲区报错，只在 Android 的 `try_send` 范围抑制对应 lint。Windows GNU 主程序、macOS ARM64 TUN 交叉检查通过，系统接管待实机验证。
- Android ARM64 CLI 和共享库构建、严格 Clippy 通过。真机 C 宿主以 MTU 1420 和 socketpair 模拟 TUN，原始 UDP、第三方来源、DNS、保护回调、UID、包名和关闭连续三轮通过。CLI 测试进程由 UID 2000 变为 0，固定 2000 的规则被拒绝。读取 `adb shell id -u` 生成测试条件后，UID、LuaJIT、进程名和正则分别通过 TCP、UDP 及 DNS，两个进程名负例通过。已回收临时文件。普通 APK 授权和跨 UID 归属查询待验证。
- 两台主机用独立临时目录验证静态 musl 版本。x86-64 的 Xray 回环仅放行数字 IP，旧脚本使用 localhost 时失败。切换测试目标为 127.0.0.1 后，SS、SS2022 和 HY2 双向 TCP、UDP 共 12 项通过。该机 curl 缺 HTTP/3，HTTP/3 在本机及 ARM64 验证。两台均验证 48 个描述符耗尽后原进程恢复并完成清理。

各机本地 SOCKS5 回环吞吐中位数，单位 Mbps。一次预热，五轮采样，4 路并发，UDP 每轮每路 4096 个 1200 字节负载。入口链路为 `hop`，出口为 `DIRECT`，两端各记录上下行 65536 字节。

| 静态版本 | 直连 TCP | 单跳 TCP | 双跳 TCP | 直连 UDP | 单跳 UDP | 双跳 UDP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| x86-64 | 2221.780 | 1370.642 | 1117.964 | 221.253 | 183.205 | 94.123 |
| x86-64 复测 | 2090.854 | 1444.366 | 1167.405 | 231.432 | 187.630 | 106.826 |
| ARM64 | 850.278 | 728.899 | 671.191 | 90.331 | 75.507 | 87.201 |

x86-64 双跳吞吐第一轮，16384 个 UDP 包中 32 个未在本批 50 ms 内计入，比例为 0.1953%，另记 31 个迟到或重复包。其余各轮、同负载独立复测五轮以及 ARM64 的样本均为零丢包。`relay_bench.py` 对每批 16 个序号计时，无法据此确定永久丢失的数量。

## 2026-12-16 · 回包归属和 SS 并发回归

- Linux 双栈套接字监听 `[::]` 时可收到 IPv4 映射的 IPv6 地址。`fullcone::tests::dual_stack_socket_keeps_mapped_replies_out_of_ipv6_sessions` 先后排入 IPv4 和 IPv6 数据报，验证原生 IPv6 会话只接收后者。XUDP 另验证多目标时的精确命中、缺省来源、同族选择和移除后重选。
- `cargo test --locked -p calibox-ss --test loopback` 并发运行时，探测端口到真正绑定之间会发生 `AddrInUse`。固定端口段和仅协调插件创建均仍有冲突，最终由 `prepare` 完成实际绑定，最多尝试 8 个端口，其他错误直接返回。TCP-only 用例在绑定期间独占该 UDP 端口。插件公共监听就绪后再拨号，UDP 空闲回收测试等虚拟计时器完成再检查重新绑定。
- 11 个 SS 用例以 `--test-threads=11` 连续执行 100 轮，全部通过。`idle_association_releases_socket_and_restarts` 单独执行 100 轮也全部通过。最终 `cargo test --workspace --locked` 为 319 通过、0 失败、2 忽略。上述两个特权专项已在独立环境通过。格式、工作区检查、严格 Clippy、主程序构建及 Linux 和 Android 示例校验通过。

## 2026-12-16 · ARM64 的 HY2 HTTP/3 偶发超时（待定位）

- 同机回环的 `brutal` 档曾在 TCP、持续 UDP 验证通过后出现 curl 退出码 28。一次超时时 SOCKS5 测试端发出 3 个 QUIC 数据报，收到 0 个。原始套件另一次前两轮通过、第三轮同档超时。未取得失败当次的出口和源站数据，无法确定中断位置。
- 临时在 HTTP/3 源站前加计数，四档共 64 次都通过。撤掉该计数后，仅测两档 Brutal 时有 94 次请求通过，另一次在发请求前的配置校验中断。早期诊断还各遇到一次进程启动失败和 SOCKS5 请求失败。增加进程状态记录的完整套件连续 9 轮通过。这些现象之间的关联尚未确定。
- Python 的 `port()` 原先只探测 TCP。现在同一进程内不重复选端口，并同时检查 TCP 和 UDP。探测到子进程监听之间仍有其他进程抢占的可能。HTTP/3 保持 `--max-time 3`，首次失败直接抛错。模拟 curl 28、异常回包及连续选择 256 个端口的专项通过。
- `python3 tests/interop/tls_echo.py`、`controller.py`、`native.py`、`fd_pressure.py` 在本机通过。ARM64 用 OpenSSL 生成临时测试证书和密钥，静态版完整回环连续 5 轮通过，包含各档 HY2 5 次和 VLESS 5 次 HTTP/3。远端测试进程和目录已回收。
- 后续复现时，按档位核对进程退出码、SOCKS5 转发线程、入口和出口的 UDP 字节差以及源站收发数。在取得同一次故障的记录前，保留现有 HY2 分片、拥塞控制和超时参数。

## 2026-12-16 · DNS 上游实际入口验收

- 初验 `7846659` 时工作区 326 项通过，回环进程三轮各 16/22。系统解析器不支持 TXT，却以空成功抢先结束并发查询。混合模式改为只让支持该类型的上游参与，复测取得 1 条 TXT。
- 上游 TC 回退 TCP 后，未启用 EDNS 的下游曾收到 875 字节、TC=0。修复后返回 27 字节、TC=1，客户端 TCP 重试和 EDNS 1232 均取得 4 条 TXT。MX 附加区的池内 A 和禁用的 AAAA 均已清除。
- 连续 DIRECT 查询 TTL=0 的域名，及清缓存期间挂起首次引导再放行，两个场景的上游计数都从 1 变为 2。控制器原先在快照白名单丢弃两组字段，修复后实测 URL 路径、参数和本机 CA 路径均省略。
- 预编译碰到缓存返回值由地址列表调整为地址列表与 TTL 的中间状态，统一后通过。传输测试遇到同号 TCP 端口占用，改为同时预留 TCP 和 UDP，仅在地址占用时换端口。9 项传输测试连续 50 轮并发通过。根契约首次精确比对缺少两个新增空数组，补齐预期后 3 项通过。
- 本机重建后原进程脚本连续 3 轮各 22/22，两个上游字段的 12 个相对 CA 正反例、控制器脱敏实测、DNS 39 项和 Web API 控制器 9 项通过。HTTP/2 DoH、外部 DNS 及其他平台未在本轮测试。

## 2026-12-16 · 嗅探超时、重放与 UDP 回环

- 读端尚未轮询时，写入请求前缀，等待 40 ms 后补齐 Host，原实现仍按该域名选路，超过配置的 20 ms 截止时间。写入和 flush 同步检查时限后按原目标转发，收到完整请求和单向 EOF 后仍可反向回包。HTTP 请求行原先按子串识别，错误版本和多余字段也能命中，现按完整 HTTP/1.x 版本字段校验。
- 原 CLI 回环测试中，模拟 SOCKS5 上游发出 UDP 应答后立即关闭控制连接，15 轮里有 2 轮在会话结束后等不到回包。现持有控制连接直至两次回包完成。新增的计量断言首次循环第 19 轮在发送返回前读到 0，改为客户端收到回复再查快照。修订后 `tests/sniffer.rs` 连续 50 轮通过。
- 合成回环探针让 DNS 接管与嗅探端口重叠。41 条静态 A 记录经 SOCKS5 UDP 得到 27 字节、TC=1，经 TCP 取得完整 683 字节。Fake-IP 清除后拒绝旧地址。64 KiB 请求体逐字节重放和计量、运行时开关、非法 PATCH 整体回滚、控制器关闭活动连接及非 QUIC 连续数据报均通过。

## 2026-12-16 · 改名验证

- 原传输包与新根包重名，调整内部依赖与 Rust 导入后核对锁文件，第三方包及版本一致。Linux Rust 1.96 工作区测试 334 项通过、2 项特权测试忽略，严格 Clippy 和格式检查通过。`--version` 与 `/version` 一致，两个平台示例通过 `--check`。

## 2026-12-16 · 拨号链回环

- `cargo +1.96.0 test --locked -p calibox-core --test dialer` 启动 CLI 和本机协议服务。仅上游能定位 `edge.invalid`，按上游收到的 TCP 与 UDP 请求确认切换，校验旧会话、并发写入、鉴权、隐藏组和恢复配置。目标可直达但上游拒绝时，新连接失败且旧连接可用。
- SOCKS5 遇到未指定的 UDP 中继地址时，链式连接使用配置的代理主机，直拨使用控制连接对端。HY2 的 UDP 会话保留创建时的 Session，切换后旧 TCP 与 UDP 均继续收发，新 TCP 触发另一条 QUIC 链路。
- HTTPS、SS TCP/UDP、经 HTTP 的 UoT、SS2022 拨号器回环通过。VLESS 损坏升级测试记录同一拨号器的两次建连，验证 REALITY 重试。非法引用、空授权和环路均有负例。
- Linux Rust 1.96.0 下工作区 fmt 检查、check、全目标严格 Clippy 和 test 通过，332 项成功，2 项需隔离网络命名空间与 CAP_NET_ADMIN 的 TPROXY、TUN 测试默认忽略。Rust 1.100 的严格 Clippy 另在既有 `crates/dirtls/src/hello.rs` 触发 `chunks_exact_to_as_chunks`。

- 与 sniffer 和改名版集成后，Linux Rust 1.96 工作区 338 项通过，2 项特权测试跳过。真实进程 DNS 22/22、sniffer 8/8。组合版严格 Clippy 暂缓。

## 2026-12-16 · REALITY 分支快速检查

- `git diff --check` 和 `cargo check --locked --offline -p calibox-core -p calibox-dirtls -j 6` 通过，合并树与 `6938e2b` 一致。交付者记录了 DirTLS 27 项、REALITY 73 项测试通过，集成时按要求暂缓重复测试。

## 2026-12-16 · DirTLS 原地升级连接复用核对

- 代码走查：出站 `relay` 识别标签后在已有上游连接上 `resume`，只有握手失败才 `dial`。入站 `accept` 保留 `open_tcp` 得到的源站连接，把已读响应作为 Vision 首包转发。成功升级不写入非 TLS 1.3 缓存，后续连接继续先拼接再原地升级。未发现复用问题。
- `cargo test -p calibox-dirtls --locked upgrade_tests` 7 项通过。本机回环计数：TLS 1.3、TLS 1.2、HRR 均为代理连接 1、源站连接 1、REALITY 目标 0；连续三条为 3、3、0；损坏升级为 2、2、1。
- 按快速检查要求未跑全量测试和 clippy。源站首包在测试中一次写出，分段到达和 Go fork 对端未在本分支复测。

## 2026-12-16 · VLESS 后量子加密快速合并验证

- `fix/vless-encryption-integration` 基于 `872679a` 合并 `c78a6c8`（合并提交 `357bf42`），仅 `crates/dirtls/README.md` 发生非冲突自动合并，核对差异无异常。
- 快检命令（Linux Rust 1.100.0）：`git diff --check 872679a..HEAD` 通过；`cargo fmt -p calibox-dirtls -- --check` 与 `cargo fmt --all -- --check` 通过；`cargo test -p calibox-dirtls --locked encryption_tests` 6 项通过（0.17s）；`cargo test -p calibox-dirtls --locked mlkem_seed` 1 项通过（0.02s）。
- 局限：按快速验证要求未执行全工作区测试、clippy、Xray-core/mihomo 跨实现实测，亦未拓展协议行为；待主会话复核并同步到主线及远端。

## 2026-12-16 · XUDP 复用模式集成验证

- `fix/xudp-reuse-integration` 基于 `71b66e7` 合并 `9f8f009`，`crates/dirtls/src/config.rs` 与 `docs/configuration.md` 冲突按双方保留解决。
- 快检命令（Linux Rust 1.100.0）：`cargo fmt -p calibox-dirtls -- --check` 通过；`git diff --cached --check` 通过；`cargo test -p calibox-dirtls --locked xudp` 12 项通过（1.82s）；`cargo test -p calibox-dirtls --locked encryption_tests` 6 项通过（0.18s）。
- 回归有效性：临时让 `Session`/`MultiSession` 的 `Drop` 不回收时，两个取消用例和 source 复用用例失败；临时把入站投递改回 `send().await` 时，洪泛用例 3 次均超时 20 秒失败，恢复后 3 次通过。
- 局限：未跑全工作区测试、clippy、`calibox-reality`、Xray-core/mihomo 跨实现联调；`establish_udp` 15 秒超时与 Fullcone 入站组合只在 dirtls 单元层模拟，未经真实进程验证。source 模式域名与同族 IP 目的地并存时的回包归属是按端口的启发式。

## 2026-12-16 · VLESS REALITY Chrome 155 默认指纹回归

- 对照 `jadrens/Xray-core`（固定 `refraction-networking/utls v1.8.3-0.20261108164504-a13c59ffe98b`，默认与 `chrome` 均为 `utls.HelloChrome_Auto` = `HelloChrome_155`，即 `Chrome 155.0.8059.40` macOS），核对 `crates/reality/src/fingerprint.rs` 输出的套件表、GREASE、ML-DSA 签名算法、`trust_anchors`（`0xca34` 共 28 项）、ALPS（`0x44cd`）、X25519 GREASE ECH（`0xfe0d`）、扩展洗牌与 `0x0301` 记录头。
- `cargo test -p calibox-reality -p calibox-dirtls --locked`：`calibox-reality` 72 项通过（覆盖 Chrome 155 逐字段与 1955 字节抓包长度校验、默认构造、关闭混合组、服务端及原地升级握手、`firefox` 及其他名称拒绝），`calibox-dirtls` 22 项通过（验证省略 `client-fingerprint` 与显式 `chrome` 均回落发送 Chrome 155 ClientHello，拒绝 `firefox` 及其他非法名称）。
- Linux Rust 1.100.0 下 `cargo fmt --all -- --check` 通过；`cargo test --workspace --locked` 337 项通过、0 项失败、2 项需隔离网络命名空间与 `CAP_NET_ADMIN` 的 TPROXY/TUN 测试忽略；`cargo clippy -p calibox-reality --all-targets --locked -- -D warnings` 0 警告；`cargo clippy -p calibox-dirtls --all-targets --locked` 仅余未改动 `crates/dirtls/src/hello.rs:109` 既有 `chunks_exact_to_as_chunks` 提示；`cargo run --locked -- --check -c examples/linux.yaml` 与 `examples/android.yaml` 均输出 `configuration valid`。本轮未实测 Go `xtls/reality` 在线对端互通。

## 2026-12-16 · Chrome 155 默认指纹集成快检

- `fix/chrome-integration` 基于 `9b80a0c` 合并 `572c885`（合并提交 `d145e09`），7 处冲突按双方保留解决，未发现集成缺陷。
- 快检命令（Linux Rust 1.100.0）：`git diff --check` 通过；`cargo fmt -p calibox-reality -p calibox-dirtls -- --check` 与 `cargo fmt --all -- --check` 通过；`cargo test -p calibox-reality -p calibox-dirtls --locked` 通过（`calibox-reality` 72/72，0.05s；`calibox-dirtls` 44/44，1.56s）；`cargo clippy -p calibox-reality --all-targets --locked -- -D warnings` 0 警告。
- 局限：按快速专项检查要求未跑全工作区测试、`calibox-dirtls` clippy、示例 `--check` 及与 Go `xtls/reality` / Xray-core 的在线对端互通。

## 2026-12-16 · VLESS REALITY 多域名 server-names、ML-DSA-65 与版本上下限回归

- ML-DSA-65 证书扩展定位：`rcgen 0.14` 默认先写 `subject_alt_names` 再写 `custom_extensions`，而 `Xray-core` 固定读取 `certs[0].Extensions[0].Value`；因此携带 `mldsa65-seed` 时置空 `subject_alt_names`，仅写入 OID `0.0`（DER 内容字节 `[0x00]`）的 3309 字节签名扩展。验证时发现 `asn1-rs` 的 `to_id_string()` 对单字节 `0x00` 省略第二个 `0` 而返回 `"0"`，单元测试改为直接校验扩展原始 OID 字节 `&[0]`。
- 公钥派生与验签对拍：使用本机工作区既有 `aws-lc-rs 1.20.0` 稳定接口（无新增依赖）从测试种子 `1..=32` 派生的 1952 字节公钥，在 `crates/reality/src/mldsa65_tests.rs` 中与 Go 1.27 `crypto/mldsa` 生成的 FIPS 204 公钥首尾摘要逐字节一致；同时验证 `in_place` 原地升级不携带也不要求 ML-DSA-65。
- Linux Rust 1.100.0 下 `cargo fmt --all -- --check` 通过；`cargo test --workspace --locked` 347 项通过（含 `calibox-reality` 76 项、`calibox-dirtls` 28 项）、0 项失败、2 项需隔离网络命名空间与 `CAP_NET_ADMIN` 的 TPROXY/TUN 测试忽略；`cargo clippy -p calibox-reality --all-targets --locked -- -D warnings` 0 警告；`cargo clippy -p calibox-dirtls --all-targets --locked` 改动文件 0 警告（仅余未改动 `crates/dirtls/src/hello.rs:109` 既有 `chunks_exact_to_as_chunks` 提示）；`cargo run --locked -- --check` 对 `examples/linux.yaml`、`examples/android.yaml` 及含 `server-names`/`mldsa65-seed`/`mldsa65-verify`/`min-client-ver`/`max-client-ver` 的临时配置均输出 `configuration valid`。本轮未实测 Go `xtls/reality` 在线连接对端。

## 2026-12-16 · REALITY 多域名、ML-DSA-65 与版本限制集成快检

- `fix/reality-mldsa-integration` 基于 `80a727a` 合并 `a951acc`（合并提交 `3c9dc87`）。8 处文本冲突：`crates/dirtls/src/{config.rs,lib.rs,splice.rs,upgrade_tests.rs}`、`crates/dirtls/README.md`、`docs/{configuration.md,development-log.md,debug-log.md}`。Git 未报告但会编译失败的两处：`crates/dirtls/src/fallback_tests.rs` 的 `RealityClientConfig` 字面量缺 `mldsa65_verify`，`Server` 初始化残留 `server_names` 字段。
- 协议核对：对照 XTLS/REALITY `handshake_server_tls13.go` 与 jadrens/Xray-core `transport/internet/reality/reality.go`，签名输入 `HMAC-SHA512(auth_key, ed25519 公钥 ‖ ClientHello ‖ ServerHello)`、空上下文、`Extensions[0]`（OID `0.0`，3309 字节）一致；Go 端使用确定性签名，本实现使用随机化签名，验签结果相同。版本比较为三字节字典序，与 Go 的 `Value()` 比较等价。
- 快检命令（Linux Rust 1.100.0）：`git diff --check` 与 `cargo fmt --all -- --check` 通过；`cargo test -p calibox-reality -p calibox-dirtls --locked` 通过（`calibox-reality` 76/76，`calibox-dirtls` 51/51，含新增 `plain_reality_reports_the_matched_server_name`）；`cargo clippy -p calibox-reality --all-targets --locked -- -D warnings` 0 警告；`cargo clippy -p calibox-dirtls --all-targets --locked` 仅余未改动的 `crates/dirtls/src/hello.rs:148` 既有 `chunks_exact_to_as_chunks` 提示；`--check` 对 `examples/linux.yaml`、`examples/android.yaml` 和含 `server-names`（大小写与根点变体）、`mldsa65-seed`、`min/max-client-ver` 的临时配置输出 `configuration valid`，对同时填写 `server-name`/`server-names`、IP 域名、上下限颠倒、长度错误的 `mldsa65-verify` 均报错。
- 局限：按快速专项检查要求未跑全工作区测试；未与 Go `xtls/reality` / Xray-core 在线对端互通；服务端每次握手从种子重新派生 ML-DSA-65 密钥，未做缓存与性能测量。

## 2026-12-16 · HY2 Fullcone、端口轮换、伪装与内置 DNS 集成快检

- `fix/hy2-integration` 基于 `9bac650` 合并 `d42f21e`（合并提交 `663c066`），无文本冲突，合并后直接通过编译。
- 现象与定位：`crates/hy2/src/udp.rs` 的 `next_session.fetch_add` 对每个出站关联取新会话，`crates/hy2/src/server.rs` 以 `conn_id << 32 | session` 作端点 ID，两者叠加后同一本地端点的第二个目标落到另一个端点。原测试只建了一个关联，未覆盖。扩展 `udp_fullcone_shares_endpoint_and_preserves_third_party_reply_peer`：同源第二目标的外部地址与第一目标相同、各自回包归各自的流、另一来源地址得到不同外部地址、首个流释放后会话仍可用。修复前第二目标的外部地址断言失败。
- 快检命令（Linux）：合并后 `cargo test -p calibox-hy2 -p calibox-transport -p calibox-dns` 通过（dns 30+9，hy2 35+8+17，transport 3）；修复后结果见[集成日志](../.agent/logs/20261216-devin-c3c44bab-hy2-integration.md)。
- 局限：按快速专项检查要求未跑全工作区测试；未与官方 Hysteria 2 对端互通；端口轮换、文件/WS 伪装只有本机回环测试；`GET /configs` 的 `dns` 未列出 `proxy-server-nameserver`。

## 2026-12-16 · 客户端 TCP splice 集成快检

- 现象：合并后 SOCKS5 CONNECT 经真实引擎到 `type: vless` 节点时，调试输出里没有任何客户端直通记录，连接走的仍是 `connect` 加 `duplex` 的旧路径。原分支的 3 项回环测试直接构造 `dirtls::Outbound`，绕过了引擎登记的拨号包装，所以没有发现。
- 根因与修复：`src/dialer.rs` 的包装未转发 `relay_direct_tcp`，补上转发后恢复。撤掉转发时，下面两项新增测试分别以“引擎未把套接字交给出站”和等待上游连接超时失败，恢复后通过。
- 新增 `tests/splice.rs`（Linux）：启动真实 CLI，SOCKS5 CONNECT 到 `vless` 节点，确认上游先被拨通、随后收到十字节成功应答、调试输出出现 `dirtls client raw TCP relay`、`/connections` 有登记；`DELETE /connections` 后两端套接字都读到 EOF，登记消失。
- 新增 `dialer::tests::wrapper_forwards_raw_relay_and_pins_one_graph_entry`：经 `Dialers::handler` 包装发起直通，切换该节点拨号代理后，新连接被交还且没有新的上游连接，旧连接保持原条目不受影响；中止任务后上游与应用侧都读到 EOF。
- 快检命令（Linux）：`cargo fmt --all -- --check` 通过；`cargo test --lib dialer` 3/3；`cargo test --test splice --test dialer` 各 1/1；`cargo test -p calibox-dirtls client_direct` 3/3，`upgrade` 14/14；`cargo clippy --all-targets` 仅余未改动的 `crates/dirtls/src/hello.rs:148` 既有提示；`cargo check --target x86_64-pc-windows-gnu` 通过。
- 局限：未跑全工作区测试。真实入口测试的上游是只接受连接的监听器，没有覆盖经引擎的 TLS 1.3 拼接成功、字节计数与半关闭，这三项仍只由直接构造出站的回环测试覆盖。TPROXY 与 TUN `auto-redirect` 入口未实测，它们与 SOCKS5 共用 `Engine::relay_tcp`。

## 2026-12-16 · 联合集成复验（Linux Rust 1.96）

- 原 HY2 解析器由进程全局变量持有，多个引擎会覆盖彼此的配置。改成逐引擎注入。真实 CLI 在四种 DNS enable / hijack 组合下均能展示代理 DNS，DoH 私有路径被过滤。并行多实例的释放依据对象所有权检查，未做多实例压力测试。
- HY2 分片重组键为 `(session, packet_id)`。同一 session 的不同目标从同一个计数器取号，新增测试覆盖交替取号、独立会话与回绕。未注入丢包或乱序复现原冲突。
- `a9070e6` 运行 `cargo test --offline --locked -j 6 -p calibox-core -p calibox-hy2 -p calibox-transport -p calibox-dirtls --lib --test contract --test splice --test dialer --test sniffer --test protocol --test loopback`，166 项全部通过。`cargo fmt --all --check` 和 `git diff --check` 通过。
- 同一真实 CLI 回环从 mixed 入口发 SOCKS5 请求，按 HTTP Host 嗅探命中 DIRECT，传输双向各 65536 字节和 42 字节前缀、4 字节半关闭尾包。脚本初版只读一次，TCP 分段时仅取到 8192 字节，改为循环读满。加入客户端 splice 前后，`strace` 观测到返回正字节数的 splice 调用分别为 0 和 6。两次面板计量均为上传 65578、下载 65540，按连接 ID 关闭后两端 EOF，连接表为空。

## 2026-12-16 · DirTLS 节点域名绕过代理 DNS

- 在 `8d40a38` 使用 `tests/splice.rs` 的新回环场景，关闭 DNS 监听，配置独立 UDP 代理 DNS 并将 VLESS 节点设为 `edge.invalid`。原版在等待查询时超时（5 秒）。两处直拨都把域名直接传给 `connect_with_tfo`，系统解析绕过了引擎。
- 统一直拨后，测试上游收到 `edge.invalid.` 的 A 查询并应答回环地址。CLI 连接到测试监听器、返回 SOCKS5 成功应答、进入原始 TCP 处理并响应 API 断开。完整 TLS 数据转发由模块回环覆盖。
- 升级回环统计每次 TCP 连接时的解析器调用。TLS 1.2 和 HRR 原地升级各调用一次，损坏首轮响应触发直连重拨时共两次，代理重拨和 IP 字面量为零。代理两次均收到原域名和端口。解析器调用次数包含可能命中缓存的调用。
- Linux 执行 `cargo test --offline --locked -j 6 -p calibox-core -p calibox-dirtls -p calibox-transport -p calibox-reality --lib --test splice --test dialer --quiet`，189 项通过。未跑全工作区或跨实现互通。
