---
title: 架构、契约与构建
sidebar_position: 2
---

# 架构、契约与构建

`calibox-core` 采用 Rust 2024 Edition 与 Cargo Resolver 3，工作区由 **18 个独立 crate**（`crates/*`）与 **1 个根装配包**（lib `calibox` / bin `calibox-core`）组成。共享 ABI 以 `crates/core/src/lib.rs` 中的 `Flow`、`Stream`、`Handler` 为唯一基准。

## 18-Crate 依赖分层表

下表按内部依赖深度严格分层；同层 crate 互不依赖，协议层通过 `calibox-transport` 交换业务流，由根包统一装配运行时。

| 层级 | Crate | 目录 | 内部依赖 | 职责 |
| --- | --- | --- | --- | --- |
| L0 契约与独立内核 | `calibox-transport` | `crates/core` | — | 共享 ABI（`Flow`、`Stream`、`Handler`、`Dialer`）、`udp::Sessions` / `Datagram`、`net::BindOptions` 与 Unix FD 压力退避 |
| L0 契约与独立内核 | `calibox-reality` | `crates/reality` | — | REALITY TLS 记录层、握手状态机与证书校验（`aws-lc-rs`） |
| L0 契约与独立内核 | `calibox-group` | `crates/group` | — | 策略组（`select` / `dialer`）解析、无环校验与持久化状态模型 |
| L0 契约与独立内核 | `calibox-sniffer` | `crates/sniffer` | — | TLS SNI、HTTP/1.x Host 与 QUIC v1/v2 Initial SNI 首包嗅探器 |
| L0 契约与独立内核 | `calibox-route` | `crates/route` | — | 有序规则匹配（Aho-Corasick、`RegexSet`、MMDB/DAT）、内嵌 LuaJIT VM 与 `route.db` 动态槽位 |
| L0 契约与独立内核 | `calibox-mitm` | `crates/mitm` | — | 本地 ECDSA Root CA（`cert.db`）、Surge/Loon/QX 重写引擎（`mitm.db`）与抓包记录（`capture.db`） |
| L0 契约与独立内核 | `calibox-webapi` | `crates/webapi` | — | 基于 `axum` 的 Clash 兼容 HTTP/WS 控制器、日志/内存流与 `/ui` 静态服务 |
| L1 平台与基础传输 | `calibox-linux` | `crates/linux` | `calibox-transport` | Linux 平台能力、套接字归属查询与 GNOME 系统代理生命周期 |
| L1 平台与基础传输 | `calibox-tun` | `crates/tun` | `calibox-transport` | 跨平台三层 TUN（`smoltcp` / `mixed` / `system`）、`rtnetlink` 自动路由与 Android `serve_fd` |
| L1 平台与基础传输 | `calibox-proxy` | `crates/proxy` | `calibox-transport` | HTTP、HTTPS、SOCKS5（TCP/UDP）与 Mixed 入站/出站适配器 |
| L1 平台与基础传输 | `calibox-dns` | `crates/dns` | `calibox-transport` | 双栈 Fake-IP 地址池、静态 hosts、UDP/TCP/DoT/DoH/DoQ 解析器与缓存 |
| L1 平台与基础传输 | `calibox-hy2` | `crates/hy2` | `calibox-transport` | Hysteria 2 QUIC 入/出站（`xray-quinn` / `xray-h3`）、Chrome Parrot、Brutal、Salamander 与 MASQUE |
| L1 平台与基础传输 | `calibox-adtp` | `crates/adtp` | `calibox-transport` | ADTP v1 协议栈（10B 基础头、`mode: fec` / `retransmit`）、`adtp-udp`、eBPF 与 TUN Fake-TCP |
| L2 配置与复合协议 | `calibox-config` | `crates/config` | `calibox-dns`、`calibox-group`、`calibox-mitm`、`calibox-sniffer`、`calibox-tun` | 13 个顶层 YAML 配置块模型、kebab-case 解析与 `--check` 静态校验 |
| L2 配置与复合协议 | `calibox-dirtls` | `crates/dirtls` | `calibox-transport`、`calibox-reality`、`calibox-adtp` | VLESS（含 PQ 加密）、`dirtls-reality-vision`、TLS/WS/WSS/XHTTP/ADTP、ECH 与两阶段 `splice` |
| L2 配置与复合协议 | `calibox-ss` | `crates/ss` | `calibox-transport`、`calibox-adtp` | Shadowsocks / SS2022、内置 `obfs` / `v2ray-plugin`、外部 SIP003 与 `adtp-*` 传输 |
| L3 协议装配 | `calibox-inbound` | `crates/inbound` | `calibox-transport`、`calibox-config`、`calibox-proxy`、`calibox-hy2`、`calibox-dirtls`、`calibox-ss`、`calibox-adtp` | 入站监听工厂（含 Linux `tproxy`）、网卡绑定与认证用户索引映射 |
| L3 协议装配 | `calibox-outbound` | `crates/outbound` | `calibox-transport`、`calibox-config`、`calibox-dns`、`calibox-proxy`、`calibox-hy2`、`calibox-dirtls`、`calibox-ss`、`calibox-adtp` | 出站节点构造、`DIRECT`/`REJECT` 内置行为与 `Dialer` 链式注入 |
| L4 根运行时 | `calibox-core` (`calibox`) | `src/` | 以上全部（`calibox-linux` 限 Linux/Android） | 运行时引擎、热重载、拨号链调度、计量统计、SQLite 状态存储、CLI 与 Android `cdylib` ABI v1 |

```text
L4  calibox-core (src/: engine, dialer, state, android_bridge, cli)
      ├── L3  calibox-inbound, calibox-outbound
      │         ├── L2  calibox-config, calibox-dirtls, calibox-ss
      │         │         ├── L1  calibox-linux, calibox-tun, calibox-proxy,
      │         │         │       calibox-dns, calibox-hy2, calibox-adtp
      └── L0  calibox-transport, calibox-reality, calibox-group,
              calibox-sniffer, calibox-route, calibox-mitm, calibox-webapi
```

## 模块契约 v2 摘要

以下汇总 `docs/contracts.md` 定义的跨模块不变量；修改共享 trait 或跨边界语义前须先同步 `crates/core` 与契约测试。

### 边界核心不变量

- **入站 → Handler**：`open_tcp(Flow) -> (Stream, CancellationToken)`、`associate(Flow) -> Option<Association>`。`source` 为客户端地址，`inbound` 为逻辑入站名，`host` 为域名或去方括号 IP，`port` 非零。
- **DNS 与 Fake-IP**：`dns.enable-dns-hijack` 开启时 TCP/UDP 53 在选路前进入 `Resolver`；Fake-IP 池内地址还原为原始域名且 `ip = None`（禁止提前解析），未分配/过期/已清除的池内地址直接拒绝；hosts 返回真实 IP 并跳过分配。
- **嗅探 → 路由**：在 Fake-IP 还原后、选路拨号前按条件触发。命中则按嗅探域名选路，`enable-override-destination` 控制是否覆盖出站目标；未触发嗅探的流保留直通路径与 Linux `splice(2)`。
- **路由与错误策略**：`Router::owner_lookup()` 汇总最低所需的归属查询级别（`None` / `Uid` / `Process`）。规则按序首个命中，无命中拒绝。**代理失败时绝不自动降级到 `DIRECT`**。

### 认证、关闭与配置热重载

- 配置层按认证顺序建立入站账号索引，协议层仅写入 `Flow.user`（内联账号保留空位），引擎校验后在外层包裹 `Meter`；控制器与日志不接触认证原文。
- TCP 中继监听 `CancellationToken` 并保留半关闭另一方向；UDP `send`/`recv` 均监听取消；会话销毁时一次性合并计量，取消本身不重复计费。
- 策略组写入与运行实例替换串行化，写盘采用临时文件同步 + 原子替换；热重载先准备并绑定新实例，再取消旧转发任务，失败时完整回滚旧实例。
- 普通 DNS 缓存清理同时失效 DIRECT 与上游引导缓存，Fake-IP 租约通过独立接口清理。

### 出站拨号链

- `src/dialer.rs` 为节点表提供稳定的 `Handler` 句柄；每次 `connect` / `associate` 仅读取一次快照，握手、重拨与复用持有固定上游，转发期间不跨 `await` 持锁。
- 每个内部拨号使用独立逻辑入口名与占位来源地址，跳过业务选路与计量，避免多个下游碰撞同一个 XUDP 来源。
- 切换前先校验授权（`allowed-dialer-group`）、无环与链路长度（上限 16），持久化成功后发布新快照；仅上游路径完全一致的节点复用旧实例，路径变化时重建依赖节点并隔离 HY2 连接与 VLESS XUDP 池。

### UDP 会话与资源生命周期

- `udp::Datagram` 分离 `send` 与可取消 `recv`；`udp::recv_packet` 仅在同步 `try_recv` 借用线程局部 `65535 B` 暂存区，返回后仅持有实际报文长度的 `Vec`。
- `udp::Sessions` 默认每会话排队 `32` 个数据报、表内共享 `256` 个回包槽，建连/发送超时 `15 s`，默认空闲 `60 s` 释放（HY2 入站可覆盖）；SOCKS5 控制连接上限 `64` 会话，HY2 入站与单张 TUN 表上限 `256` 会话。
- 裸 `DIRECT` TCP 在 Linux 下可通过 `Handler::direct_tcp` 使用内核 `splice(2)`；带账号配额、MITM 或抓包包装的流回退 `AsyncRead`/`AsyncWrite`。

### Linux 自动路由

- 根程序在构建节点前配置进程级 `routing-mark`（默认 `2026`），`DIRECT`、DNS 上游与代理出站均打标绕过自动路由（单节点可覆盖 `routing-mark`）。
- 自动路由使用纯内核 `NETLINK_ROUTE`（表 `2026`，优先级 `8795–8801`）；自动重定向使用 `NETLINK_NETFILTER` 表 `inet calibox_auto_redirect`（`NFT_TABLE_F_OWNER` 崩溃自动回收）。
- 退出时按逆序删除本实例添加的规则与路由；策略仅对启用 `auto-route` 的地址族生效。

### Unix FD 耗尽与资源压力恢复

- 所有数据面出站 TCP/UDP 统一走 `calibox_transport::net::*`，由 `net::BindOptions` 封装 `interface-name`（Linux/Android `SO_BINDTODEVICE`、macOS `IP_BOUND_IF`/`IPV6_BOUND_IF`、Windows `IP_UNICAST_IF`/`IPV6_UNICAST_IF`）与单/双栈 `bind-address`（Linux/Android 出站 TCP 自动启用 `IP_BIND_ADDRESS_NO_PORT`）。
- 单栈 `bind-address` 严格过滤候选地址族，无同族地址时返回 `AddrNotAvailable` 而不跨族回退。
- Unix 运行期遇到 `EMFILE`、`ENFILE`、`ENOBUFS`、`ENOMEM` 时共享 **250 ms** 截止时间窗口：入站 `accept` 在截止前等待退避，新出站创建返回 `WouldBlock`，首次失败保留原始错误，**已建立连接持续服务**。

### VpnService ABI v1

- 入口 `calibox_run_v1(path, tun_fd, stop_read_fd, &host)` 定义于 `include/calibox.h`。
- 回调表按值复制，宿主需保证并发安全；`release` 在最后一个引用释放时调用一次（含启动失败）。
- 保护回调守卫覆盖整个 Tokio 运行时，重复启动返回冲突；回调在持锁区外调用。TCP 在 `connect` 前、UDP 在首次发送前调用 `protect(fd)`，拒绝则该次拨号直接失败。
- `resolve_uid` 与 `resolve_package` 按原始四元组与协议号定位；DNS 劫持优先于进程规则。

### HY2 拥塞协商

- Quinn 工厂按连接创建发送控制器：认证前使用标准 BBR，认证成功后通过 `Hysteria-CC-RX` 协商 Brutal 速率。
- `clone_box` 仅在同一连接的快照间共享原子速率；pacing 输入单位为 `B/s`，metrics 输出单位为 `bit/s`。
- 发送窗口取 `max(2 × BDP, 4 ms 发包量, 4 × MTU)`，突发预算交由 `xray-quinn` pacer 控制。详见 [Hysteria 2](../protocols/hysteria2.md)。

### TUN UDP 回包来源

- `Datagram::reply_peer()` 返回最近一次成功 `recv` 的真实对端，默认 `None` 保留原目标；计量包装透传该字段。
- `Sessions::set_reply_peer` 仅修改返回队列中的报文地址副本，会话查表键保持原始四元组。
- 启用 `enable-endpoint-independent-nat` 时，共享映射按 `(客户端源, 地址族, BindOptions)` 隔离；第三方回包按同族活跃目标中 `SocketAddr` 最小者计量，应用仍收到实际来源地址。`same_reply_family` 区分 IPv4、IPv4 映射 IPv6 与原生 IPv6；多目标共享 XUDP 且缺失来源地址的报文直接丢弃。

## 编译 Profile

根 `Cargo.toml` 定义如下构建配置：

```toml
[profile.dev]
debug = 0
incremental = true

[profile.test]
debug = 0
incremental = false

[profile.release]
lto = "thin"
codegen-units = 1
strip = "symbols"
```

- `lto = "thin"` 在保留跨 crate 内联与死代码消除收益的同时控制链接内存峰值。
- `codegen-units = 1` 最大化 LLVM 优化机会（尤其影响 ADTP FEC、checksum 与密码学热路径）。
- `strip = "symbols"` 去除符号表减小发布二进制体积；如需 `perf`/`gdb` 剖析可临时使用自定义 profile 或覆盖环境变量。

## 静态 Linux musl 构建

用于无 glibc 版本依赖的独立 Linux x86-64 部署（需提前安装 `x86_64-unknown-linux-musl` target 与 musl 工具链）：

```sh
rustup target add x86_64-unknown-linux-musl

# 本项目内置 vendored LuaJIT 与 aws-lc-rs，使用 musl target 进行静态链接
cargo build --locked --release --target x86_64-unknown-linux-musl --bin calibox-core
```

若宿主机启用了默认动态 PIE 或需显式静态 CRT，可追加 `RUSTFLAGS='-C target-feature=+crt-static'`。构建完成后可用 `ldd` 或 `file` 校验产物体积与链接状态：

```sh
file target/x86_64-unknown-linux-musl/release/calibox-core
target/x86_64-unknown-linux-musl/release/calibox-core --check -c examples/linux.yaml
```

> 若宿主 CPU 为 16 线程，建议通过 `systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80%` 并附加 `-j 12` 约束并行编译资源。

## Android ARM64 交叉构建

在 Linux x86-64 主机安装 `aarch64-linux-android` Rust target，并设置 `ANDROID_NDK_HOME`（以下采用 API 29 链接器，已在 Android 15 ARM64 验证）：

```sh
rustup target add aarch64-linux-android

ndk="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CC_aarch64_linux_android="$ndk/aarch64-linux-android29-clang"
export AR_aarch64_linux_android="$ndk/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"

# 为 vendored LuaJIT 指定仅构建静态库 target
mkdir -p target
cat > target/luajit-library.mk <<'MAKE'
ifneq ($(findstring luajit-build/src,$(CURDIR)),)
.DEFAULT_GOAL := libluajit.a
endif
MAKE
export MAKEFILES="$PWD/target/luajit-library.mk"
export TARGET_AR="$ndk/llvm-ar rcus"

# 1. 构建原生 CLI 可执行文件
cargo rustc --locked --release --bin calibox-core --target aarch64-linux-android -- \
  -C link-arg="$("$CC_aarch64_linux_android" --print-libgcc-file-name)"
"$ndk/llvm-strip" -o target/calibox-core-android \
  target/aarch64-linux-android/release/calibox-core

# 2. 构建 VpnService 共享库 (libcalibox.so, ABI v1)
cargo rustc --locked --release --lib --crate-type cdylib --target aarch64-linux-android -- \
  -C link-arg="$("$CC_aarch64_linux_android" --print-libgcc-file-name)"
"$ndk/llvm-strip" -o target/libcalibox.so \
  target/aarch64-linux-android/release/libcalibox.so
```

部署注意事项：

- **Android CLI** 在 `--check` 阶段拒绝 `proxy.tun` 与 `proxy.system-proxy`；仅支持 SOCKS5/HTTP/Mixed 等用户态入站。
- **VpnService 宿主** 通过 JNI 加载 `libcalibox.so` 并调用 `calibox_run_v1`（头文件 `include/calibox.h`），启用 `mixed`/`system` 栈时建议为 TUN 分配 `/30`（IPv4）与 `/126`（IPv6）非回环子网并保持 `enable-auto-route: false`。
- 工作区验证命令：`cargo test --workspace`、`cargo fmt --all -- --check` 与 `cargo clippy --workspace --all-targets -- -D warnings`。
