---
title: 架构与构建
sidebar_position: 5
---

# 架构与构建

`calibox-core` 使用 Rust 2024 Edition 编写，由 `crates/` 下的 34 个 crate 和 `src/` 中的根 crate 组成．各 crate 共用的类型（`Flow`、`Target`、`Stream`、`Handler`、`Upstream`）定义在 `crates/core` 中．

核心的启动步骤，以及连接和 DNS 查询的处理顺序，见[启动与流量处理顺序](/docs/other/flow/)．

## Crate 分层

| 层级 | Crates | 说明 |
| --- | --- | --- |
| L0 共享类型与独立模块 | `calibox-transport` (`crates/core`), `calibox-reality`, `calibox-group`, `calibox-sniffer`, `calibox-route`, `calibox-qos`, `calibox-mitm`, `calibox-webapi`, `calibox-convert` | 共享类型、REALITY、策略组、嗅探、规则与 LuaJIT、带宽与优先级、MITM 与抓包、WebAPI、转换 Clash、Xray 和 sing-box 配置 |
| L1 平台与基础传输 | `calibox-linux`, `calibox-windows`, `calibox-tun`, `calibox-proxy`, `calibox-dns`, `calibox-chrome-quic`, `calibox-hy2`, `calibox-tuic`, `calibox-anytls`, `calibox-adtp`, `calibox-tsubasa`, `calibox-wireguard`, `calibox-tailscale`, `calibox-bpf`, `calibox-tcp-cc`, `calibox-kernel-module`, `calibox-sock-owner`, `calibox-direct-lab` | Linux/Windows 套接字、进程查询与系统代理，TUN，HTTP 与 SOCKS5，DNS，Chrome 的 QUIC 握手，HY2，TUIC，AnyTLS，ADTP，可选 `tsubasa` 协议，WireGuard，Tailscale，eBPF 加载，拥塞控制、Android 内核拥塞控制模块加载与进程查找，`direct-lab` |
| L2 配置与复合协议 | `calibox-config`, `calibox-link`, `calibox-dirtls`, `calibox-ss`, `calibox-lfp` | 15 块 YAML 模型、共用的传输层（TLS、WebSocket、XHTTP、`adtp-*`）、VLESS/DirTLS、SS/SS2022、LFP |
| L3 协议装配 | `calibox-inbound`, `calibox-outbound` | 入站监听工厂（含 `tproxy`）、出站构造与拨号链注入 |
| L4 根运行时 | `calibox-core` (`src/`) | 引擎、热重载、拨号调度、计量、SQLite 状态、CLI、Android C ABI |

运行时遵循以下规则：

- 代理拨号失败时不会回退到 `DIRECT`．
- `dialer-proxy` 链路最多 `16` 个节点．转发时读取快照，不加锁．重载时只复用链路未变的节点．
- 在 Unix 上遇到 `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM`（Windows 上为 `WSAEMFILE`/`WSAENOBUFS`）时，暂停接受和建立新连接 250 ms．已有连接不受影响．
- 在 Linux 上，普通的 `DIRECT` TCP、SOCKS5 出站、不带 TLS 的 HTTP 出站和符合条件的 DirTLS 连接用 `splice(2)` 转发，不复制数据．
- 开启 TUN 的 `auto-route` 或 `linux.auto-redirect` 时，Linux/Android 上核心的所有套接字都带有标记 `2026`（`routing-mark`），Windows 上绑定物理默认出口网卡（`IP_UNICAST_IF` / `IPV6_UNICAST_IF`），使自身流量不会再次进入 TUN．

## 添加协议

| 位置 | 内容 |
| --- | --- |
| `crates/<协议>` | 协议本身．出站和入站都使用 `Handler`、`Flow` 和 `Target`，出站通过 `Upstream` 连接服务器 |
| `crates/config/src/protocol.rs` | 在 `PROTOCOLS` 中加一行：名称、占用 TCP 还是 UDP 端口、能否转发 UDP、用户凭据、配置中的文件路径 |
| `crates/outbound/src/lib.rs`、`crates/inbound/src/lib.rs` | 各加一个构造函数，并在 `match` 中加一行 |

端口冲突检查、`dialer-proxy` 检查、权限降级、面板和 `users` 都从 `PROTOCOLS` 读取这些信息，不需要修改．

新的 `adtp-*` 传输在同一文件的 `ADTP` 和 `crates/link/src/config.rs` 的 `CARRIERS` 中各加一行，VLESS、LFP 和 Shadowsocks 就都可以使用．

## Linux Capabilities 矩阵

| 功能 | 权限 |
| --- | --- |
| 高位端口普通入站、`adtp-udp`、`adtp-udp-obfs`、`adtp-udp-quic`、`proxy.tun.file-descriptor` | 无需特权 |
| 低位端口（`< 1024`） | `CAP_NET_BIND_SERVICE` |
| `interface-name`（`SO_BINDTODEVICE`） | `CAP_NET_RAW` |
| `routing-mark`（`SO_MARK`） | `CAP_NET_ADMIN` 或 `CAP_NET_RAW` |
| `proxy.tun` 自建设备 / `auto-route` / `linux.auto-redirect` / `tproxy` / `adtp-ftcp` 的 `tun` | `CAP_NET_ADMIN` |
| `adtp-ftcp` 的 `driver`（eBPF `TCX`/`XDP`） | `CAP_BPF` + `CAP_NET_ADMIN`（+ `CAP_NET_RAW`） |
| `adtp-ftcp` 的 `raw`（原始套接字 + `nf_tables`） | `CAP_NET_RAW` + `CAP_NET_ADMIN` |
| `cb_bbr*` / `cb_brutal`（eBPF `struct_ops`） | `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN` |
| eBPF 进程查找（[`perf.route`](/docs/config/perf/#perf-route)） | `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN` |
| 其他用户的进程名 | `CAP_SYS_PTRACE`（无 eBPF 时另需 `CAP_DAC_READ_SEARCH`） |

## systemd 服务模板

```ini
[Unit]
Description=calibox-core
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStartPre=/usr/local/bin/calibox-core --check -c /etc/calibox/config.yaml
ExecStart=/usr/local/bin/calibox-core -c /etc/calibox/config.yaml
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_BPF CAP_PERFMON
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_BPF CAP_PERFMON
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
```

- 使用 `Type=notify` 时，核心会通知 systemd 自己已就绪、正在重载或正在退出．
- `systemctl reload` 重新读取配置文件．重载和 [`POST /restart`](/docs/other/webapi/system/#post-restart) 之后，进程 ID 不变．
- 如果规则或统计需要其他用户的进程名，在两行能力设置中都加上 `CAP_SYS_PTRACE`．

## Windows 权限与平台边界

| 功能 | Windows 行为 |
| --- | --- |
| 普通入站（含低位端口）、`interface-name`（支持 `"WLAN"` / `"以太网"` 等别名）、经 `direct` 出站的 ping、`IN-INTERFACE`（按本地地址匹配网卡别名）、`direct-lab` `tcp-oob`、`proxy.system-proxy`、`PROCESS-NAME`/`PROCESS-PATH`（当前用户进程）、HY2 与 ADTP 用户态 UDP BBR/Brutal、[`perf.win`](/docs/config/perf/#perf-win) | 无需管理员 |
| `proxy.tun`（Wintun + `smoltcp`/`mixed`/`system` + `iphlpapi` + 动态 WFP 隔离与 53 端口防泄漏）、其他用户/系统进程名 | 需要管理员（TUN 另需 `calibox-core.exe` 同目录下的官方 `wintun.dll` 0.14.1） |
| [`adtp-ftcp`](/docs/protocols/adtp/#windows-qu-dong) | 需要管理员，以及 `calibox-core.exe` 同目录下的 WinDivert 或 `ftcp-win.sys` |
| `direct-lab` 的 [`syn-bait`](/docs/config/outbounds/direct-lab/#syn-bait) | 需要管理员，以及 `calibox-core.exe` 同目录下的 WinDivert |
| 出站的 [`tcp-congestion`](/docs/config/outbounds/direct/#tcp-congestion) | 需要管理员，以及 `calibox-core.exe` 同目录下的 `tcp-cc-win.sys` |
| 入站的 `tcp-congestion`、`tproxy`、`linux.auto-redirect`、`routing-mark`/`FWMARK`、`UID`/`GID` | 仅 Linux/Android；可通过 `config.on-unprivileged` 降级 |

Windows Service（SCM）示例：

```powershell
sc.exe create calibox-core binPath= "\"C:\calibox\calibox-core.exe\" --service -d C:\ProgramData\calibox -c C:\ProgramData\calibox\config.yaml" start= auto
sc.exe start calibox-core
sc.exe control calibox-core paramchange   # 热重载配置（等价 SIGHUP）
```

## macOS 权限与平台边界

| 功能 | macOS 行为 |
| --- | --- |
| 普通入站（端口 `>= 1024`）、`interface-name`（`IP_BOUND_IF`/`IPV6_BOUND_IF`）、`proxy.system-proxy`（`networksetup`）、`PF_ROUTE` 网络变化与休眠唤醒监听、`PROCESS-NAME`/`PROCESS-PATH`/`UID`/`GID`（经 `libproc` 查询当前用户进程）、经 `direct` 出站的 ping、HY2 与 ADTP 用户态 UDP BBR/Brutal | 无需 root |
| 特权端口（`< 1024`）、`proxy.tun`（`utun`、`stack: smoltcp`、`NET_RT_DUMP2`/`route`、`auto-route-lan`、`networksetup` DNS 接管）、其他用户进程名 | 需要 `root`（`sudo`） |
| `lfp` 入站、`adtp-ftcp`/`adtp-ftcp-tls`、`tsubasa` `faketcp`、`tcp-congestion`、`tproxy`、`linux.auto-redirect`、`routing-mark`/`FWMARK` | 不支持（`tsubasa` `auto` 自动固定为 UDP；其余通过 `config.on-unprivileged` 报错或降级） |

## 构建

release profile 设置了 `lto = "thin"`、`codegen-units = 1` 和 `strip = "symbols"`．本地测试可以用 `--profile release-fast`，它不做 LTO，编译更快．

发布版由 `tools/release/build.sh <目标>` 构建，目标为 `linux`、`macos`、`windows` 或 `android` 加上 `-x86_64` 或 `-arm64`．推送与 `VERSION` 一致的标签（如 `alpha-v0.1.6`）会构建、测试并发布全部目标．每个目标都有两种包：不带后缀的不含 `tsubasa`，可以商用；带 `-noncommercial` 的包含它，不可商用．下面的命令用于手动构建．

```sh
# 静态 Linux x86-64 musl，不依赖 glibc
rustup target add x86_64-unknown-linux-musl
systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% \
  env REALGCC=/usr/bin/gcc CC_x86_64_unknown_linux_musl=musl-gcc \
  TARGET_LD="/usr/bin/musl-gcc -static -Wl,--defsym=_dl_find_object=0" \
  cargo build --release --locked --target x86_64-unknown-linux-musl --bin calibox-core -j 12
```

```sh
# macOS Apple Silicon / Intel（参考 examples/macos.yaml）
tools/release/build.sh macos-arm64 standard
tools/release/build.sh macos-x86_64 standard
```

```sh
# Windows x86-64（原生 MSVC，需要 NASM 与 CMake；参考 examples/windows.yaml）
cargo build --release --locked --bin calibox-core

# Linux 上交叉编译 Windows x86-64 GNU（无外部 MinGW DLL 依赖）
rustup target add x86_64-pc-windows-gnu
systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% \
  cargo build --release --locked --target x86_64-pc-windows-gnu --bin calibox-core -j 12

# 打包，并附带 adtp-ftcp 和 syn-bait 需要的 WinDivert
tools/package-windows.py target/x86_64-pc-windows-gnu/release/calibox-core.exe calibox-core-windows-x86_64.zip
```

```sh
# Android ARM64（API 29+）
rustup target add aarch64-linux-android
ndk="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CC_aarch64_linux_android="$ndk/aarch64-linux-android29-clang"
export AR_aarch64_linux_android="$ndk/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
mkdir -p target
printf 'ifneq ($(findstring luajit-build/src,$(CURDIR)),)\n.DEFAULT_GOAL := libluajit.a\nendif\n' > target/luajit-library.mk
export MAKEFILES="$PWD/target/luajit-library.mk"
export TARGET_AR="$ndk/llvm-ar rcus"

cargo rustc --locked --release --lib --crate-type cdylib --target aarch64-linux-android -- \
  -C link-arg="$("$CC_aarch64_linux_android" --print-libgcc-file-name)"
"$ndk/llvm-strip" -o target/libcalibox.so target/aarch64-linux-android/release/libcalibox.so
```

验证时运行 `cargo test --workspace`、`cargo fmt --all -- --check` 和 `cargo clippy --workspace --all-targets -- -D warnings`．
