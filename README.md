<p align="center">
  <img src="docs/assets/calibox-icon.svg" width="96" height="96" alt="calibox-core">
</p>
<h1 align="center">calibox-core</h1>
<p align="center">
  <a href="https://jadrens.github.io/calibox-core/"><img src="https://img.shields.io/badge/Docs-Online-0A66C2" alt="Online Docs"></a>
  <a href="https://github.com/jadrens/calibox-core/actions/workflows/deploy-docs.yml"><img src="https://github.com/jadrens/calibox-core/actions/workflows/deploy-docs.yml/badge.svg?branch=main" alt="Deploy Docs"></a>
  <img src="https://img.shields.io/badge/Rust-2024%20Edition-DEA584?logo=rust&logoColor=white" alt="Rust 2024">
  <img src="https://img.shields.io/badge/Platforms-Linux%20%7C%20Android%20arm64-3DDC84" alt="Linux | Android arm64">
</p>

calibox-core 是一个用 Rust 编写、面向高级用户的网络代理内核。

它的基础目的是探究前沿协议，并在性能和优化上尽力而为。

文档：<https://jadrens.github.io/calibox-core/>

## 特色

### 1. DirTLS

基于 VLESS + REALITY 的传输协议（`dirtls-reality-vision`），同时兼容 Xray 的 REALITY / Vision / XHTTP。

- 目标站是 TLS 1.3 时直接复用原连接转发，避免 TLS 套 TLS 和多余的往返
- 目标站是 TLS 1.2 时在原连接上原地升级为 REALITY
- 非法探测原样回落到伪装站点
- Linux 下符合条件的连接走 `splice(2)` 零拷贝

Benchmark：同机回环，内层为 TLS 1.3，5 轮取中位数。

| 指标 | DirTLS | REALITY + Vision | Xray REALITY + Vision |
| --- | ---: | ---: | ---: |
| 新连接首字节（模拟 50 ms RTT，直连 156 ms） | **160 ms** | 212 ms | 214 ms |
| 下载 CPU（4 连接，每 GiB） | **0.85 s** | 2.10 s | 0.95 s |
| 上传 CPU（4 连接，每 GiB） | **0.90 s** | 2.22 s | 5.24 s |
| 下载吞吐（4 连接） | 22.7 Gbps | 20.5 Gbps | 23.4 Gbps |
| 上传吞吐（4 连接） | **23.9 Gbps** | 18.6 Gbps | 9.8 Gbps |

DirTLS 新建连接少一次往返，CPU 占用更低；下载吞吐三者接近，差异在波动范围内。CPU 为客户端与服务端进程之和。测试环境、波动范围和复现方法见[性能基准](https://jadrens.github.io/calibox-core/docs/other/benchmarks/#dirtls)。

详见 [VLESS / DirTLS](https://jadrens.github.io/calibox-core/docs/protocols/dirtls/)。

### 2. ADTP

自研的传输协议，主要用来解决中转线路的问题。可以基于 Fake-TCP 运行，把流量伪装成 TCP 以绕开运营商对 UDP 的限速和 QoS。

- `adtp-ftcp-mimic`：用 eBPF 在网卡上把 UDP 原地改写成 TCP（需要 `CAP_BPF` + `CAP_NET_ADMIN`）
- `adtp-ftcp-tun`：通过 TUN 实现 Fake-TCP，不需要 eBPF（需要 `CAP_NET_ADMIN`）
- `adtp-udp`：普通 UDP，无需特权
- FEC（前向纠错）和重传两种模式，FEC 冗余量随丢包自动调整
- 上层已经加密时默认不再重复加密

详见 [ADTP](https://jadrens.github.io/calibox-core/docs/protocols/adtp/)，测试数据见 [性能基准](https://jadrens.github.io/calibox-core/docs/other/benchmarks/)。

### 3. 灵活的路由

支持域名、IP、GeoIP / GeoSite、端口、入站、用户、UID、进程名等规则，可以用 `AND` / `OR` / `NOT` 组合，也可以写 Lua 脚本选路：

```yaml
route:
  - 'LUA,choose.lua,process,DIRECT'
  - 'GEOSITE,cn,DIRECT'
  - 'MATCH,proxy'
```

```lua
-- data/choose.lua
return function(f)
  if f.host == 'api.example.org' then return 'DIRECT' end
  if f.process_name == 'curl' and f.network == 'tcp' then return true end
  return nil
end
```

脚本运行在沙箱里，有指令数和内存上限。详见 [route / 路由](https://jadrens.github.io/calibox-core/docs/config/route/)。

### 4. 抓包

可以抓取 HTTP 和经 MITM 解密的 HTTPS 报文，支持通过 API 动态开关和实时订阅。关闭抓包和 MITM 时 TCP 仍保持零拷贝直通。

详见 [capture / 抓包](https://jadrens.github.io/calibox-core/docs/config/capture/) 和 [mitm / 重写](https://jadrens.github.io/calibox-core/docs/config/mitm/)。

### 5. 协议魔改

- **Hysteria 2 0-RTT**：客户端持有会话票据时，认证请求和首包数据随 `ClientHello` 一起发出；早期数据被拒绝时自动在完整握手后重发。开启方式：`enable-zero-rtt: true`。
- **REALITY Vision Seed**：可以自定义 Vision 握手阶段的填充长度、时序和包数（`vision-seed`），支持按用户覆盖。

## 使用

```sh
# 检查配置
calibox-core --check -c config.yaml

# 运行
calibox-core -c config.yaml
```

仓库里的 [`examples/linux.yaml`](https://jadrens.github.io/calibox-core/examples/linux.yaml) 是一个只监听本机、默认直连的示例：

| 服务 | 地址 |
| :--- | :--- |
| HTTP | `127.0.0.1:17890` |
| SOCKS5 | `127.0.0.1:17891` |
| Mixed | `127.0.0.1:17897` |
| DNS | `127.0.0.1:11053` |
| Web API（兼容 Clash） | `127.0.0.1:19090` |

配置项说明见 [配置概览](https://jadrens.github.io/calibox-core/docs/config/overview/)。

仓库的 [`dashboard/`](dashboard/README.md) 目录内置了配套的 Web 控制面板。构建后在配置中设置 `api.ui: ./dashboard/public`，即可通过 `GET /ui/` 访问：

```sh
cd dashboard && bun install --frozen-lockfile && bun run build
```

Android 上由宿主 App 通过 [`include/calibox.h`](include/calibox.h) 传入 `tun_fd`，并注册 `protect` 和 UID/包名查询回调。

## 构建

需要 Rust 2024 工具链。构建时会编译 AWS-LC、SQLite 和 LuaJIT，比较吃 CPU 和内存。

```sh
cargo build --release --locked
```

产物在 `target/release/calibox-core`。

静态 musl 和 Android arm64 的交叉编译方法见 [架构与构建](https://jadrens.github.io/calibox-core/docs/other/architecture/)。

测试和检查：

```sh
cargo test --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```
