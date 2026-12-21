---
title: 快速上手
sidebar_position: 2
---

本文给出三套最小可运行配置（客户端回环、Linux TUN 透明代理、VPS 服务端），并说明 `--check` 校验边界、`RUST_LOG` 排错与 systemd 单元模板。完整字段见 `examples/linux.yaml` 与 [通用配置](/docs/config/general)。

## 构建

需要 Rust 2024 工具链（构建依赖包含 AWS-LC、SQLite 与 LuaJIT 原生代码）。在 16 线程主机上建议用 cgroup 限制并行资源：

```sh
systemd-run --user --scope -p CPUQuota=1280% -p MemoryHigh=75% -p MemoryMax=80% \
  cargo build --release --locked -j 12
```

调试构建可直接运行：

```sh
cargo build --locked
```

产物位于 `target/release/calibox-core` 或 `target/debug/calibox-core`。

## 场景 1：客户端回环（零特权）

仓库内置的 `examples/linux.yaml` 默认仅监听回环地址且 `groups.default` 选择 `DIRECT`：

- HTTP：`127.0.0.1:17890`
- SOCKS5：`127.0.0.1:17891`
- Mixed：`127.0.0.1:17897`
- DNS（UDP/TCP）：`127.0.0.1:11053`
- 控制 API：`127.0.0.1:19090`

校验并启动：

```sh
target/debug/calibox-core --check -c examples/linux.yaml
target/debug/calibox-core -c examples/linux.yaml
```

验证 DNS Fake-IP 分配与控制面：

```sh
dig @127.0.0.1 -p 11053 example.org A +short
dig @127.0.0.1 -p 11053 example.org A +tcp +short
curl -fsS http://127.0.0.1:19090/proxies/default
```

最小客户端出站示例（接入远端 SS2022 + ADTP）：

```yaml
config:
  data-dir: .
  mode: rule
  log-level: info

inbounds:
  - name: local-mixed
    type: mixed
    listen: '127.0.0.1:17897'

outbounds:
  - name: edge-ss2022
    type: ss2022
    server: edge.example.org
    port: 54445
    cipher: 2022-blake3-chacha8-lite
    password: '<32B-base64-key>'
    enable-udp: true
    transport:
      type: adtp-udp
      config:
        cipher: none
        mode: fec
        dial: 0

groups:
  - name: default
    type: select
    proxies: [edge-ss2022, DIRECT]

dns:
  enable: true
  listen: '127.0.0.1:11053'
  mode: fake-ip
  ns: ['223.5.5.5']
  proxy-ns: ['tls://dns.alidns.com:853']

route:
  - 'GEOIP,LAN,DIRECT,no-resolve'
  - 'MATCH,default'
```

## 场景 2：Linux TUN 透明代理

需要 `CAP_NET_ADMIN`（及使用 `adtp-ftcp-mimic` 时的 `CAP_BPF`）。核心注意点：

1. 开启 `dns.enable-dns-hijack: true` 并提供纯 IP 或加密上游 `ns`，避免系统解析递归。
2. 显式设置 `routing-mark: 2026`（自动注入出站套接字，防策略路由回环）。
3. `proxy.tun.addresses` 不得与 `dns.fake-ip` 网段重叠。
4. 仅在明确排除物理网关后再考虑 `enable-auto-route-lan: true`。

```yaml
config:
  data-dir: /var/lib/calibox
  mode: rule
  log-level: info
  find-process-mode: strict

api:
  enable: true
  listen: '127.0.0.1:19090'

inbounds:
  - name: local-mixed
    type: mixed
    listen: '127.0.0.1:17897'

outbounds:
  - name: DIRECT
    type: direct
  - name: REJECT
    type: reject
  - name: upstream
    type: hy2
    server: hy2.example.org
    port: 443
    password: '<auth-password>'
    sni: hy2.example.org

groups:
  - name: default
    type: select
    proxies: [upstream, DIRECT]

dns:
  enable: true
  listen: '127.0.0.1:11053'
  mode: fake-ip
  enable-dns-hijack: true
  ns: ['223.5.5.5']
  core-ns: ['223.5.5.5']
  proxy-ns: ['tls://dns.alidns.com:853']
  fake-ip:
    ipv4-range: [198.18.0.0/15]
    ipv6-range: ['2001:2::/64']

sniffer:
  enable: true

proxy:
  tun:
    inbound: local-mixed
    device: calibox0
    stack: mixed
    mtu: 1420
    addresses: [172.19.0.1/30, 'fdfe:dcba:9876::1/126']
    forward-icmp: proxy
    enable-auto-route: true
    enable-auto-redirect: false
    enable-strict-route: false
    routing-mark: 2026
    route-exclude-address: []

route:
  - 'GEOIP,LAN,DIRECT,no-resolve'
  - 'MATCH,default'
```

启动后内核通过 `NETLINK_ROUTE` 安装表 `2026`（规则优先级 `8795–8801`），若检测到 `systemd-resolved` stub（`127.0.0.53`/`127.0.0.54`）则经 D-Bus 自动接管 DNS 并在退出时 `RevertLink`。排查路由状态：

```sh
ip rule list | grep -E '879|880|2026'
ip route show table 2026
```

参数细节见 [TUN 与透明代理](/docs/config/tun)。

## 场景 3：VPS 服务端

服务端示例（VLESS `dirtls-reality-vision` + SS2022 `adtp-ftcp-mimic` 双协议入口）。注意 `adtp-ftcp-mimic` 在物理线缆上收发标准 `IPPROTO_TCP (6)`，云安全组须放行 `TCP 54445`（使用 `adtp-udp` 时放行 `UDP`）。

```yaml
perf:
  profile: max-throughput

config:
  data-dir: /var/lib/calibox
  mode: direct
  log-level: info

inbounds:
  - name: vless-in
    type: vless
    listen: '0.0.0.0:443'
    enable-udp: true
    users:
      - uuid: '<user-uuid>'
    transport:
      type: dirtls-reality-vision
      config:
        flow: xtls-rprx-vision
        server-names: [cover.example.org]
        target: 'cover.example.org:443'
        private-key: '<x25519-private-key-base64url>'
        splice-secret: '<shared-splice-secret>'
        short-ids: ['0123abcd']
        xver: 0

  - name: ss2022-mimic-in
    type: ss2022
    listen: '0.0.0.0:54445'
    cipher: 2022-blake3-chacha8-lite
    password: '<32B-base64-key>'
    enable-udp: true
    transport:
      type: adtp-ftcp-mimic
      config:
        cipher: none
        ebpf-object: built-in
        mode: fec
        dial: 100

outbounds:
  - name: DIRECT
    type: direct

dns:
  enable: false

route:
  - 'MATCH,DIRECT'
```

上线前用 `--check` 校验，并用 `tcpdump` 确认 `adtp-ftcp-mimic` 无内核误发 `RST`：

```sh
calibox-core --check -c /etc/calibox/server.yaml
tcpdump -ni eth0 -c 10 'tcp and port 54445'
```

正常建连应看到 `[S]` → `[S.]` → `[P.]`，全程 `0` 个 `[R]`。

## `--check` 校验范围

执行 `calibox-core --check -c <file>` 会跑完整解析与 dry-run 装配，成功时打印 `configuration valid` 并以状态码 `0` 退出。具体覆盖：

- 文件扩展名（仅 `.yaml` / `.yml`）与 `#[serde(deny_unknown_fields)]` 未知字段检查。
- `inbounds` / `route` 非空、名称唯一、监听地址/端口冲突检测（TCP/UDP 分别检查）。
- `dns.mode == "fake-ip"`、端口非零、非回环 `api.listen` 强制要求非空 `api.secret`。
- `perf`、`sniffer`、`mitm`、`capture`、`config.updates` 参数边界与配对约束（如 `geoip`/`geosite` 须成对）。
- 逐入站构造 `Listener::new_with_perf`（校验协议字段、密钥长度、TLS/REALITY 证书与 `adtp` 跨模式参数互斥）。
- `Engine::build(..., check=true, ...)`：校验出站构造、策略组无环、规则与 Lua 脚本加载、Geo 数据路径。
- `proxy.tun` 地址合法性、与 `dns.fake-ip` 网段是否重叠，以及 `file-descriptor`（继承 FD）模式下禁止自动路由选项。

`--check` **不会**：实际 bind 端口、创建 TUN 设备、修改 Netlink 路由/nftables/D-Bus、加载 eBPF 钩子或打开 `config.db` 持久化状态。

## `RUST_LOG` 排错

未设置 `RUST_LOG` 时采用 `config.log-level`（`debug` | `info` | `warning` | `error` | `silent`）；一旦设置 `RUST_LOG`，环境变量优先生效（`src/main.rs`）：

```sh
# 通用路由、DNS 与连接生命周期排错
RUST_LOG=calibox=debug calibox-core -c config.yaml

# 定位 ADTP / eBPF / TUN / 策略路由
RUST_LOG=calibox_adtp=debug,calibox_tun=debug,calibox_dns=debug calibox-core -c config.yaml

# 排查 VLESS / REALITY / HY2 握手回落
RUST_LOG=calibox_dirtls=debug,calibox_reality=debug,calibox_hy2=debug calibox-core -c config.yaml
```

同时可通过 [WebAPI](/docs/reference/webapi) 的 `GET /logs`（WebSocket/流）观察实时日志；`api.redact-logs` 默认 `true`，会脱敏口令与私钥。

## systemd 单元模板

将以下内容保存为 `/etc/systemd/system/calibox-core.service`。按需裁剪 `AmbientCapabilities` / `CapabilityBoundingSet`：

- 仅使用普通入站与 `adtp-udp`：可删去 `CAP_NET_ADMIN` / `CAP_BPF` / `CAP_NET_RAW`。
- 使用 `proxy.tun` 或 `adtp-ftcp-tun`：保留 `CAP_NET_ADMIN`（需要 `forward-icmp: direct` 或 `interface-name` 时保留 `CAP_NET_RAW`）。
- 使用 `adtp-ftcp-mimic`：保留 `CAP_BPF CAP_NET_ADMIN CAP_NET_RAW`。

```ini
[Unit]
Description=calibox-core proxy engine
After=network-online.target systemd-resolved.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/var/lib/calibox
ExecStartPre=/usr/local/bin/calibox-core --check -c /etc/calibox/config.yaml
ExecStart=/usr/local/bin/calibox-core -c /etc/calibox/config.yaml -d /var/lib/calibox
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576

# 按实际启用的功能收紧 Capabilities
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW CAP_BPF
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW CAP_BPF
NoNewPrivileges=true

# 不要启用会拦截 BPF JIT 的 MemoryDenyWriteExecute=true
ProtectSystem=strict
ReadWritePaths=/var/lib/calibox
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

启用并查看日志：

```sh
systemctl daemon-reload
systemctl enable --now calibox-core
journalctl -u calibox-core -f
```
