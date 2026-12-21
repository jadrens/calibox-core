---
title: VLESS / DirTLS
sidebar_position: 2
---

# VLESS / DirTLS

## 协议定义

VLESS 是无状态代理帧协议；DirTLS（`calibox-dirtls`、`calibox-reality`）在其下层提供统一传输与安全抽象。核心目标是在保持与标准 Xray-core（REALITY、Vision、XHTTP、PQ 加密、XUDP）互通的同时，通过 `dirtls-reality-vision` 消除 TLS 1.3 双层加密与多余 TCP 往返，并在 Linux 上实现两阶段 `splice(2)` 零拷贝。

## 报文与封装结构

![VLESS DirTLS 协议栈与安全边界](/diagrams/dirtls-layers.svg)

协议栈自上而下分为五层：

- **L5 业务流**：TCP 字节流或 XUDP（`source` 使用 8B `GlobalID`，`multi-session` 使用 16-bit `SessionID` 复用多条关联）。
- **L4 VLESS v0**：16B UUID + Protobuf `addons`（解码字段 1 `Flow` 与字段 2 `Seed`，跳过未知合法字段）+ 目标地址与端口。
- **L3 后量子内层加密（可选）**：`mlkem768x25519plus.<native|xorpub|random>`，支持 X25519 与 FIPS 203 ML-KEM-768 级联密钥。启用后自动绕过 DirTLS 原始拼接与内核 `splice(2)`。
- **L2 Vision 流控**：仅用于 REALITY 传输，包含命令 `0`（Padding）、`1`（End）与 `2`（`CommandPaddingDirect`）；仅在内层为 TLS 1.3 非 CCM_8 且处于密文记录边界时切换到直通。
- **L1 统一传输层（`transport.type`）**：支持 `dirtls-reality-vision`、`reality-vision`、`tls`、`ws`、`wss`、`xhttp`、`adtp-*` 与 `tcp`。

## 握手与连接生命周期

![DirTLS REALITY UpgradeTag 三路径握手](/diagrams/dirtls-handshake.svg)

对明文端口（21/22/23/25/80/110/143/587/3306/5432/6379/11211/27017）和已识别的服务端先发目标，客户端直接走 REALITY / Vision。其余连接最多等待 `350 ms` 收集应用 `ClientHello` 后按三路径分流：

1. **路径 A（TLS 1.3 原连接拼接）**：源站返回 TLS 1.3 `ServerHello` 时，服务端直接透传并复用已有双向 TCP 连接，不拨打 REALITY `target`。
2. **路径 B（`UpgradeTag` 原地升级）**：源站返回 TLS 1.2 `ServerHello` 或 `HelloRetryRequest` 且双方支持 `UpgradeTag` 时，服务端在既有连接上返回含标签的合成 `ServerHello`，原地升级为 REALITY TLS 1.3。升级失败时客户端重拨 REALITY 并重发保留首部。
3. **路径 C（REALITY 回落与探测防护）**：合法认证连接走 Chrome 155 指纹的新建 REALITY 握手；未授权探测、SNI 不匹配或重放连接保留完整原始分片字节，透明回落至 `target` 或匹配的 `fallbacks`（可选 PROXY protocol v1/v2 与令牌桶限速 `rxcap`/`txcap`）。

## 核心机制

### 两阶段 Linux `splice(2)` 零拷贝

- **服务端**：命中无配额裸 TCP `DIRECT` 时，TLS 1.3 拼接支持双向 `splice(2)`；Vision 在下行直通帧刷出后切入下行 `splice(2)`。
- **客户端**：入站为真实内核 TCP 套接字（`tproxy`、TUN `auto-redirect`、`socks5`/`mixed`）且无配额、无 `dialer-proxy` 时，下行立即切入 `splice(2)`；上行先由 `guard::Tracker` 观察前几个 TLS 记录，判定 `Healthy` 后切入 `splice(2)` 直至连接结束。

### ML-DSA-65、版本校验与指纹边界

- `mldsa65-seed` / `mldsa65-verify`（OID `0.0` 扩展）、`ver-limit` 与 `client-ver`（默认 `26.3.27`）**仅作用于普通 REALITY 握手**。ECH 拼接与原地升级由 `splice-secret` 认证，不携带 REALITY 版本号。
- Chrome 155 指纹（GREASE、17 个随机排列扩展、ML-DSA 签名算法、`trust_anchors` `0xca34`、ALPS `0x44cd`、GREASE ECH `0xfe0d`、假 CCS）与 `X25519MLKEM768`（`0x11ec`）同样仅作用于回落新建的 REALITY `ClientHello`。

### XUDP 复用模型

- **`source`（默认）**：同入站、同用户、同源地址的 IP 目标与首个活跃域名目标共用一条带 8B `GlobalID` 的隧道；并发第二个域名目标时单独新开私有隧道避免回包归属冲突。
- **`multi-session`**：基于 16-bit `SessionID` 的多会话池，不同域名或源端口可复用同一底层隧道，关闭会话发 `End` 帧释放槽位。

### 熔断与退避缓存

客户端按主机和端口缓存非 TLS 1.3 目标 `10` 分钟，无响应目标从 `30s` 起倍增退避至 `10` 分钟；`30s` 内两次失败触发熔断（首次 `30s`，最长 `5` 分钟），每类状态上限 `4096` 项。

### 逐连接 eBPF TCP 拥塞控制

`dirtls-reality-vision`（省略时默认 `algorithm: bbr`）与 `reality-vision`（省略时保留系统默认）支持在 `transport.config.tcp-congestion` 中按单连接选择拥塞控制，不修改全局 `sysctl`：

- **BBRv3 四档（`cb_bbr*`）**：`conservative` / `standard` / `aggressive` / `insane`，按 `(scope, net_gen, peer IP)` 维护发送与接收历史峰值热启动；`prefer` 可在 `ebpf` 与内核 `bbr` 间互为回退。
- **固定速率 Brutal（`cb_brutal`）**：支持丢包补偿，可与内核 `tcp-brutal` 互为回退。
- **逐连接 `bbr-overrides`**：经 `CBCC_OPT` 扩展结构写入逐套接字 `BPF_MAP_TYPE_SK_STORAGE`（`cbcc_tune`）并在初始化时固化为快照，不修改共享档位表，也不受后续 `ctl.py set` 影响。

完整字段与 20 项覆盖参数见 [TcpCongestionObject](/docs/config/inbounds/#tcpcongestionobject) 与 `tools/tcp-cc/README.md`。

完整 YAML 配置参数见 [配置概览](/docs/config/overview/) 与 [inbounds](/docs/config/inbounds/) / [outbounds](/docs/config/outbounds/)。
