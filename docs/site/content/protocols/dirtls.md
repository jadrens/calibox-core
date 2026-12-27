---
title: VLESS / DirTLS
sidebar_position: 2
---

# VLESS / DirTLS

## 协议定义

VLESS 是无状态的代理帧协议．DirTLS（`calibox-dirtls`、`calibox-reality`）位于其下层，负责传输与安全．

DirTLS 与标准 Xray-core 的 REALITY、Vision、XHTTP、PQ 加密和 XUDP 互通．设置 `transport.config.ext.dirtls.enable: true` 后，DirTLS 在此之上消除了 TLS 1.3 的双层加密和多余的 TCP 往返，并在 Linux 上分两阶段切换到 `splice(2)` 零拷贝．

## 报文与封装结构

![VLESS DirTLS 协议栈与安全边界](/diagrams/dirtls-layers.svg)

协议栈自上而下分为五层：

- L5 业务流：TCP 字节流或 XUDP．XUDP 的 `source` 模式使用 8B `GlobalID`，`multi-session` 模式使用 16-bit `SessionID` 复用多条关联．
- L4 VLESS v0：由 16B UUID、Protobuf `addons`、目标地址和端口组成．`addons` 解码字段 1 `Flow` 与字段 2 `Seed`，跳过合法的未知字段．
- L3 后量子内层加密，可选：格式为 `mlkem768x25519plus.<native|xorpub|random>`，支持 X25519 与 FIPS 203 ML-KEM-768 级联密钥．启用后不再使用 DirTLS 原始拼接和内核 `splice(2)`．
- L2 Vision 流控：仅用于 REALITY 传输，包含命令 `0`（Padding）、`1`（End）与 `2`（`CommandPaddingDirect`）．仅当内层为 TLS 1.3、密码套件不是 CCM_8 且处于密文记录边界时，才切换到直通．
- L1 传输层：由 `transport.type` 指定，支持 `reality`、`tls`、`ws`、`wss`、`xhttp`、`adtp-*` 与 `tcp`．

## 握手与连接生命周期

![DirTLS REALITY UpgradeTag 三路径握手](/diagrams/dirtls-handshake.svg)

目标为明文端口（21/22/23/25/80/110/143/587/3306/5432/6379/11211/27017）或已识别的服务端先发目标时，客户端直接使用 REALITY / Vision．其余连接最多等待 `350 ms` 以收集应用的 `ClientHello`，然后按以下三条路径处理：

1. 路径 A：拼接原有的 TLS 1.3 连接．源站返回 TLS 1.3 `ServerHello` 时，服务端直接透传并复用已有的双向 TCP 连接，不连接 REALITY `target`．
2. 路径 B：通过 `UpgradeTag` 原地升级．源站返回 TLS 1.2 `ServerHello` 或 `HelloRetryRequest`，且双方都支持 `UpgradeTag` 时，服务端在既有连接上返回含标签的合成 `ServerHello`，将连接升级为 REALITY TLS 1.3．升级失败时，客户端重新连接 REALITY，并重发保留的首部．源站返回 alert、未应答就关闭、无法连接，或 7 秒内没有应答时，服务端同样原地升级，客户端在同一条连接上收到源站的应答或正常的连接结束，不会重拨．客户端提前关闭连接时，服务端停止连接源站，也不再发送数据．
3. 路径 C：回落到 REALITY．通过认证的连接使用 Chrome 155 指纹新建 REALITY 握手．未授权的探测、SNI 不匹配的连接和重放连接会保留完整的原始分片字节，透明回落至 `target` 或匹配的 `fallbacks`．回落可选用 PROXY protocol v1/v2，以及令牌桶限速 `rxcap`/`txcap`．

## 核心机制

### ClientHello 中的隐藏块

客户端把 SNI 换成伪装域名，并在 ECH 载荷的开头加入 32 字节的加密块，后面是应用原来的载荷．没有密钥的人只能看到与 GREASE ECH 相同的随机数据．

| 字段 | 字节 |
| --- | --- |
| 版本、是否带端口、目标类型 | 1 |
| 用户 | 2 |
| 时间戳 | 4 |
| 端口，不是 `443` 时才有 | 0 或 2 |
| IP 地址 | 0、4 或 16 |
| 域名，按字符频率压缩，其余补 0 | 剩余部分 |

- 加密分两层，都是以 HMAC-SHA512 为轮函数的四轮 Feistel．外层密钥来自 `dirtls.secret`，内层密钥来自用户．改动 ClientHello 的任何一位都会让整个块变成乱码，连接随后转到 `target`．
- 时间最多相差 `60` 秒．服务端记住用过的块，拒绝重放．
- Chrome 的 ECH 载荷是 `144`、`176`、`208` 或 `240` 字节，各占四分之一．前三种加上 `32` 字节后变成后三种，`240` 则改用载荷为 `144` 字节的 REALITY，因此分布不变．应用不带 ECH 时，从四种长度中随机选择．由 [`max-ech` 和 `ech-overflow`](/docs/config/outbounds/vless/#transport-config-ext) 控制．
- 应用带 ECH 时，块中没有放临时公钥的空间，密钥只取决于 `secret` 和用户．客户端配置泄露后，以前录下的流量能被解出访问过哪些域名，但不包括源站 TLS 保护的内容．
- 原地升级时，客户端在第一个应用记录中发送 X25519 公钥，双方更换密钥后才传输数据．

### 两阶段 Linux `splice(2)` 零拷贝

服务端在无配额的裸 TCP `DIRECT` 上使用 `splice(2)`．TLS 1.3 拼接支持双向 `splice(2)`；Vision 在下行直通帧刷出后，仅将下行切换到 `splice(2)`．

客户端要求入站为真实的内核 TCP 套接字（`tproxy`、TUN `auto-redirect`、`socks5`/`mixed`），且无配额、无 `dialer-proxy`．满足条件时，下行立即切换到 `splice(2)`．上行先由 `guard::Tracker` 观察前几个 TLS 记录，判定为 `Healthy` 后再切换，直至连接结束．

### ML-DSA-65、版本校验与指纹边界

- `mldsa65-seed` / `mldsa65-verify`（OID `0.0` 扩展）、`ver-limit` 与 `client-ver`（默认为 `26.3.27`）仅作用于普通 REALITY 握手．ECH 拼接与原地升级由 `dirtls.secret` 认证，不携带 REALITY 版本号．
- Chrome 155 指纹与 `X25519MLKEM768`（`0x11ec`）同样仅作用于回落时新建的 REALITY `ClientHello`．该指纹包括 GREASE、17 个随机排列的扩展、ML-DSA 签名算法、`trust_anchors` `0xca34`、ALPS `0x44cd`、GREASE ECH `0xfe0d` 和假 CCS．

### XUDP 复用模型

- `source` 为默认模式．入站、用户和源地址都相同的 IP 目标与首个活跃域名目标共用一条带 8B `GlobalID` 的隧道．并发出现第二个域名目标时，为其单独新建隧道，避免回包归属冲突．
- `multi-session` 是基于 16-bit `SessionID` 的多会话池，不同域名或源端口可以复用同一条底层隧道．关闭会话时发送 `End` 帧以释放槽位．

### 熔断与退避缓存

客户端按主机和端口缓存目标状态，每类状态最多保存 `4096` 项．

- 非 TLS 1.3 目标缓存 `10` 分钟．
- 无响应的目标从 `30s` 起倍增退避，最长 `10` 分钟．
- `30s` 内两次失败会触发熔断，首次持续 `30s`，最长 `5` 分钟．

### 逐连接 eBPF TCP 拥塞控制

`reality` 可以在 `transport.config.tcp-congestion` 中为每条连接选择拥塞控制，不修改全局 `sysctl`．省略该字段时，启用 DirTLS 的传输使用 `algorithm: bbr`，否则保留系统默认值．

- BBRv3（`cb_bbr*`）有四档：`conservative`、`standard`、`aggressive` 和 `insane`．热启动使用按节点名、网络和对端 IP 记录的发送与接收历史峰值．`prefer` 指定优先使用 `ebpf` 还是内核 `bbr`，两者互为回退．
- 固定速率 Brutal（`cb_brutal`）支持丢包补偿，可与内核 `tcp-brutal` 互为回退．
- `bbr-overrides` 逐连接覆盖参数．参数经 `CBCC_OPT` 扩展结构写入每个套接字的 `BPF_MAP_TYPE_SK_STORAGE`（`cbcc_tune`），并在初始化时固化为快照．覆盖不会修改共享档位表，也不受后续 `ctl.py set` 影响．

完整字段与 23 项覆盖参数见 [`tcp-congestion`](/docs/config/inbounds/vless/#transport-config-tcp-congestion) 与 `tools/kernel/ebpf/tcp-cc/README.md`．

完整 YAML 参数见 [配置概览](/docs/config/overview/) 与 [inbounds](/docs/config/inbounds/) / [outbounds](/docs/config/outbounds/)．
