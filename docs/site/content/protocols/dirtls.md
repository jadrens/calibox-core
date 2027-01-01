---
title: REALITY / Vision / DirTLS
sidebar_position: 1.5
section: wrapper
---

# REALITY / Vision / DirTLS

- **REALITY** 借用其他网站的握手过程，把连接伪装成在访问那个网站．
- **Vision** 是 REALITY 的附加改进，用来隐藏 TLS in TLS 指纹，并减少重复加密以提高性能．
- **DirTLS** 在中途替换应用发出的 TLS 1.3 `ClientHello`，把真实信息隐藏在 ECH 中，伪装成 GREASE．它旨在彻底消除 TLS in TLS 特征，并降低握手延迟和加密开销．

这三者逐层叠加，共同组成 [VLESS](/docs/protocols/vless/) 的 `reality` 传输．后一项依赖前一项，DirTLS 不能单独使用．

![REALITY、Vision 和 DirTLS 的区别](/diagrams/reality-vision-dirtls.svg)

| | 依赖 | TLS in TLS 特征 | 数据加密次数 | 与 Xray 互通 |
| --- | --- | --- | --- | --- |
| REALITY | 无 | 有 | 两次 | 是 |
| Vision | REALITY | 用填充隐藏 | 目标使用 TLS 1.3 时为一次 | 是 |
| DirTLS | REALITY 和 Vision | 没有 | 一次 | 否，两端都要使用 Calibox |

DirTLS 一行指目标使用 TLS 1.3 的情况．其他目标改用 REALITY 和 Vision，见[三条握手路径](#san-tiao-wo-shou-lu-jing)．

## 启用 DirTLS

DirTLS 没有单独的 `type`，它是 VLESS 的 `reality` 传输中的一个开关，写在 `transport.config.ext.dirtls`．两端都要使用 Calibox，并且都要打开．

**已经在用 REALITY + Vision**：在服务端和客户端的 `config` 中各加上同样的 `ext`，其他内容不变：

```yaml
transport:
  type: reality
  config:
    # 原有的 REALITY 参数
    flow: xtls-rprx-vision
    ext:
      dirtls:
        enable: true
        secret: '<DirTLS 密钥>'
```

先改服务端，再改客户端．服务端打开后，没有打开 DirTLS 的客户端仍能以普通 REALITY 连接．

**从头配置**：先生成密钥．私钥只填在服务端，其余各项两端都要用到：

```sh
openssl genpkey -algorithm X25519 -out reality.pem
openssl pkey -in reality.pem -outform DER | tail -c 32 | basenc --base64url | tr -d =          # 私钥
openssl pkey -in reality.pem -pubout -outform DER | tail -c 32 | basenc --base64url | tr -d =  # 公钥
openssl rand -hex 4    # short-id
openssl rand -hex 16   # DirTLS 密钥
uuidgen                # UUID
```

服务端．`server-name` 和 `target` 填同一个支持 TLS 1.3 的真实网站：

```yaml
inbounds:
  - name: vless-in
    type: vless
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID>'
    transport:
      type: reality
      config:
        server-name: www.example.com
        target: 'www.example.com:443'
        private-key: '<私钥>'
        short-ids: ['<short-id>']
        flow: xtls-rprx-vision
        ext:
          dirtls:
            enable: true
            secret: '<DirTLS 密钥>'

route:
  - DST-GEOIP,LAN,REJECT
  - MATCH,DIRECT
```

客户端．`server-name`、`short-id`、UUID 和 DirTLS 密钥与服务端相同：

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:17897'

outbounds:
  - name: my-server
    type: vless
    server: '<服务器地址>'
    port: 443
    uuid: '<UUID>'
    transport:
      type: reality
      config:
        server-name: www.example.com
        public-key: '<公钥>'
        short-id: '<short-id>'
        flow: xtls-rprx-vision
        ext:
          dirtls:
            enable: true
            secret: '<DirTLS 密钥>'

route:
  - DST-GEOIP,LAN,DIRECT
  - MATCH,my-server
```

### 确认已经生效

> 注意：网页能打开不代表 DirTLS 已经生效．它不可用时会退回普通的 REALITY 和 Vision，连接照常工作．

在客户端把 [`config.log-level`](/docs/config/config/) 设为 `debug`，访问一个 HTTPS 网站，再查看日志：

| 客户端日志 | 含义 |
| --- | --- |
| `dirtls client splice negotiated` 或 `dirtls splice negotiated` | DirTLS 已经生效 |
| `dirtls upgraded in place to REALITY` | 目标不支持 TLS 1.3，已在同一条连接上改用 REALITY |
| `dirtls REALITY fallback negotiated` | 这条连接使用了普通 REALITY |

个别连接使用 REALITY 是正常的，例如目标不支持 TLS 1.3，或[补包策略](#bu-bao-ce-lve-mo-ni-chrome-de-grease)选择了 REALITY．如果始终没有第一种日志，按下表检查：

| 现象 | 原因 |
| --- | --- |
| 启动时报错 `requires a Vision flow` | 缺少 `flow: xtls-rprx-vision` |
| 启动时报错 `needs a secret` | 打开了 DirTLS，但没有填写 `secret` |
| 第一次访问 HTTPS 网站失败，之后正常，但一直使用 REALITY | 两端的 `secret` 不同，或服务端没有打开 DirTLS |
| 完全正常，但一直使用 REALITY | 客户端没有打开 DirTLS |

全部参数见 [VLESS 入站](/docs/config/inbounds/vless/#transport-config-ext)和 [VLESS 出站](/docs/config/outbounds/vless/#transport-config-ext)．

## REALITY

REALITY（`calibox-reality`）不需要自己的域名和证书．服务端指定一个支持 TLS 1.3 的真实网站作为 `target`，客户端用该网站的域名发起握手：

1. 客户端用服务端的 X25519 公钥算出认证密钥，把加密后的客户端版本、时间戳和 `short-id` 放进 `ClientHello` 的会话 ID．
2. 认证通过时，服务端向 `target` 取得一次真实的握手，再按相同的记录结构应答客户端．结构会缓存 5 分钟．临时证书用认证密钥签名，客户端据此确认对方是真正的服务端．
3. 认证失败时，服务端把连接原样转发给 `target` 或匹配的 `fallbacks`．探测者看到的是真实的网站和证书．

### 抗量子、版本校验与指纹

- `mldsa65-seed` / `mldsa65-verify`（OID `0.0` 扩展）、`ver-limit` 与 `client-ver`（默认为 `26.3.27`）仅作用于普通 REALITY 握手．ECH 拼接与原地升级由 `dirtls.secret` 认证，不携带 REALITY 版本号．
- Chrome 155 指纹与 `X25519MLKEM768`（`0x11ec`）同样仅作用于普通 REALITY 握手的 `ClientHello`．该指纹包括 GREASE、17 个随机排列的扩展、ML-DSA 签名算法、`trust_anchors` `0xca34`、ALPS `0x44cd`、GREASE ECH `0xfe0d` 和假 CCS．

## Vision

通过 TLS 类的传输访问 HTTPS 网站时，数据会被加密两次，内层 TLS 握手的包长也有明显特征．Vision（`flow: xtls-rprx-vision`）填充最初的数据包以隐藏包长，之后直接转发内层已经加密的数据，不再重复加密．

| 命令 | 含义 |
| --- | --- |
| `0` | 填充，后面还有填充的数据 |
| `1` | 结束填充，外层继续加密 |
| `2` | 结束填充，切换到直通 |

只有内层为 TLS 1.3、密码套件不是 CCM_8，并且处于密文记录边界时，才切换到直通．

## DirTLS

DirTLS（`calibox-dirtls`）的配置方法见[启用 DirTLS](#qi-yong-dirtls)．它消除了 TLS 1.3 的双层加密和多余的 TCP 往返．为什么这样设计，见 [DirTLS 的设计与伪装思路](/docs/protocols/dirtls-design/)．

### 三条握手路径

![DirTLS REALITY UpgradeTag 三路径握手](/diagrams/dirtls-handshake.svg)

目标为明文端口（21/22/23/25/80/110/143/587/3306/5432/6379/11211/27017）或已识别的服务端先发目标时，客户端直接使用 REALITY / Vision．其余连接最多等待 `350 ms` 以收集应用的 `ClientHello`，然后按以下三条路径处理：

1. 路径 A：拼接原有的 TLS 1.3 连接．源站返回 TLS 1.3 `ServerHello` 时，服务端直接透传并复用已有的双向 TCP 连接，不连接 REALITY `target`．
2. 路径 B：通过 `UpgradeTag` 原地升级．源站返回 TLS 1.2 `ServerHello` 或 `HelloRetryRequest`，且双方都支持 `UpgradeTag` 时，服务端在既有连接上返回含标签的合成 `ServerHello`，将连接升级为 REALITY TLS 1.3．升级失败时，客户端重新连接 REALITY，并重发保留的首部．源站返回 alert、未应答就关闭、无法连接，或 7 秒内没有应答时，服务端同样原地升级，客户端在同一条连接上收到源站的应答或正常的连接结束，不会重拨．客户端提前关闭连接时，服务端停止连接源站，也不再发送数据．
3. 路径 C：回落到 REALITY．通过认证的连接使用 Chrome 155 指纹新建 REALITY 握手．未授权的探测、SNI 不匹配的连接和重放连接会保留完整的原始分片字节，透明回落至 `target` 或匹配的 `fallbacks`．回落可选用 PROXY protocol v1/v2，以及令牌桶限速 `rxcap`/`txcap`．

### ClientHello 中的隐藏块

客户端把 SNI 换成伪装域名，并在 ECH 载荷的开头加入 32 字节的加密块，后面是应用原来的载荷．应用不带 ECH 时，加密块为 64 字节，并附带临时公钥．没有密钥的人只能看到与 GREASE ECH 相同的随机数据．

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
- 应用不带 ECH 时，64 字节块附带临时 X25519 公钥并与服务端静态私钥协商会话密钥，隐藏块与原地升级均验证服务端静态密钥．
- 应用带 ECH 时，32 字节块中没有放临时公钥的空间，隐藏块与原地升级握手的认证密钥只由 `dirtls.secret` 和用户 `uuid` 派生，不使用服务端静态私钥．多人共用同一服务端时应为每人配置独立的 `uuid`；若该组密钥日后泄露，以前录下的握手可被解出隐藏块里的目标域名，但不包括源站 TLS 保护的内容．
- 原地升级时，客户端在第一个应用记录中发送临时 X25519 公钥，与服务端的临时密钥交换并更换应用层密钥后才传输数据．

### 补包策略：模拟 Chrome 的 GREASE

Chrome 访问不支持 ECH 的网站时，也会发送一段随机数据充当 ECH，称为 GREASE．因此 ECH 扩展本身并不可疑，但它的长度有固定规律：载荷只会是 `144`、`176`、`208` 或 `240` 字节，各占四分之一．

加入隐藏块会让载荷变长．如果出现 Chrome 不会使用的长度，或某种长度明显偏多，就可能被识别．因此补包后的长度和比例都要与正常的 Chrome 相同：

![ECH 载荷长度的变化](/diagrams/dirtls-grease.svg)

| 应用发出的 ECH 载荷 | 线路上的长度 | 传输方式 |
| --- | --- | --- |
| `144`、`176`、`208` | 增加 `32`，变为 `176`、`208`、`240` | DirTLS |
| `240` | `144` | REALITY，因为再增加就会超过 Chrome 的最大长度 |
| 没有 ECH | 从四种长度中随机选择，隐藏块之后用随机数据补足 | DirTLS |
| 其他长度，或应用不是 Chrome（例如 Firefox） | 从四种长度中随机选择 | REALITY，外观与 Chrome 相同 |

- 发出的长度只取决于应用原来的长度．前三种长度下，如果域名太长，隐藏块放不下，会改用 REALITY，但仍使用增加 `32` 后的长度，以免某种长度偏多．
- 改用 REALITY 的连接多一次往返，仍由 Vision 隐藏 TLS in TLS 特征．Chrome 的连接中约有四分之一属于这种情况．
- 以上为默认行为，可以用 [`max-ech` 和 `ech-overflow`](/docs/config/outbounds/vless/#transport-config-ext) 调整．设为 `ech-overflow: ignore` 时，长度超出或不是 Chrome 的长度也使用 DirTLS，但可能发出 `272` 字节等 Chrome 不会使用的长度，更容易被识别．设为 `side-channel` 时，`240` 字节也使用 DirTLS，见下节．

### 专用连接：side-channel

`ech-overflow: side-channel` 让载荷为 `240` 字节的连接也能拼接．线路上仍为 `144` 字节，四种长度的比例不变：

| 位置 | 内容 |
| --- | --- |
| 主连接的 ECH 载荷 | `32` 字节隐藏块，和应用载荷的前 `112` 字节 |
| 专用连接 | 隐藏块的前 `16` 字节作为编号，和应用载荷的后 `128` 字节，再加随机长度的填充 |

- 客户端先在专用连接上发送，再发出 `ClientHello`．服务端解开隐藏块后立即连接源站，同时等待剩余部分，拼齐后才把 `ClientHello` 发给源站．哪一部分先到都可以．
- 服务端最多等待 `1` 秒．没有等到时，在原连接上[原地升级](#san-tiao-wo-shou-lu-jing)为 REALITY，由客户端重发完整的 `ClientHello`，不重新连接．
- 只有通过隐藏块认证的连接才会等待，探测者的连接仍立即转到 `target`．
- 专用连接是普通的 REALITY 连接，用同一用户认证．节点有连接时在后台建立，不会让当前连接等待．服务端收到剩余部分并找到对应的 `ClientHello` 后才会应答；`10` 秒内没有应答时，客户端关闭专用连接，并从 `30` 秒起退避，最长 `10` 分钟．
- 应答明显比平时晚，说明途中丢过包．之后每份数据发送两份冗余包，再丢包时增加到四份，每份走各自的专用连接，任意一份先到即可．线路稳定后逐步减回一份．同一条 TCP 连接中的副本都要等丢失的包重传，所以需要多条连接．
- 主连接和专用连接必须到达同一个服务端进程．前面有多台服务器的负载均衡时不要使用．
- 代价是多一条长时间保持的连接，并且它与新连接几乎同时发送数据，观察者有可能把两者关联起来．

### 熔断与退避缓存

客户端按主机和端口缓存目标状态，每类状态最多保存 `4096` 项．

- 非 TLS 1.3 目标缓存 `10` 分钟．
- 无响应的目标从 `30s` 起倍增退避，最长 `10` 分钟．
- `30s` 内两次失败会触发熔断，首次持续 `30s`，最长 `5` 分钟．

完整 YAML 参数见 [配置概览](/docs/config/overview/) 与 [inbounds](/docs/config/inbounds/) / [outbounds](/docs/config/outbounds/)．
