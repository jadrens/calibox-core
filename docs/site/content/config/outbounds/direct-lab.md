---
title: Direct Lab 出站
sidebar_label: Direct Lab
sidebar_position: 15.011
description: 直连，并改变最初几个数据包的形态以规避 DPI．
tag: outbounds
---

# Direct Lab 出站

```yaml typical
outbounds:
  - name: LAB
    type: direct-lab
    tls-record-clienthello-split:       # 把 ClientHello 拆成多个 TLS 记录
      enable: true

route:
  - DOMAIN-SUFFIX,blocked.example,LAB   # 这些域名使用该出站
  - MATCH,DIRECT
```

```yaml full
outbounds:
  - name: LAB                                   # 名称，不能重复．必填
    type: direct-lab                            # 必填
    <!-- quote: yaml-bind -->
    # enable-tfo: false                         # TCP Fast Open，不能与 syn-bait 同用．默认：false
    <!-- quote: yaml-happy-eyeballs -->
    tls-record-clienthello-split:               # 多个 TLS 记录
      enable: true                              # 默认：false
      # position: sni-mid                       # 位置或位置列表．默认：sni-mid
      # heterogeneous-version: false            # 各记录头使用不同版本号．默认：false
      # split-write: true                       # 逐个发送记录．默认：true
      # write-delay-ms: 0                       # 记录之间的间隔，0-500．默认：0
    # tcp-split:                                # 多个 TCP 段．true | false | 对象．默认：false
    #   enable: true                            # 默认：true
    #   position: sni-mid                       # 位置或位置列表．默认：sni-mid
    #   write-delay-ms: 0                       # 各段之间的间隔，0-500．默认：0
    # tcp-oob:                                  # 一个紧急字节．true | false | 对象．默认：false
    #   enable: true                            # 默认：true
    #   position: 1                             # 一个位置．默认：1
    #   byte: 97                                # 字节的值，0-255．默认：97
    # http-host-evasion:                        # 改写明文 HTTP 请求．默认：无
    #   enable: true                            # 默认：true
    #   mode: host-tab                          # 见下表．必填
    #   decoy-host: example.com                 # 用于 absolute-uri-decoy．默认：example.com
    # http-crlf-prefix: false                   # HTTP 请求前的空行．默认：false
    # quic-crypto-split:                        # 不能与 quic-crypto-bogus-frame 同用
    #   enable: false                           # 默认：false
    #   position: sni-mid                       # 位置或位置列表．默认：sni-mid
    #   leading-padding: 0                      # 字节，0-512．默认：0
    # quic-crypto-bogus-frame:                  # true | false | 对象．默认：false
    #   enable: true                            # 默认：true
    #   offset: 4096                            # 1-65535．默认：4096
    #   length: 32                              # 1-256．默认：32
    #   padding: 16                             # 0-256．默认：16
    # prefer-quic:                              # 让客户端使用 HTTP/3．true | false | 对象．默认：false
    #   enable: true                            # 默认：true
    #   tcp-delay-ms: 200                       # QUIC 领先的毫秒数，0-2000．默认：200
    # syn-bait:                                 # Linux 与 Windows，需要特权．true | false | 对象．默认：false
    #   enable: true                            # 默认：true
    #   payload: tls                            # tls | random | hex:<十六进制>．默认：tls
    #   length: 32                              # 用于 tls 和 random，1-64．默认：32
    #   fail-open: false                        # 无法使用时照常连接．默认：false
    #   # ebpf-iface: eth0                      # 仅 Linux．默认：该连接使用的网卡
    #   # ebpf-object: ./syn_bait.o             # 仅 Linux．默认：内置文件

    # tcp-congestion:                       # 默认：系统设置
    #   <!-- quote: yaml-tcp-congestion -->

route:
  - DOMAIN-SUFFIX,blocked.example,LAB           # 这些域名使用该出站
  - MATCH,DIRECT                                # 其余连接
```

实验性的直连出站，用于通过检查最初几个数据包（DPI）来封锁网站的网络．与 [`direct`](/docs/config/outbounds/direct/) 一样由本机直接连接目标，但会改变连接中第一条消息的发送方式．不经过代理服务器，因此目标 IP 本身被封锁时无效．

所有选项默认关闭，此时行为与 `direct` 相同．建议逐个开启：哪些有效取决于所在网络，并且[部分选项会使连接失败](#jian-rong-xing)．

只改变第一条消息：TLS ClientHello、首个明文 HTTP/1.x 请求的头部（最多 16 KiB）、其他 TCP 连接的首段数据，或 QUIC Initial 包．之后的数据原样转发．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `direct-lab`．

**`interface-name`**、**`bind-address`**、**`routing-mark`**、**`enable-tfo`**、**`happy-eyeballs`**、**`tcp-congestion`**

与 [`direct`](/docs/config/outbounds/direct/) 出站相同．`enable-tfo` 不能与 `syn-bait` 同时使用．不支持 `dialer-proxy`．

**`tls-record-clienthello-split`**: [`object`](#tls-record-clienthello-split)

将 TLS ClientHello 拆分为多个 TLS 记录．

**`tcp-split`**: `boolean` | [`object`](#tcp-split)

将第一条消息分为多个 TCP 段发送．默认为 `false`．

**`tcp-oob`**: `boolean` | [`object`](#tcp-oob)

在第一条消息中插入 1 字节 TCP 紧急数据．默认为 `false`．

**`http-host-evasion`**: [`object`](#http-host-evasion)

改写明文 HTTP 请求中的主机名．

**`http-crlf-prefix`**: `boolean`

是否在明文 HTTP 请求前发送一个空行．默认为 `false`．

**`syn-bait`**: `boolean` | [`object`](#syn-bait)

在 TCP SYN 包中附加数据．默认为 `false`．支持 Linux 和 Windows．

**`quic-crypto-split`**、**`quic-crypto-bogus-frame`**

修改 QUIC Initial 包，见 [QUIC](#quic)．

**`prefer-quic`**: `boolean` | [`object`](#prefer-quic)

让浏览器和应用在网站支持时使用 QUIC 而不是 TCP．默认为 `false`．

## 兼容性

TLS 和 QUIC 能发现消息被修改，因此这些选项只改变消息的拆分和发送方式，不改变其内容．HTTP 请求则会被实际改写．下表为使用 curl、OpenSSL 和 calibox 的 QUIC 服务端测试的结果．

| 选项 | 能否连接 |
| --- | --- |
| `tls-record-clienthello-split`、`tcp-split`、`tcp-oob` | 能，TLS 1.2 和 1.3 |
| `quic-crypto-split`、`quic-crypto-bogus-frame` | 能，包括 calibox 的 Hysteria 2 出站 |
| `http-host-evasion`、`http-crlf-prefix` | 取决于 Web 服务器 |

## 拆分位置

`position` 指定在消息的何处切开，可以是一个位置，也可以是最多 16 个位置的列表．`tcp-oob` 只接受一个．消息中不存在的位置会被忽略．

| 位置 | 切开处 | 适用于 |
| --- | --- | --- |
| `1`–`16383` | 从开头起的字节数 | 全部 |
| `mid` | 消息的中间 | 全部 |
| `random` | 随机位置，有主机名时在主机名内 | 全部 |
| `sni-start` | 主机名的开头 | TLS、QUIC、HTTP |
| `sni-mid` | 主机名的中间，没有主机名时为消息的中间 | TLS、QUIC、HTTP |
| `midsld` | 二级域名的中间，即 `www.example.com` 中的 `example` | TLS、QUIC、HTTP |
| `sni+N`、`sni-N` | 主机名开头之后或之前 `N` 字节 | TLS、QUIC、HTTP |
| `sub-header` | 握手消息的前 2 字节之后 | TLS、QUIC |
| `extensions` | TLS 扩展的长度字段之前 | TLS、QUIC |
| `extensions-len` | 该长度字段的 2 个字节之间 | TLS、QUIC |
| `extensions+N`、`extensions-N` | `extensions` 之后或之前 `N` 字节 | TLS、QUIC |

主机名在 TLS 和 QUIC 中为 SNI，在 HTTP 中为 `Host` 头．`host-start` 和 `host-mid` 与 `sni-start` 和 `sni-mid` 含义相同．

## `tls-record-clienthello-split`

```yaml
tls-record-clienthello-split:
  enable: true
  position: sni-mid
  heterogeneous-version: false
  split-write: true
  write-delay-ms: 0
```

将 ClientHello 拆分为多个 TLS 记录．每个记录都有效，由服务器重新拼接．

**`enable`**: `boolean`

默认为 `false`．与其他选项不同，即使填写了其他字段，也必须设为 `true` 才会启用．

**`position`**: `integer` | `string` | `list`

[拆分位置](#chai-fen-wei-zhi)．默认为 `sni-mid`．数字从握手消息的开头算起，不含 5 字节的记录头．

**`heterogeneous-version`**: `boolean`

是否在第一个记录头中写 TLS 1.2，在其余记录头中写 TLS 1.0．默认为 `false`．服务器会忽略该版本号．

**`split-write`**: `boolean`

是否逐个发送记录，而不是一次全部发送．默认为 `true`．

**`write-delay-ms`**: `integer`

两个记录之间的间隔，单位为毫秒．默认为 `0`，取值范围为 `0–500`．仅在启用 `split-write` 时有效．

## `tcp-split`

```yaml
tcp-split:
  enable: true
  position: sni-mid
  write-delay-ms: 0
```

启用 `TCP_NODELAY` 并将第一条消息分多次发送，通常每部分成为一个独立的 TCP 段．在 `tls-record-clienthello-split` 之后执行，两者可以同时使用．

**`enable`**: `boolean`

填写对象时默认为 `true`．

**`position`**: `integer` | `string` | `list`

[拆分位置](#chai-fen-wei-zhi)．默认为 `sni-mid`．数字从发送的第一个字节算起．

**`write-delay-ms`**: `integer`

两部分之间的间隔，单位为毫秒．默认为 `0`，取值范围为 `0–500`．

## `tcp-oob`

```yaml
tcp-oob:
  enable: true
  position: 1
  byte: 97
```

在第一条消息中额外发送 1 字节 TCP 紧急数据（`MSG_OOB`）．服务器通常不会把紧急数据计入数据流，而 DPI 可能会把它当作消息的一部分．Windows 不支持，会跳过．

**`enable`**: `boolean`

填写对象时默认为 `true`．

**`position`**: `integer` | `string`

该字节的[插入位置](#chai-fen-wei-zhi)．默认为 `1`．

**`byte`**: `integer`

该字节的值．默认为 `97`，即字母 `a`．取值范围为 `0–255`．

## `http-host-evasion`

```yaml
http-host-evasion:
  enable: true
  mode: host-tab
  decoy-host: example.com
```

改写连接中首个明文 HTTP/1.x 请求．不影响 HTTPS．

**`enable`**: `boolean`

填写对象时默认为 `true`．

**`mode`**: `string`

启用时必填．对于 `GET /p HTTP/1.1` 和 `Host: site.example`，服务器收到的内容为：

| `mode` | 请求行 | `Host` 头 |
| --- | --- | --- |
| `absolute-uri-decoy` | `GET http://site.example/p HTTP/1.1` | `Host: example.com` |
| `absolute-uri-empty` | `GET http://site.example/p HTTP/1.1` | `Host:` |
| `http10-absolute` | `GET http://site.example/p HTTP/1.0` | 无 |
| `host-tab` | 不变 | 名称两侧用制表符代替空格 |
| `lf-only` | 不变 | 不变，但头部各行以 LF 而不是 CRLF 结尾 |

**`decoy-host`**: `string`

`absolute-uri-decoy` 模式下 `Host` 头中的名称．默认为 `example.com`．

## `syn-bait`

```yaml
syn-bait:
  enable: true
  payload: tls
  length: 32
  fail-open: false
  # ebpf-iface: eth0
  # ebpf-object: ./syn_bait.o
```

在 TCP SYN 包中附加数据．服务器通常会忽略 SYN 包中的数据，而 DPI 可能会把它当作连接的开头．不能与 `enable-tfo` 同时使用．

- Linux：通过 eBPF 程序实现，需要 `CAP_BPF` 和 `CAP_NET_ADMIN`．程序在首次需要时加载，退出时移除．适用于以太网和 Wi-Fi 网卡，对 TUN、PPP 等没有以太网头的网卡无效．
- Windows：通过 [WinDivert](/docs/protocols/adtp/#windows-qu-dong) 实现，需要管理员权限，以及 `calibox-core.exe` 同目录下的 `WinDivert.dll` 和 `WinDivert64.sys`．只在建立连接时截取这一条连接的出站 SYN 包，握手完成、失败、超时或取消后立即关闭，不影响其他流量．

**`enable`**: `boolean`

填写对象时默认为 `true`．

**`payload`**: `string`

附加的数据．`tls` 形似 ClientHello 的开头，`random` 为随机数据，`hex:<十六进制>` 为自定义数据，长度为 1 到 64 字节．默认为 `tls`．

**`length`**: `integer`

`tls` 和 `random` 的字节数．默认为 `32`，取值范围为 `1–64`．

**`fail-open`**: `boolean`

无法使用时，是否不附加数据继续连接．默认为 `false`，即连接失败．

**`ebpf-iface`**: `string`

仅用于 Linux．挂载程序的网卡，省略时为该连接使用的网卡．

**`ebpf-object`**: `string`

仅用于 Linux．其他 eBPF 目标文件的路径，省略时使用内置文件．

## QUIC

```yaml
quic-crypto-split:
  enable: true
  position: sni-mid
  leading-padding: 0
quic-crypto-bogus-frame: false
```

这些选项修改承载 ClientHello 的 QUIC v1 和 v2 Initial 包，不改变其他 UDP 流量．填写对象而省略 `enable` 时视为启用，`quic-crypto-split` 除外．

使用后量子密钥交换的客户端，其 ClientHello 无法放入一个包．只有第一个包包含从 ClientHello 开头到主机名的全部内容时，拆分位置才会落在主机名内．

**`quic-crypto-split`**: `object`

在包内将 ClientHello 拆分为多个 CRYPTO 帧．`position` 为[拆分位置](#chai-fen-wei-zhi)，默认为 `sni-mid`．`leading-padding` 为其前方的填充字节数，默认为 `0`，最大为 `512`．必须设置 `enable: true`，不能与 `quic-crypto-bogus-frame` 同时使用．

**`quic-crypto-bogus-frame`**: `boolean` | `object`

添加一个内容为零的 CRYPTO 帧，位置远在 ClientHello 之后．`offset` 为其在流中的位置，默认为 `4096`，取值范围为 `1–65535`．`length` 为其长度，默认为 `32`，取值范围为 `1–256`．`padding` 为其后的填充字节数，默认为 `16`，最大为 `256`．

## `prefer-quic`

```yaml
prefer-quic:
  enable: true
  tcp-delay-ms: 200
```

使用 TCP 还是 QUIC 由客户端决定．此选项通过 DNS 的 HTTPS 记录，在连接之前告诉客户端网站支持 HTTP/3：

1. 客户端查询某个域名的 HTTPS 记录，且规则将该域名交给此出站．
2. calibox 经由此出站及其 QUIC 选项，尝试与网站完成 HTTP/3 握手．
3. 握手成功时，应答中包含 `h3`．网站自己有 HTTPS 记录时，使用网站的记录．
4. 到该网站 443 端口的 TCP 连接推迟开始，使 QUIC 先就绪．QUIC 失败时，客户端使用 TCP．

结果使用 10 分钟，之后在后台重新检查．失败的结果使用 2 分钟．首次查询新网站时，应答通常早于检查结果，因此第一个连接仍可能使用 TCP．

以下情况不起作用：

- 程序不查询 HTTPS 记录，或不支持 HTTP/3．Chrome 两者都支持．
- 客户端不使用 calibox 的 DNS，例如浏览器启用了安全 DNS．
- 域名的出站还取决于进程或地址等其他条件．此处会跳过这类规则．
- 由 [`mitm`](/docs/config/mitm/) 解密的主机，因为它无法读取 QUIC．
- 出站仅用作 `dialer-proxy`．

拒绝 UDP 443 端口的规则仍然有效，需要为这些域名移除．否则客户端会先尝试 QUIC，最多多花几秒才改用 TCP．

**`tcp-delay-ms`**: `integer`

TCP 连接推迟的毫秒数，取值范围为 `0–2000`．默认为 `200`．仅作用于最近 5 分钟内告诉过客户端的网站，但对连接这些网站的所有程序生效．

## 与代理服务器配合

其他出站可以通过 `dialer-proxy` 经由 `direct-lab` 出站连接．此时这些选项作用于到代理服务器的连接，例如其 TLS 握手：

```yaml
outbounds:
  - name: LAB
    type: direct-lab
    tls-record-clienthello-split: { enable: true }
  - name: proxy
    type: https
    server: proxy.example.org
    port: 443
    dialer-proxy: LAB
```

如需改变 DNS 查询的形态，见 [`lab://`](/docs/config/dns/#lab)．
