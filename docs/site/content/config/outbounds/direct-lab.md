---
title: Direct Lab 出站
sidebar_label: Direct Lab
sidebar_position: 15.011
description: 直连，并改变最初几个数据包的形态以规避 DPI．
tag: outbounds
---

# Direct Lab 出站

```yaml
outbounds:
  - name: LAB
    type: direct-lab
    tls-record-clienthello-split:
      enable: true
      position: [sub-header, sni-mid]
      heterogeneous-version: false
      split-write: true
      write-delay-ms: 0
    tcp-split:
      position: sni-mid
      write-delay-ms: 0
    # tcp-oob:
    #   position: 1
    #   byte: 97
    # http-host-evasion:
    #   mode: host-tab
    #   decoy-host: example.com
    # http-crlf-prefix: false
    # quic-crypto-split:
    #   enable: true
    #   position: sni-mid
    #   leading-padding: 0
    # quic-crypto-bogus-frame:  # 不能与 quic-crypto-split 同时使用
    #   offset: 4096
    #   length: 32
    #   padding: 16
    # syn-bait:                 # 仅 Linux，需要特权
    #   payload: tls
    #   length: 32
    #   fail-open: false

route:
  - DOMAIN-SUFFIX,blocked.example,LAB
  - MATCH,DIRECT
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

**`tls-server-name`**: [`object`](#tls-server-name)

修改 TLS ClientHello 中的服务器名．会[破坏 TLS](#jian-rong-xing)．

**`http-host-evasion`**: [`object`](#http-host-evasion)

改写明文 HTTP 请求中的主机名．

**`http-crlf-prefix`**: `boolean`

是否在明文 HTTP 请求前发送一个空行．默认为 `false`．

**`syn-bait`**: `boolean` | [`object`](#syn-bait)

在 TCP SYN 包中附加数据．默认为 `false`．仅支持 Linux．

**`quic-crypto-split`**、**`quic-crypto-bogus-frame`**、**`quic-reserved-bits`**、**`quic-ack-prefix`**、**`quic-dualsni`**、**`quic-sni-punycode-hex`**

修改 QUIC Initial 包，见 [QUIC](#quic)．

## 兼容性

TLS 和 QUIC 能发现消息被修改．部分选项的改动超出了遵循标准的服务器所能接受的范围，经过该出站的 TLS 或 QUIC 连接会全部失败．下表为使用 curl、OpenSSL 和 calibox 的 QUIC 服务端测试的结果．

| 选项 | 能否连接 |
| --- | --- |
| `tls-record-clienthello-split` | 能，TLS 1.2 和 1.3 |
| `tcp-split` | 能，TLS 1.2 和 1.3 |
| `tcp-oob` | 能，TLS 1.2 和 1.3 |
| `http-host-evasion`、`http-crlf-prefix` | 取决于 Web 服务器 |
| `tls-server-name` | 不能．两端都会校验 ClientHello，握手失败 |
| `quic-crypto-split`、`quic-crypto-bogus-frame` | 能，[部分客户端](#quic)除外 |
| `quic-reserved-bits` | 仅 `00`．服务器必须拒绝其他值 |
| `quic-ack-prefix` | 不能．它确认了服务器从未发送的包 |
| `quic-dualsni`、`quic-sni-punycode-hex` | 不能．与 `tls-server-name` 一样修改了 ClientHello |

表中不能连接的选项，只适合与接受这些改动的服务器一起做实验．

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

## `tls-server-name`

```yaml
tls-server-name:
  enable: true
  type: append-point
```

修改 ClientHello 中的 SNI．启用后 TLS 握手[会失败](#jian-rong-xing)．

**`enable`**: `boolean`

填写对象时默认为 `true`．

**`type`**: `string`

启用时必填．`append-point` 在名称末尾添加 `.`，`remove` 移除 SNI．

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

通过 eBPF 程序在 TCP SYN 包中附加数据．服务器通常会忽略 SYN 包中的数据，而 DPI 可能会把它当作连接的开头．

需要 Linux、`CAP_BPF` 和 `CAP_NET_ADMIN`，不能与 `enable-tfo` 同时使用．程序在首次需要时加载，退出时移除．适用于以太网和 Wi-Fi 网卡，对 TUN、PPP 等没有以太网头的网卡无效．

**`enable`**: `boolean`

填写对象时默认为 `true`．

**`payload`**: `string`

附加的数据．`tls` 形似 ClientHello 的开头，`random` 为随机数据，`hex:<十六进制>` 为自定义数据，长度为 1 到 64 字节．默认为 `tls`．

**`length`**: `integer`

`tls` 和 `random` 的字节数．默认为 `32`，取值范围为 `1–64`．

**`fail-open`**: `boolean`

无法使用该程序时，是否不附加数据继续连接．默认为 `false`，即连接失败．

**`ebpf-iface`**: `string`

挂载程序的网卡．省略时为该连接使用的网卡．

**`ebpf-object`**: `string`

其他 eBPF 目标文件的路径．省略时使用内置文件．

## QUIC

```yaml
quic-crypto-split:
  enable: true
  position: sni-mid
  leading-padding: 0
quic-crypto-bogus-frame: false
```

这些选项修改承载 ClientHello 的 QUIC v1 和 v2 Initial 包，不改变其他 UDP 流量．填写对象而省略 `enable` 时视为启用，`quic-crypto-split` 除外．

使用后量子密钥交换的客户端，其 ClientHello 无法放入一个包．如果客户端在同一个包中发送不连续的片段，除 `quic-reserved-bits` 外的 QUIC 选项都会丢失数据，导致连接失败．calibox 的 Hysteria 2 出站即属于这种情况．主机名在第二个包中时，拆分位置不会落在主机名内．

**`quic-crypto-split`**: `object`

在包内将 ClientHello 拆分为多个 CRYPTO 帧．`position` 为[拆分位置](#chai-fen-wei-zhi)，默认为 `sni-mid`．`leading-padding` 为其前方的填充字节数，默认为 `0`，最大为 `512`．必须设置 `enable: true`，不能与 `quic-crypto-bogus-frame` 同时使用．

**`quic-crypto-bogus-frame`**: `boolean` | `object`

添加一个内容为零的 CRYPTO 帧，位置远在 ClientHello 之后．`offset` 为其在流中的位置，默认为 `4096`，取值范围为 `1–65535`．`length` 为其长度，默认为 `32`，取值范围为 `1–256`．`padding` 为其后的填充字节数，默认为 `16`，最大为 `256`．

**`quic-reserved-bits`**: `string`

设置包头中的两个保留位：`"00"`、`"01"`、`"10"` 或 `"11"`，需要加引号．除 `"00"` 外，[服务器都会拒绝](#jian-rong-xing)．

**`quic-ack-prefix`**: `boolean` | `object`

在包的开头添加 ACK 帧．`largest-acked` 为所确认的包号，默认为 `10000000`．启用后[连接会失败](#jian-rong-xing)．

**`quic-dualsni`**: `boolean` | `object`

移除 ClientHello 中的 SNI，并添加第二个只含 SNI 的 ClientHello．`leading-padding`（默认为 `12`）和 `gap`（默认为 `10`）为两者之前和之间的填充字节数，最大为 `256`．启用后[连接会失败](#jian-rong-xing)．

**`quic-sni-punycode-hex`**: `boolean`

将 SNI 写为 `xn--` 加十六进制形式．与 `quic-dualsni` 同时使用时，作用于第二个 ClientHello．启用后[连接会失败](#jian-rong-xing)．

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
