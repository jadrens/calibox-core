---
title: Direct 出站
sidebar_label: Direct
sidebar_position: 15.01
description: 直连，以及 Happy Eyeballs 参数．
tag: outbounds
---

# Direct 出站

```yaml typical
outbounds:
  - name: DIRECT           # 覆盖内置的直连节点
    type: direct
    interface-name: eth0   # 从该网卡连接
```

```yaml full
outbounds:
  - name: DIRECT                                # 名称，不能重复，DIRECT 覆盖内置节点．必填
    type: direct                                # 必填
    <!-- quote: yaml-bind -->
    # tfo: false                                # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
    <!-- quote: yaml-happy-eyeballs -->

    # tcp-congestion:                       # 默认：系统设置
    #   <!-- quote: yaml-tcp-congestion -->
```

使用物理套接字直接连接目标．解析域名时先查 `dns.hosts`，再查 `dns.ns`．`dns.ns` 为空时使用系统解析器．解析结果中的 Fake-IP 网段地址会被过滤．

用代理节点覆盖 `DIRECT` 时，没有设置 `dialer-proxy` 的其他出站仍然直接拨号，不会形成环路．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `direct`．

**`interface-name`**: `string`

出站套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．

**`bind-address`**: `string` | `字符串列表`

出站使用的源地址．可选．可以填写一个单播 IP，也可以用 `[ipv4, ipv6]` 数组指定双栈地址．

只填写一个地址族时，会过滤掉其他地址族的目标地址．没有同族地址时返回 `AddrNotAvailable`．

**`routing-mark`**: `integer`

覆盖进程级的 `SO_MARK`．可选．取值范围为 `1–2147483647`．

**`tfo`**: `boolean | 'auto'`

是否启用 TCP Fast Open．默认为 `false`．在 Linux 和 Android 上使用 `TCP_FASTOPEN_CONNECT`．

`auto`：先尝试 TCP Fast Open．带数据的 SYN 丢失，或之后收不到回应时，暂停对该服务器使用，后续连接改用普通 TCP．暂停从 10 分钟开始，每次失败加倍，切换网络后重新尝试．有些网络会丢弃带数据的 SYN，此时 `true` 会使连接超时．

**`happy-eyeballs`**: [`object`](#happy-eyeballs)

RFC 8305 双栈并发拨号参数．可选，默认启用．

**`tcp-congestion`**: [`object`](#tcp-congestion)

直连 TCP 连接的拥塞控制．可选，省略时保留系统默认值．只影响本机 → 目标网站方向，即上传．

## `happy-eyeballs`

```yaml
happy-eyeballs:
  enable: true
  try-delay-ms: 250
  ipver-prefer: ipv6
  interleave: 1
  max-concurrent-try: 4
```

**`enable`**: `boolean`

是否启用双栈并发拨号．默认为 `true`．设为 `false` 时逐个拨号，并忽略其余子字段．

**`try-delay-ms`**: `integer`

相邻两次并发尝试的间隔，单位为 ms．默认为 `250`，取值范围为 `10–5000`．

**`ipver-prefer`**: `string`

先尝试哪种地址，可选值为 `ipv4` 和 `ipv6`．可选，省略时跟随 `dns.prefer`．

**`interleave`**: `integer`

每尝试一个另一地址族的地址之前，连续尝试的首选地址族的地址数．默认为 `1`，取值范围为 `1–8`．

**`max-concurrent-try`**: `integer`

建立单个连接时的并发尝试数上限．默认为 `4`，取值范围为 `1–16`．

## `tcp-congestion`

在 `direct` 出站中，该字段直接写在节点下，不需要 `transport`．

热启动历史表由所有节点共用，默认只有 `128` 条．直连的目标 IP 很多，开启 `warm-start` 可能挤掉 VLESS 或 Shadowsocks 连接的历史．同时使用两者时，建议在此设置 `warm-start: false`，或在构建 eBPF 模块时调大 `CAPACITY`．

<!-- quote: tcp-congestion -->
