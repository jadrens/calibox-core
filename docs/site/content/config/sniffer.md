---
title: sniffer / 嗅探
sidebar_position: 11
---

# sniffer / 嗅探

```yaml typical
sniffer:
  enable: true   # 从首批数据包中读取域名
```

```yaml full
sniffer:
  enable: true                             # 从首批数据包中读取域名．默认：false
  # enable-override-destination: true      # 连接到嗅探到的域名，而不是 IP．默认：true
  # enable-parse-pure-ip: true             # 嗅探目标为 IP 且域名未知的连接．默认：true
  # enable-force-dns-mapping: true         # 内置 DNS 已知域名时仍嗅探．默认：true
  # timeout: 100                           # 等待数据的毫秒数，1-10000．默认：100
  # sniff:                                 # 仅嗅探此处列出的协议．默认：以下三种
  #   http:
  #     ports: [80, '8080-8880']           # 默认：[80, '8080-8880']
  #     enable-override-destination: true  # 默认：同上层设置
  #   tls:
  #     ports: [443, 8443]                 # 默认：[443, 8443]
  #     enable-override-destination: true  # 默认：同上层设置
  #   quic:
  #     ports: [443, 8443]                 # 默认：[443, 8443]
  #     enable-override-destination: true  # 默认：同上层设置
  # force-domain: ['+.example.org']        # 始终嗅探这些域名．默认：[]
  # skip-domain: ['*.push.example.com']    # 不嗅探、不采用这些域名．默认：[]
  # skip-src-address: ['192.0.2.3/32']     # 不嗅探的客户端地址．默认：[]
  # skip-dst-address: ['198.51.100.4/32']  # 不嗅探的目标地址．默认：[]
```

从新建 TCP 连接和 UDP 会话的首包中提取域名，来源为 HTTP `Host`、TLS SNI 和 QUIC Initial SNI．提取的域名用于路由匹配，也可以覆盖连接目标．

**`enable`**: `boolean`

是否启用嗅探．默认为 `false`．运行时可以通过 `PATCH /configs` 修改 `sniffing`．

**`enable-parse-pure-ip`**: `boolean`

是否嗅探目标为纯 IP 的连接．默认为 `true`．

**`enable-force-dns-mapping`**: `boolean`

是否对由 Fake-IP，或由内置 DNS 给出的真实地址还原出域名的连接继续嗅探．默认为 `true`．

**`enable-override-destination`**: `boolean`

是否用嗅探到的域名覆盖实际出站目标．默认为 `true`．

- `true`：在匹配规则之前读取每个被嗅探连接的首段数据，因为它决定连接目标．
- `false`：域名只用于规则，因此连接匹配到需要域名的规则时才读取．已由前面的规则决定的连接不会等待，在 Web 面板中也没有嗅探到的域名．设置 [`perf.route.find-protocol: always`](/docs/config/perf/#perf-route) 后每次都读取．

**`timeout`**: `integer`

首包嗅探的总时限，单位为 ms．默认为 `100`，取值范围为 `1–10000`．

**`sniff`**: `{ http?, tls?, quic? }`

需要嗅探的协议．可选．省略时使用下文的默认值．设置后，只嗅探列出的且 `ports` 非空的协议．

**`force-domain`**: `字符串列表`

始终嗅探的域名，不受 `enable-parse-pure-ip` 和 `enable-force-dns-mapping` 影响．也包括应用自己发送域名的连接，如通过 SOCKS5，这类连接通常不嗅探．端口和 `skip-*` 选项仍然有效．默认为 `[]`．支持精确域名、匹配单层子域的 `*.` 和匹配后缀的 `+.`．

**`skip-domain`**: `字符串列表`

不嗅探的域名．嗅探到这些域名时，不采用结果．默认为 `[]`．写法同上．

**`skip-src-address` / `skip-dst-address`**: `字符串列表`

来源或目标地址命中时跳过嗅探．默认为 `[]`．可以填写 IP 或 CIDR．

### `sniffer.sniff`

```yaml
sniffer:
  sniff:
    tls:
      ports: [443, 8443]
      enable-override-destination: true
```

**`ports`**: `整数或字符串列表`

需要嗅探的端口．可以填写整数，也可以用 `'start-end'` 表示闭区间．端口范围为 `1–65535`．

**`enable-override-destination`**: `boolean`

覆盖顶层的 `enable-override-destination`．可选．

## 工作原理

TCP 连接在握手完成后才能传输数据．因此 calibox 先接受应用的连接，读取首段数据，然后才连接服务器．这是两条独立的 TCP 连接．

![嗅探 TCP 连接的过程](/diagrams/sniffer-tcp.svg)

图中为 `enable-override-destination: true` 的情况．设为 `false` 时先开始匹配 `route`，规则需要域名时才读取．

| 协议 | 域名来源 | 可以读取的原因 |
| --- | --- | --- |
| HTTP | `Host` 请求头 | HTTP 不加密 |
| TLS | `ClientHello` 中的 SNI | 在加密开始之前发送 |
| QUIC | 最初几个数据包中的 SNI | 密钥可由数据包自身推导 |

- QUIC 使用 UDP，没有需要接受的握手．calibox 先保留最初几个数据包，读取后再转发．
- 应用将 calibox 用作 HTTP 或 SOCKS5 代理时，收到成功应答后才会发送数据．对于需要嗅探的连接，calibox 在连接服务器之前就返回该应答．
- 因此，被嗅探的连接无法连到服务器时，应用看到的是连接建立后又关闭，而不是错误应答．
- 在 `timeout` 内没有找到域名时，连接继续使用应用给出的地址．
- 使用 ECH 时，真实域名已加密，只能读到外层 `ClientHello` 中的公开名称．

## 协议识别方式

识别与端口无关．内核将客户端最先发送的字节与固定特征比较．只检查规则中写出的协议，各协议单独检查．以下名称可用于 [`PROTOCOL`](/docs/config/route/#xie-yi-shi-bie) 规则．

![TCP：识别协议的过程](/diagrams/sniffer-detect-tcp.svg)

![UDP：识别协议的过程](/diagrams/sniffer-detect-udp.svg)

只在 [`sniffer.sniff`](#sniffer-sniff) 中的端口上读取 `tls`、`http` 和 `quic` 的域名．

| 协议 | 传输层 | 首段数据必须是 | 起始字节 |
| --- | --- | --- | --- |
| `tls` | TCP | 包含 `ClientHello` 的握手记录 | `16 03 ?? ?? ?? 01` |
| `ssh` | TCP | 客户端的版本行 | `SSH-` |
| `http` | TCP | 请求方法加空格，或 HTTP/2 前言 | `GET `、`POST `、`PRI * HTTP/2.0` |
| `bittorrent` | TCP、UDP | 节点之间的握手．UDP 中为 DHT 查询、对 tracker 的请求，或 uTP 连接的开始 | `13 BitTorrent protocol`、`d1:ad`、`00 00 04 17 27 10 19 80`、`41` |
| `rdp` | TCP | 远程桌面的连接请求，且长度相符 | `03 00 ?? ?? ?? E0 00 00` |
| `smb` | TCP | 第一条消息，不限版本 | 第 4 字节起为 `FF SMB` 或 `FE SMB` |
| `mqtt` | TCP | `CONNECT` 包 | `10`、长度，然后是 `00 04 MQTT` 或 `00 06 MQIsdp` |
| `postgres` | TCP | 加密请求，或会话的开始 | `00 00 00 08 04 D2 16 2F`，或第 4 字节起为 `00 03 00` |
| `stun` | TCP、UDP | 20 字节头部，第 4 字节起为 magic cookie，且长度相符 | 第 4 字节起为 `21 12 A4 42` |
| `dns` | TCP、UDP | 只含一个问题的标准查询．TCP 中前面还有 2 字节长度 | 无固定值 |
| `quic` | UDP | 版本 1 或 2 的 Initial 包，至少 `1200` 字节 | 第 1 字节起为 `00 00 00 01` 或 `6B 33 43 CF` |
| `dtls` | UDP | 包含 `ClientHello` 的握手记录 | `16 FE FD` 或 `16 FE FF` |
| `wireguard` | UDP | 握手的第一条消息，正好 `148` 字节 | `01 00 00 00` |
| `ntp` | UDP | 版本 3 或 4 的客户端请求，长度为 `48`、`68` 或 `72` 字节 | `1B` 或 `23`，最高 2 位可以不同 |

`??` 表示任意值，字节从 0 开始计数．UDP 只检查第一个数据包．

- 已收到的字节符合某个待检查协议的特征但长度不足时，内核继续等待，最长为 `timeout`．都不符合时立即结束．
- 只能识别最外层协议．HTTPS、WSS、DNS over TLS 和 TLS 中的 SSH 都是 `tls`，HTTP/3 是 `quic`．
- 模仿 TLS 的代理协议也识别为 `tls`，例如 REALITY．
- `bittorrent` 只能识别未加密的连接．多数客户端可以加密节点之间的 TCP 连接，tracker 也常使用 HTTPS，因此不能依靠它拦截全部此类流量．
- `ntp` 几乎没有固定字节，长度相同的其他数据包也可能命中，因此应与端口一起使用：`AND,((PROTOCOL,ntp),(DST-PORT,123))`．
- `wireguard` 不匹配修改了前 4 个字节的变体，例如 Cloudflare WARP 和 AmneziaWG．

FTP、SMTP、POP3、IMAP、Telnet、MySQL 和 VNC 无法识别．这些协议由服务器先发送数据，而内核必须在连接服务器之前选定出站．请改用端口，例如 `DST-PORT,21,DIRECT`．直接以 TLS 开始的变体识别为 `tls`，例如端口 `990` 上的 FTPS．

## 默认协议与执行顺序

| 协议 | 默认端口 | 缓冲上限 | 说明 |
| --- | --- | --- | --- |
| `http` | `[80, '8080-8880']` | 8 KiB（总计 16 KiB） | HTTP/1.x `Host` 头，忽略 IP 字面量 |
| `tls` | `[443, 8443]` | 16 KiB | `ClientHello` 中的 SNI，支持单条或多条记录 |
| `quic` | `[443, 8443]` | 4 个数据报 | 解密 QUIC v1/v2 Initial，读取 `CRYPTO` 帧中的 SNI |

每个连接依次经过 DNS 劫持、Fake-IP 反查、`skip-*` 过滤、嗅探决策和 `route` 匹配．`enable-override-destination: false` 时，嗅探在匹配 `route` 的过程中进行，即规则需要域名时．

- `route` 中的 [`PROTOCOL`](/docs/config/route/#xie-yi-shi-bie) 规则检查所有端口，不限于上表的端口，其中只有 `http`、`tls` 和 `quic` 含有域名．
- 对于由服务端先发送数据的协议，读取首段数据时会等待一次 `timeout`．在此类协议的常用端口上，等待首批数据的时间只有约 `10` 毫秒：`21`、`23`、`25`、`110`、`119`、`143`、`587`、`2525`、`3306` 和 `5900–5909`．何时读取由 [`perf.route`](/docs/config/perf/#perf-route) 控制．
- 在 `GET /connections` 的返回中，`metadata.host` 为出站目标，`metadata.sniffHost` 为嗅探结果．
