---
title: sniffer / 嗅探
sidebar_position: 11
---

# sniffer / 嗅探

```yaml
sniffer:
  enable: true
  enable-parse-pure-ip: true
  enable-force-dns-mapping: true
  enable-override-destination: true
  timeout: 100
  sniff:
    http:
      ports: [80, '8080-8880']
      enable-override-destination: false
    tls:
      ports: [443, 8443]
      enable-override-destination: true
    quic:
      ports: [443, 8443]
      enable-override-destination: true
  force-domain: ['+.example.org']
  skip-domain: ['*.push.example.com']
  skip-src-address: ['192.168.0.3/32']
  skip-dst-address: ['192.168.0.4/32']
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

**`timeout`**: `integer`

首包嗅探的总时限，单位为 ms．默认为 `100`，取值范围为 `1–10000`．

**`sniff`**: `{ http?, tls?, quic? }`

各协议的嗅探配置．可选．`enable: true` 且省略该字段时，按默认端口启用三种协议．显式声明时，只启用已声明且 `ports` 非空的协议．

**`force-domain`**: `字符串列表`

需要强制重新嗅探的域名列表．默认为 `[]`．支持精确域名、匹配单层子域的 `*.` 和匹配后缀的 `+.`．

**`skip-domain`**: `字符串列表`

需要跳过的域名列表，对入站域名和嗅探结果都生效．默认为 `[]`．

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

## 默认协议与执行顺序

| 协议 | 默认端口 | 缓冲上限 | 说明 |
| --- | --- | --- | --- |
| `http` | `[80, '8080-8880']` | 8 KiB（总计 16 KiB） | HTTP/1.x `Host` 头，忽略 IP 字面量 |
| `tls` | `[443, 8443]` | 16 KiB | `ClientHello` 中的 SNI，支持单条或多条记录 |
| `quic` | `[443, 8443]` | 4 个数据报 | 解密 QUIC v1/v2 Initial，读取 `CRYPTO` 帧中的 SNI |

每个连接依次经过 DNS 劫持、Fake-IP 反查、`skip-*` 过滤、嗅探决策和 `route` 匹配．

- `route` 中的 [`PROTOCOL`](/docs/config/route/#xie-yi-shi-bie) 规则检查所有端口，不限于上表的端口，还可识别不含域名的 `dtls`、`ssh`、`dns` 和 `stun`．
- 对于由服务端先发送数据的协议，如果端口在嗅探范围内，或连接匹配到 `PROTOCOL` 或 `LUA` 规则，则等待一次 `timeout`．在此类协议的常用端口上，等待首批数据的时间只有约 `10` 毫秒：`21`、`23`、`25`、`110`、`119`、`143`、`587`、`2525`、`3306` 和 `5900–5909`．何时识别协议由 [`perf.sniff`](/docs/config/perf/#perf-sniff) 控制．
- 在 `GET /connections` 的返回中，`metadata.host` 为出站目标，`metadata.sniffHost` 为嗅探结果．
