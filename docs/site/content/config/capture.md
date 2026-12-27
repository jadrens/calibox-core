---
title: capture / 抓包
sidebar_position: 13
---

# capture / 抓包

```yaml
capture:
  enable: true                   # 记录所有连接．默认：false
  # persist: true                # 重启后保留记录．默认：true
  # max-entries: 2000            # 保留的记录数，1-10000．默认：2000
  # max-body-size: 65536         # 每个 HTTP 正文保留的字节数，0-4194304．0：不保存正文．默认：65536
  # max-connection-size: 1048576 # 每个连接保留的内容字节数．0：不保存内容．默认：1048576
  # max-size: 536870912          # 所有内容占用的字节数．默认：536870912
```

记录经过 calibox 的所有连接，以及它们来自哪个程序、使用了哪条规则和哪个节点．`capture` 和 [`mitm`](/docs/config/mitm/) 都关闭时没有额外开销．

| 流量 | 记录的内容 |
| --- | --- |
| HTTP、WebSocket | 请求、响应和消息 |
| HTTPS、WSS | 域名、ALPN、TLS 版本和加密数据．由 `mitm` 解密的主机与 HTTP 相同 |
| QUIC | 域名、QUIC 版本和加密的数据包 |
| SSH | 双方的版本和加密数据 |
| DNS | 查询的域名、类型和报文，包括由 calibox 回答的查询 |
| ICMP | 请求和应答 |
| 其他 TCP 和 UDP | 原始数据 |

每条记录属于一个连接．连接由网络类型、来源地址和端口、目标地址和端口区分．TCP 连接在一方发送 FIN 或 RST 后结束，UDP 会话在空闲超时后结束．同一个 HTTP 连接中的多个请求各有一条记录．

启用后，除非 [`find-socket`](/docs/config/perf/#find-socket) 或 [`find-process`](/docs/config/perf/#find-process) 为 `off`，calibox 会查找每个连接的程序．[`load-asndata`](/docs/config/perf/#load-asndata) 为 `always`，或有规则使用了 ASN 数据时，记录中还有目标的 ASN．

**`enable`**: `boolean`

是否启用抓包．默认为 `false`．运行时可以通过 `PATCH /capture/status` 开关．

**`persist`**: `boolean`

是否在重启后保留记录．默认为 `true`，保存到 `<data-dir>/capture.db`．设为 `false` 时使用 `capture.tmp.db`，calibox 退出或下次启动时清空．

**`max-entries`**: `integer`

最多保留的记录数，超出时先丢弃最旧的记录．默认为 `2000`，取值范围为 `1–10000`．

**`max-body-size`**: `integer`

每个 HTTP 正文最多保存的字节数．默认为 `65536`（64 KiB），取值范围为 `0–4194304`（4 MiB）．设为 `0` 时不保存正文．

**`max-connection-size`**: `integer`

每个连接最多保存的内容字节数，包括其中的所有请求．默认为 `1048576`（1 MiB），不能大于 `max-size`．达到上限后，连接照常工作，记录继续统计大小，但不再保存内容．设为 `0` 时不保存内容．运行时可以通过 `PATCH /capture/status` 修改．

**`max-size`**: `integer`

所有记录的内容最多占用的字节数，超出时先丢弃最旧的记录．默认为 `536870912`（512 MiB）．

## 存储与订阅

- 内容保存在磁盘上的 SQLite 数据库中，内存中只有记录的摘要．
- 异步写入．等待写入的内容最多占用 32 MiB 内存，磁盘太慢时丢弃多余的内容，不影响连接．
- 每条记录最多保存 `16384` 帧．
- 用[抓包接口](/docs/other/webapi/capture/)读取记录．
