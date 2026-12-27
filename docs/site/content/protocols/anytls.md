---
title: AnyTLS
sidebar_position: 4.5
section: proxy
level: L4UT
description: 用填充和分包隐藏 TLS in TLS 特征，使用自己的证书和回落．
---

# AnyTLS

AnyTLS 是运行在标准 TLS 上的代理协议．它通过流量控制来隐藏 TLS in TLS 特征：按规则拆分和填充最初的数据包，让内层 TLS 握手的包长不再明显．

与 REALITY 借用别人的网站不同，AnyTLS 使用自己的证书，并自行配置回落网站．

它部署简单，客户端还可以跳过证书校验（`insecure`），服务端用自签证书即可，不必为大量节点申请和更新证书．由于管理方便，隐蔽性也说得过去，一些机场大量使用 AnyTLS．

> 注意：跳过证书校验后，中间人可以冒充服务端，读取代理的内容，并拿到用于登录的口令摘要．Calibox 中对应的字段是 `disable-cert-verify`．使用自签证书时，应同时设置 [`pin-sha256`](/docs/config/outbounds/anytls/#tls)，只接受指定的证书．

## 与 Vision、DirTLS 的区别

| | AnyTLS | Vision | DirTLS |
| --- | --- | --- | --- |
| 外层 TLS | 自己的证书 | 借用真实网站的握手 | 网站自身的 TLS |
| 隐藏 TLS in TLS | 拆分和填充 | 填充 | 没有两层 TLS |
| 数据加密次数 | 始终两次 | 目标使用 TLS 1.3 时为一次 | 目标使用 TLS 1.3 时为一次 |
| 请求结束后复用连接 | 是 | 否 | 否 |

Vision 和 DirTLS 见 [REALITY / Vision / DirTLS](/docs/protocols/dirtls/)．

## 报文格式

![AnyTLS 认证、帧和填充](/diagrams/anytls-wire.svg)

客户端完成 TLS 握手后发送口令的 SHA-256 摘要和一段填充，不等回复就继续发送请求．之后的内容都以帧传输．

## 填充规则

服务端的 [`padding-scheme`](/docs/config/inbounds/anytls/) 决定客户端最初发送的几个包有多长，并自动下发给客户端．服务端发出的数据不填充．默认规则为：

```text
stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000
```

- 等号左边是包的序号．`0` 是认证时的填充长度，其他是该次发送拆成的各段长度，在范围内随机选择．
- 数据不够长时，用填充帧补足．`c` 表示数据已经发完时到此为止，不再补充后面的各段．
- `stop=8` 表示从第 8 个包起不再处理，因此填充只增加连接开头的流量．

修改规则可以让自己的流量与默认规则不同，避免默认规则本身成为特征．

## 连接复用

请求结束后，连接会保留一段时间，供下一个请求使用，默认空闲 30 秒后关闭．复用省去了新的 TCP 和 TLS 握手，也减少了线路上可见的握手次数．

UDP 通过 UDP over TCP 传输，因此丢包时会受到 TCP 重传的影响．

## 回落

口令错误的连接会原样转到 [`fallback`](/docs/config/inbounds/anytls/)，访问者看到的是你配置的网站．没有设置时直接断开，容易被主动探测发现异常，因此建议设置．

完整 YAML 参数见 [AnyTLS 入站](/docs/config/inbounds/anytls/)和 [AnyTLS 出站](/docs/config/outbounds/anytls/)．
