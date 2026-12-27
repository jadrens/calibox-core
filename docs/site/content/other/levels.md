---
title: 什么是 L3 和 L4UT
sidebar_label: 什么是 L3、L4UT
sidebar_position: 4.5
description: 代理协议旁的紫色标签表示它能传输哪些流量．
---

# 什么是 L3 和 L4UT

代理协议旁的紫色标签表示它能传输哪些流量．`L3` 和 `L4` 是网络分层中的第 3 层和第 4 层，`U` 和 `T` 分别代表 UDP 和 TCP．

| 标签 | 工作在 | 能传输 | 协议 |
| --- | --- | --- | --- |
| `L4T` | 传输层 | 只有 TCP | [HTTP](/docs/protocols/http/) |
| `L4UT` | 传输层 | TCP 和 UDP | [VLESS](/docs/protocols/vless/)、[Hysteria 2](/docs/protocols/hysteria2/)、[Shadowsocks](/docs/protocols/shadowsocks/)、[AnyTLS](/docs/protocols/anytls/)、[TUIC](/docs/protocols/tuic/)、[SOCKS5](/docs/protocols/socks5/) |
| `L3` | 网络层 | 所有 IP 数据包，包括 TCP、UDP 和 ping | [LFP](/docs/protocols/lfp/)、[WireGuard](/docs/protocols/wireguard/) |

级别从低到高为 `L4T`、`L4UT`、`L3`，高级别包含低级别的全部流量．

## L4UT：转发内容

`L4UT` 协议只传输连接里的内容．客户端告诉服务端要访问的地址，服务端再自己连接网站：

```text
应用 ──TCP──▶ 客户端 ══代理协议══▶ 服务端 ──新的 TCP──▶ 网站
```

- 应用和网站之间是两条独立的 TCP 连接，丢包时各自重传．
- 网站看到的 TCP 连接来自服务端，因此测得的 TCP 握手延迟比 TLS 握手延迟短，可能据此识别代理．
- 不能传输 ping，因为 ping 既不是 TCP，也不是 UDP．

## L3：转发数据包

`L3` 协议原样传输整个 IP 数据包，服务端像路由器一样转发，不终结其中的连接：

```text
客户端 ◀──────────── 同一条 TCP ────────────▶ 网站
   ╚═══ 代理协议（IP 数据包）═══▶ 服务端 ──▶
```

- TCP 连接的两端是客户端和网站，两种握手延迟一致．
- 可以传输 ping．
- 外层使用 TCP 等可靠传输时，会出现 [TCP in TCP](/docs/protocols/lfp/) 问题，在丢包高的线路上体验可能不佳．

## 如何选择

| 需求 | 选择 |
| --- | --- |
| 日常浏览、下载和视频 | `L4UT` |
| 线路丢包较高 | `L4UT` |
| 避免网站通过延迟差异识别代理 | `L3` |
| 需要 ping 经过代理 | `L3` |

## 对路由的影响

规则选中的出站级别不足时，该流量会被拒绝，不会改走其他出站．例如 ping 命中 `L4UT` 出站时会被丢弃．ping 只有在 TUN 的 [`forward-icmp`](/docs/config/tun/#forward-icmp) 设为 `route` 时才按规则选择出站．

节点设置 `allow-udp: false` 后只能传输 TCP，级别降为 `L4T`．全部出站的级别见[可传输的流量](/docs/config/outbounds/#ke-chuan-shu-de-liu-liang)．
