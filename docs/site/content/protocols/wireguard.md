---
title: WireGuard
sidebar_position: 6
section: proxy
level: L3
description: 简单快速的 L3 VPN 协议，适合组网，不适合过墙．
---

# WireGuard

WireGuard 是简单、快速的 L3 VPN 协议，通过 UDP 传输加密后的 IP 数据包．两端各有一对密钥，互相填写对方的公钥就能连接，不需要证书和账号．

它的设计目标是安全和性能，不是隐蔽．报文头部和握手包的长度都是固定的，很容易识别，因此不适合直接用来过墙．常见用途是：

- 从外面访问家里或公司的网络．
- 连接多台服务器，或接入只提供 WireGuard 的服务商．
- 配合 `dialer-proxy`，放在其他代理协议里面使用．

## 在 Calibox 中

- 入站和出站都在用户态运行，不需要 root，不创建网卡，也不修改系统路由．
- 入站可以直接使用任何 WireGuard 客户端连接，手机上安装官方应用即可．客户端的流量同样经过 `dns` 和 `route`．
- WireGuard 只传输 IP 数据包，服务端不能代为解析域名．出站的 `dns` 可以指定通过隧道查询的 DNS 服务器．

> 注意：连接能建立但收不到数据，通常是数据包过大．请调小 `mtu`，尤其是使用 `dialer-proxy` 时．

## 与 LFP 的区别

两者都是 `L3` 协议，都能传输 ping．[LFP](/docs/protocols/lfp/) 自身不加密，由外包装协议负责加密和伪装．WireGuard 自带加密，但没有伪装．

完整 YAML 参数见 [WireGuard 入站](/docs/config/inbounds/wireguard/)和 [WireGuard 出站](/docs/config/outbounds/wireguard/)．
