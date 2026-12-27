---
title: TUIC
sidebar_position: 3.5
section: proxy
level: L4UT
description: 基于 QUIC 的轻量代理协议，与 Hysteria 2 的区别．
---

# TUIC

TUIC 是基于 QUIC 的代理协议，特点是简单、握手快．客户端发送认证信息后不等回复，就可以开始发送请求．多个请求共用一条 QUIC 连接，某个请求丢包时，不会阻塞其他请求．

它和 [Hysteria 2](/docs/protocols/hysteria2/) 一样使用 UDP，因此也会受到中国大陆 UDP QoS 的影响，通常作为备用协议．

Calibox 支持 TUIC v5，不支持使用 token 认证的 v4．

## 与 Hysteria 2 的区别

| | TUIC | Hysteria 2 |
| --- | --- | --- |
| 拥塞控制 | 标准算法：`cubic`、`bbr` 或 `new_reno` | 两端设置带宽后使用 Brutal，按设定的速度发送 |
| 丢包高的线路 | 一般，可以选择 `bbr` | 更好 |
| 对线路上其他流量的影响 | 小 | Brutal 会抢占带宽 |
| 认证 | UUID 和口令 | 口令 |

线路质量较好，或不想设置带宽时，可以选择 TUIC．线路丢包严重时，选择 Hysteria 2．

## UDP 转发方式

| 方式 | 说明 | 适合 |
| --- | --- | --- |
| `native` | 用 QUIC 数据报发送，丢失后不重传．默认 | 游戏、语音 |
| `quic` | 每个数据包使用一个 QUIC 流，丢失后重传 | 不能丢包的应用 |
| `udp-over-stream` | 全部放进一个双向流，丢失后重传，后面的数据包需要等待 | 只在需要时使用，服务端必须支持 |

服务端会自动适应客户端选择的方式．

完整 YAML 参数见 [TUIC 入站](/docs/config/inbounds/tuic/)和 [TUIC 出站](/docs/config/outbounds/tuic/)．
