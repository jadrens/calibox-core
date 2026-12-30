---
title: 启动与流量处理顺序
description: 核心启动和重载的步骤，以及连接、数据包和 DNS 查询依次经过哪些处理．
sidebar_label: 启动与处理顺序
sidebar_position: 4
---

# 启动与流量处理顺序

本页的图按代码实际执行的顺序绘制．虚线框的步骤只在需要时执行．

## 启动

![核心的启动顺序](/diagrams/core-startup.svg)

- 第 3 步需要启用 [`persist.runtime-config`](/docs/config/config/#config-persist)．与当前配置不兼容的 DNS 和 `allow-lan` 修改会被忽略，并写入日志．
- 第 4 步检查的权限见[权限矩阵](/docs/other/architecture/#linux-capabilities-ju-zhen)．
- 第 9 步起端口已经打开，但到第 12 步才开始处理流量．因此不会出现只有一部分功能可用的情况．

退出时，核心断开所有连接，撤销 TUN 和系统代理的设置，保存流量统计和 Fake-IP 地址．

## 重载

`SIGHUP`、[`PUT /configs`](/docs/other/webapi/configs/) 和 `systemctl reload` 按以下顺序重载：

![重载配置的顺序](/diagrams/core-reload.svg)

重载时，如果 TUN 的 `device`、`mtu` 和 `addresses` 没有变化，会保留网卡．

## 流量入口

![流量怎样进入核心](/diagrams/packet-entry.svg)

规则、策略组和出站处理的是连接，而不是单个数据包．TUN 收到的 IP 数据包先由网络栈还原成 TCP 连接和 UDP 会话．开启 `linux.auto-redirect` 时，TCP 不经过 TUN 网卡，由防火墙直接转给核心．

发往端口 53 的流量在开启 [`hijack-dns`](/docs/config/dns/) 时由 DNS 模块应答．发往 TUN 自身 DNS 地址的查询也是如此．ping 由 [`forward-icmp`](/docs/config/tun/#forward-icmp) 决定：丢弃、由内核应答，或像连接一样交给引擎．

## 连接

每个 TCP 连接和每个 UDP 会话只走一遍以下步骤，之后的数据直接转发．

![一个连接的处理顺序](/diagrams/packet-connection.svg)

**第 4 步**：以下情况必须在匹配规则之前读取客户端最先发送的数据：

- 嗅探到的域名会替换连接目标；
- [`find-protocol`](/docs/config/perf/#perf-route) 为 `always`；
- 目标是 Fake-IP，但找不到它对应的域名．

其他情况下，规则用到协议或域名时才嗅探．详见[嗅探](/docs/config/sniffer/)．

**第 5 步**：只有走到需要某项信息的规则时，才会去查询：

| 规则需要 | 处理 |
| --- | --- |
| 进程、UID、GID 或 mark | 通过 eBPF 或 `/proc` 查找 |
| GeoIP、GeoSite 或 ASN 数据 | 从文件载入，只载入一次 |
| 协议，或嗅探得到的域名 | 从客户端最先发送的数据中识别 |
| 域名的 IP | DNS 查询，最长 5 秒 |

可以用 [`perf.route`](/docs/config/perf/#perf-route) 修改．没有规则匹配时，连接被关闭．`global` 和 `direct` 模式跳过这一步．

**转发**：在 Linux 上，普通的 `DIRECT` TCP、SOCKS5 出站、不带 TLS 的 HTTP 出站和符合条件的 DirTLS 连接由内核用 `splice(2)` 转发，数据不经过核心的内存．有流量限额的用户除外．

## DNS 查询

![一次 DNS 查询的处理顺序](/diagrams/packet-dns.svg)

- `redir-host` 模式跳过第 3 步．
- 没有设置 `ns` 时，第 5、6 步改为询问系统解析器．
- 图中是 A 和 AAAA 查询．在 `fake-ip` 模式下，其他类型的查询只有域名在 `fake-ip-filter` 中时才会发给 `ns`，否则得到空的应答．

两种模式的完整流程见 [DNS 模式](/docs/config/dns/modes/)．
