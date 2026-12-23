---
title: DNS 流程
sidebar_position: 7.01
description: 从查询域名到建立连接的过程，以及会查询哪些 DNS 服务器．
---

# DNS 流程

[`dns.mode`](/docs/config/dns/) 决定应用查询域名时得到什么地址．之后内核需要知道连接属于哪个域名，[`route`](/docs/config/route/) 中的域名规则才能生效．

| | `fake-ip` | `redir-host` |
| --- | --- | --- |
| 应用得到 | 占位地址 | 真实地址 |
| 应用连接前是否查询 `ns` | 否 | 是 |
| 代理收到 | 域名 | 真实地址；启用 [`proxy-relookup`](/docs/config/dns/#proxy-relookup) 时为域名 |
| `route` 中的 IP 规则 | 内核先解析域名 | 使用应用得到的地址 |
| 多个域名共用一个地址 | 始终可以区分 | 以最后查询的为准 |

## `fake-ip`

![fake-ip 工作流程](/diagrams/dns-fake-ip.svg)

- 不需要 IP 的 `dns-filter` 规则，例如 `DOMAIN-SUFFIX,ads.example`，会在分配 Fake-IP 之前拦截域名．取决于 IP 的规则此时会被跳过．
- 应答直接来自 [`fake-ip`](/docs/config/dns/) 地址池，无需等待 `ns`．
- `hosts` 和 `fake-ip-filter` 中的域名得到真实地址．内核会记住它们的域名，因此 `route` 同时使用域名和 IP．代理收到的是 IP；[`proxy-relookup`](/docs/config/dns/#proxy-relookup) 为 `true` 时，代理收到域名并重新解析．`hosts` 中的域名仍以 IP 发送．
- 如果 `dns-route` 为 `fake-ip-filter` 中的域名选择了 `REJECT`，则不查询 `ns`，应用得到 `NXDOMAIN`．
- 被 `dns-filter` 拒绝的应答会被丢弃．[`ns-concurrency-policy`](/docs/config/dns/) 为 `race` 时，内核等待其他服务器的有效应答；为 `fallback` 时，询问下一个服务器．所有应答都被拒绝时，应用得到 `NXDOMAIN`，或 [`dns-filter`](/docs/config/dns/) 规则中指定的响应码．`hosts` 中的地址不受检查．
- 在第 2 步中，内核直接查询 `ns`，除非自定义的 `dns-route` 列表中有规则匹配该域名．
- 在第 2 步中，如果没有服务器给出有效应答，`DIRECT` 连接会被关闭．对于 `route` 中的 IP 规则，连接不会关闭：内核在没有 IP 的情况下继续匹配，因此 `DST-GEOIP,CN` 不命中，而 `NOT,((DST-GEOIP,CN))` 命中．
- 遇到 `DST-GEOIP,CN` 等 IP 规则时，内核会先解析域名．该 IP 只用于匹配，代理收到的仍是域名．为规则加上 `no-resolve` 可以改为跳过该规则．

<!-- quote: dns-filter-fake-ip -->

## `redir-host`

![redir-host 工作流程](/diagrams/dns-redir-host.svg)

- 默认的 `dns-route: follow-route` 会经由将要承载该域名流量的出站进行查询．此时只知道域名，因此会跳过还取决于 IP、端口或进程的规则．
- 代理收到真实 IP．[`proxy-relookup`](/docs/config/dns/#proxy-relookup) 为 `true` 时，代理收到域名并重新解析．
- 被 `dns-filter` 拒绝的应答与 `fake-ip` 模式的处理方式相同．
- 如果应用使用了内核未见过的地址，例如来自应用自带的 DNS，`route` 只能看到 IP．

两种模式下，[嗅探](/docs/config/sniffer/)都可以从连接本身读取域名．启用 `enable-override-destination` 时，该域名还会取代地址成为连接目标．

## `ns`、`base-ns`、`proxy-ns` 与 `update-ns`

| 列表 | 解析的内容 | 为空时 |
| --- | --- | --- |
| [`ns`](/docs/config/dns/) | 应用访问的域名，仅在内核需要真实 IP 时 | 系统解析器 |
| `proxy-ns` | 出站的 `server` 域名，用于连接代理服务器 | `ns` |
| `update-ns` | [`config.updates`](/docs/config/config/) 中的域名 | `ns` |
| `base-ns` | 其他 DNS 服务器自身的域名，如 `https://dns.google/dns-query` 中的 `dns.google` | `ns` 中无需解析的条目：IP、`local` 和 `system`．没有时使用系统解析器 |

- `fake-ip` 模式下，走代理的域名大多不会查询 `ns`．`redir-host` 模式下，所有域名都会查询．
- 只有对 `ns` 的查询可以经由代理，由 [`dns-route`](/docs/config/dns/#dns-route) 决定．`proxy-ns` 和 `update-ns` 始终直接查询，用 `ns` 代替它们时也是如此．
- [`ns-concurrency-policy`](/docs/config/dns/#ns-concurrency-policy) 和 `dns-filter` 对四个列表都有效．列表中有多个服务器时，会分别解析每个服务器的域名．
- `local` 和 `system` 由操作系统解析，因此不需要查找服务器．
- [`ts://`](/docs/config/dns/#ts) 只能用于 `ns`．用 `ns` 代替其他列表时，会忽略其中的 `ts://` 条目．
