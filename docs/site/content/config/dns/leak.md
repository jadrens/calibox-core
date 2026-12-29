---
title: Windows 上的 DNS 泄漏
sidebar_position: 7.02
description: 为什么在 Windows 上只开启系统代理时 DNS 查询可能泄漏，以及 TUN 如何防止泄漏．
---

# Windows 上的 DNS 泄漏

只开启系统代理时，部分应用仍会向当前网络的 DNS 服务器查询域名．即使连接本身经过代理，路由器或运营商也能看到这个域名．开启 TUN 可以防止这种情况．

## 为什么系统代理不够

系统代理只是一项设置，应用可以遵守，也可以忽略．它不会改变 Windows 解析域名的方式．

| 应用 | 由谁解析域名 |
| --- | --- |
| 使用系统代理，例如大多数浏览器 | 通常是内核：应用把域名发给内核 |
| 忽略系统代理，例如许多游戏和命令行工具 | Windows，通过当前网络的 DNS 服务器 |
| 使用代理，但会先自行解析域名 | Windows，通过当前网络的 DNS 服务器 |

## 为什么与多个网卡有关

Windows 可以通过所有网卡同时发送同一个 DNS 查询．这项功能称为智能多宿主名称解析（smart multi-homed name resolution），默认开启．因此，只给 VPN 或 TUN 网卡设置 DNS 服务器并不够：同一个查询还会从 Wi-Fi 或以太网发出．

### 只关闭这项功能还不够

组策略“关闭智能多宿主名称解析”（计算机配置 > 管理模板 > 网络 > DNS 客户端）不会把 DNS 限制在一个网卡上．[根据微软的说明](https://learn.microsoft.com/zh-cn/windows/client-management/mdm/policy-csp-admx-dnsclient#dns_smartmultihomednameresolution)，启用该策略后，Windows 仍会向所有网络发送 DNS 查询．使用 TUN 时无需修改它．

## TUN 做了什么

```yaml
dns:
  enable: true
  hijack-dns: true
proxy:
  tun:
    inbound: local-mixed      # inbounds 中的名称
    auto-route: true
```

启用这些选项后，内核会：

1. 设置 TUN 网卡的 DNS 服务器，让 Windows 把查询发给内核．
2. 为 TCP 和 UDP 的 53 端口添加 Windows 防火墙（WFP）规则．只允许经过 TUN 网卡、发往本机或由内核发出的 DNS 查询，经过其他网卡的查询会被阻止．

内核退出后，Windows 会移除这些规则，崩溃时也是如此．在桌面版中，只需开启 TUN，除非配置关闭了 `dns`、`hijack-dns` 或 `auto-route`．

## 哪些查询仍可能被看到

- **内核自己的查询．** 内核可能直接查询 [`ns`](/docs/config/dns/) 中的服务器，由 [`dns-route`](/docs/config/dns/#dns-route) 决定．`proxy-ns` 和 `update-ns` 始终直接查询．使用 `https://` 等加密服务器时，当前网络看不到域名．参见 [DNS 流程](/docs/config/dns/modes/)．
- **应用自带的加密 DNS．** 它不使用 53 端口，因此不受这些规则限制．当前网络看不到域名，但应用选择的 DNS 服务器可以看到．
- **局域网名称查询．** Windows 还可以通过 LLMNR 和 NetBIOS 询问局域网中的其他设备．它们同样不使用 53 端口．
- **规则添加失败．** 此时内核会在日志中写入警告，并在没有这些规则的情况下继续运行．

## 检查

开启 TUN 后，直接查询当前网络的 DNS 服务器．将地址换成路由器的地址：

```powershell
nslookup example.com 192.168.1.1
```

查询应当超时．如果得到了地址，请查看内核日志：

| 日志内容 | 含义 |
| --- | --- |
| `installed dynamic WFP port-53 SMHNR DNS leak guard` | 规则已生效 |
| `continuing without SMHNR port-53 leak guard`、`skipping WFP DNS leak guard` 或 `failed to add WFP DNS leak-guard filters` | 规则未生效 |
