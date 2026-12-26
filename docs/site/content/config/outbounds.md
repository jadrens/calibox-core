---
title: outbounds / 出站
sidebar_position: 15
---

# outbounds / 出站

```yaml
outbounds:                                      # 默认：[]，只有 DIRECT 和 REJECT
  - name: corp-socks                            # 名称，不能重复，供规则和组引用．必填
    type: socks5                                # 下表中的一种类型．必填
    server: proxy.example.org                   # 服务器的域名或 IP．除部分类型外必填
    port: 1080                                  # 服务器的端口，1-65535
    <!-- quote: yaml-dial -->
```

出站节点列表．`DIRECT` 与 `REJECT` 为内置节点，始终可以被规则、策略组和 `dialer-proxy` 引用．同名节点会覆盖它们．

| `type` | 文档 |
| --- | --- |
| `direct` | [Direct](/docs/config/outbounds/direct/) |
| `direct-lab` | [Direct Lab](/docs/config/outbounds/direct-lab/) |
| `reject` | [Reject](/docs/config/outbounds/reject/) |
| `http` | [HTTP](/docs/config/outbounds/http/) |
| `https` | [HTTPS](/docs/config/outbounds/https/) |
| `socks5` | [SOCKS5](/docs/config/outbounds/socks5/) |
| `ss` / `ss2022` | [Shadowsocks](/docs/config/outbounds/shadowsocks/) |
| `hy2` | [Hysteria 2](/docs/config/outbounds/hysteria2/) |
| `tuic` | [TUIC](/docs/config/outbounds/tuic/) |
| `vless` | [VLESS](/docs/config/outbounds/vless/) |
| `lfp` | [LFP](/docs/config/outbounds/lfp/) |
| `anytls` | [AnyTLS](/docs/config/outbounds/anytls/) |
| `wireguard` | [WireGuard](/docs/config/outbounds/wireguard/) |
| `tailscale` | [Tailscale](/docs/config/outbounds/tailscale/) |
