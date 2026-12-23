---
title: outbounds
sidebar_position: 15
---

# outbounds

```yaml
outbounds:
  - name: corp-socks
    type: socks5
    server: proxy.example.org
    port: 1080
    interface-name: eth0
    bind-address: ['198.51.100.2', '2001:db8::2']
    routing-mark: 2026
    dialer-proxy: DIRECT
    allowed-dialer-group: [pool]
```

A list of outbound nodes. `DIRECT` and `REJECT` are always built in and can be overridden by name.

| `type` | Reference |
| --- | --- |
| `direct` | [Direct](/docs/config/outbounds/direct/) |
| `direct-lab` | [Direct Lab](/docs/config/outbounds/direct-lab/) |
| `reject` | [Reject](/docs/config/outbounds/reject/) |
| `http` | [HTTP](/docs/config/outbounds/http/) |
| `https` | [HTTPS](/docs/config/outbounds/https/) |
| `socks5` | [SOCKS5](/docs/config/outbounds/socks5/) |
| `ss` / `ss2022` | [Shadowsocks](/docs/config/outbounds/shadowsocks/) |
| `hy2` | [Hysteria 2](/docs/config/outbounds/hysteria2/) |
| `vless` | [VLESS](/docs/config/outbounds/vless/) |
| `wireguard` | [WireGuard](/docs/config/outbounds/wireguard/) |
| `tailscale` | [Tailscale](/docs/config/outbounds/tailscale/) |
