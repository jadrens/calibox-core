---
title: inbounds / 入站
sidebar_position: 14
---

# inbounds / 入站

```yaml
inbounds:
  - name: local-mixed
    type: mixed
    listen: '127.0.0.1:17897'
    interface-name: eth0
    users:
      - username: my-username
        password: my-password
```

`inbounds` 是必填的非空数组，定义所有入站监听器．遇到未知字段会报错，并且不接受 `bind-address`．

| `type` | 文档 |
| --- | --- |
| `http` | [HTTP](/docs/config/inbounds/http/) |
| `https` | [HTTPS](/docs/config/inbounds/https/) |
| `socks5` | [SOCKS5](/docs/config/inbounds/socks5/) |
| `mixed` | [Mixed](/docs/config/inbounds/mixed/) |
| `tproxy` | [TPROXY](/docs/config/inbounds/tproxy/) |
| `ss` / `ss2022` | [Shadowsocks](/docs/config/inbounds/shadowsocks/) |
| `hy2` | [Hysteria 2](/docs/config/inbounds/hysteria2/) |
| `vless` | [VLESS](/docs/config/inbounds/vless/) |
| `wireguard` | [WireGuard](/docs/config/inbounds/wireguard/) |
