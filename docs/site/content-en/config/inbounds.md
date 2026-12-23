---
title: inbounds
sidebar_position: 14
---

# inbounds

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

A list of inbound listeners. Required. Must not be empty. Unknown fields are rejected. `bind-address` is not allowed.

| `type` | Reference |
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
