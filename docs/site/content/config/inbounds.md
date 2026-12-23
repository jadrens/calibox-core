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

## 多个端口

任何入站都可以监听多个端口或地址：

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:1080/2000-2010'
  - name: dual
    type: socks5
    listen: ['127.0.0.1:1081', '[::1]:1081']
```

- `/` 分隔多个端口，`-` 表示范围．每个入站最多 `256` 个地址．
- 所有端口共用名称、用户和设置．在 `route` 中用 [`IN-PORT`](/docs/config/route/) 区分．
- `proxy.system-proxy` 使用第一个．
