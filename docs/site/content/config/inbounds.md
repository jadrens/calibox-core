---
title: inbounds / 入站
sidebar_position: 14
---

# inbounds / 入站

```yaml
inbounds:                        # 必填，至少一个入站
  - name: local-mixed            # 名称，不能重复，供 IN-NAME 规则引用．必填
    type: mixed                  # 下表中的一种类型．必填
    listen: '127.0.0.1:17897'    # IP:port 或列表，可以写多个端口．必填
    # interface-name: eth0       # 绑定网卡．默认：不绑定
    # users:                     # 允许连接的用户，字段取决于类型
    #   - username: my-username  # 用于 http、https、socks5 和 mixed
    #     password: my-password  # 不能为空
```

入站监听器列表．必填，不能为空．遇到未知字段会报错．`bind-address`、`routing-mark`、`rate-limit` 和 `dialer-proxy` 只能用于出站．

| `type` | 文档 |
| --- | --- |
| `http` | [HTTP](/docs/config/inbounds/http/) |
| `https` | [HTTPS](/docs/config/inbounds/https/) |
| `socks5` | [SOCKS5](/docs/config/inbounds/socks5/) |
| `mixed` | [Mixed](/docs/config/inbounds/mixed/) |
| `tproxy` | [TPROXY](/docs/config/inbounds/tproxy/) |
| `ss` / `ss2022` | [Shadowsocks](/docs/config/inbounds/shadowsocks/) |
| `hy2` | [Hysteria 2](/docs/config/inbounds/hysteria2/) |
| `tuic` | [TUIC](/docs/config/inbounds/tuic/) |
| `vless` | [VLESS](/docs/config/inbounds/vless/)，包括 REALITY 和 [DirTLS](/docs/protocols/dirtls/#qi-yong-dirtls) |
| `lfp` | [LFP](/docs/config/inbounds/lfp/) |
| `anytls` | [AnyTLS](/docs/config/inbounds/anytls/) |
| `sudoku` | [Sudoku](/docs/config/inbounds/sudoku/) |
| `naive` | [NaiveProxy](/docs/config/inbounds/naive/) |
| `tsubasa` | [Tsubasa](/docs/config/inbounds/tsubasa/) |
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
