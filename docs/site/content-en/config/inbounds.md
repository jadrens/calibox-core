---
title: inbounds
sidebar_position: 14
---

# inbounds

```yaml
inbounds:                        # Required. At least one inbound
  - name: local-mixed            # Unique name, for IN-NAME rules. Required
    type: mixed                  # One of the types below. Required
    listen: '127.0.0.1:17897'    # IP:port, or a list. Several ports are possible. Required
    # interface-name: eth0       # Bind to one interface. Default: not bound
    # users:                     # Who may connect. The fields depend on the type
    #   - username: my-username  # For http, https, socks5 and mixed
    #     password: my-password  # Must not be empty
```

A list of inbound listeners. Required. Must not be empty. Unknown fields are rejected. `bind-address`, `routing-mark`, `rate-limit` and `dialer-proxy` are only for outbounds.

| `type` | Reference |
| --- | --- |
| `http` | [HTTP](/docs/config/inbounds/http/) |
| `https` | [HTTPS](/docs/config/inbounds/https/) |
| `socks5` | [SOCKS5](/docs/config/inbounds/socks5/) |
| `mixed` | [Mixed](/docs/config/inbounds/mixed/) |
| `tproxy` | [TPROXY](/docs/config/inbounds/tproxy/) |
| `ss` / `ss2022` | [Shadowsocks](/docs/config/inbounds/shadowsocks/) |
| `hy2` | [Hysteria 2](/docs/config/inbounds/hysteria2/) |
| `tuic` | [TUIC](/docs/config/inbounds/tuic/) |
| `vless` | [VLESS](/docs/config/inbounds/vless/), with REALITY and [DirTLS](/docs/protocols/dirtls/#turn-on-dirtls) |
| `lfp` | [LFP](/docs/config/inbounds/lfp/) |
| `anytls` | [AnyTLS](/docs/config/inbounds/anytls/) |
| `sudoku` | [Sudoku](/docs/config/inbounds/sudoku/) |
| `naive` | [NaiveProxy](/docs/config/inbounds/naive/) |
| `tsubasa` | [Tsubasa](/docs/config/inbounds/tsubasa/) |
| `wireguard` | [WireGuard](/docs/config/inbounds/wireguard/) |

## Several Ports

Every inbound can listen on several ports or addresses:

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:1080/2000-2010'
  - name: dual
    type: socks5
    listen: ['127.0.0.1:1081', '[::1]:1081']
```

- `/` separates ports, and `-` is a range. At most `256` addresses are allowed for one inbound.
- All ports share the name, the users and the settings. Use [`IN-PORT`](/docs/config/route/) in `route` to tell them apart.
- `proxy.system-proxy` uses the first one.
