---
title: outbounds
sidebar_position: 15
---

# outbounds

```yaml
outbounds:                                      # Default: [], only DIRECT and REJECT
  - name: corp-socks                            # Unique name, used in rules and groups. Required
    type: socks5                                # One of the types below. Required
    server: proxy.example.org                   # Domain or IP of the server. Required, except for some types
    port: 1080                                  # Port of the server, 1-65535
    <!-- quote: yaml-dial -->
```

A list of outbound nodes. `DIRECT` and `REJECT` are built in and always available to rules, groups and `dialer-proxy`. A node with the same name replaces them.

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
| `tuic` | [TUIC](/docs/config/outbounds/tuic/) |
| `vless` | [VLESS](/docs/config/outbounds/vless/), with REALITY and [DirTLS](/docs/protocols/dirtls/#turn-on-dirtls) |
| `lfp` | [LFP](/docs/config/outbounds/lfp/) |
| `anytls` | [AnyTLS](/docs/config/outbounds/anytls/) |
| `sudoku` | [Sudoku](/docs/config/outbounds/sudoku/) |
| `naive` | [NaiveProxy](/docs/config/outbounds/naive/) |
| `tsubasa` | [Tsubasa](/docs/config/outbounds/tsubasa/) |
| `wireguard` | [WireGuard](/docs/config/outbounds/wireguard/) |
| `tailscale` | [Tailscale](/docs/config/outbounds/tailscale/) |

## Traffic levels

Each outbound has a level that says which traffic it can carry. A level includes everything below it.

| Level | Traffic | Outbounds |
| --- | --- | --- |
| `L4T` | TCP | `http`, `https`, and nodes with `allow-udp: false` |
| `L4UT` | TCP and UDP | `socks5`, `ss`, `ss2022`, `hy2`, `tuic`, `vless`, `anytls`, `sudoku`, `naive`, `tsubasa` |
| `L3` | TCP, UDP and pings | `direct`, `direct-lab`, `wireguard`, `tailscale`, `lfp` |

Traffic is refused if the outbound chosen by the rules has too low a level. See [When Rules Are Checked](/docs/config/route/#when-rules-are-checked).
