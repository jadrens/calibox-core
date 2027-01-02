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

## `rate-limit`

```yaml
outbounds:
  - name: edge
    type: socks5
    server: proxy.example.org
    port: 1080
    rate-limit:
      tx: 20Mbps    # Upload
      rx: 100Mbps   # Download
```

Limits the total rate through this node. All its connections share it. Works with every type except `reject`. Traffic that passes the node because of [`dialer-proxy`](/docs/config/group/#dialer-proxy-allowed-dialer-group) counts too.

**`rate-limit.enable`**: `boolean`

Whether to limit the rate. Default value is `true`. `false` is the same as leaving out `rate-limit` and costs nothing.

**`rate-limit.tx`** / **`rate-limit.rx`**: `string`

The upload and download rate, such as `20Mbps` or `2.5MB`, from 1 KiB/s to 1 TiB/s. See [qos](/docs/config/qos/#rule-parameters) for the units. At least one is required. A direction without a rate is not limited.

- Downloads over the limit: UDP packets wait for about 20 ms at most and are then dropped. TCP loses nothing. It is read more slowly, and the receive window slows the peer down. Either way the peer sends less.
- Uploads over the limit: TCP is written more slowly. UDP queues up to 128 packets per flow, and newer ones are then dropped.
- After a pause, 0.1 seconds of traffic may pass at once.
- It counts the data of the applications without proxy protocol and IP headers, so the rate on the network interface is slightly higher.
- A node with a limit skips `splice(2)`, the DirTLS direct relay and forwarding in the kernel, and uses more CPU.
- DNS queries that the core itself sends directly are not limited.
- Use [qos](/docs/config/qos/) to limit by rule. If both are set, both apply.
