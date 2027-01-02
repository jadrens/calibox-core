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
| `vless` | [VLESS](/docs/config/outbounds/vless/)，包括 REALITY 和 [DirTLS](/docs/protocols/dirtls/#qi-yong-dirtls) |
| `lfp` | [LFP](/docs/config/outbounds/lfp/) |
| `anytls` | [AnyTLS](/docs/config/outbounds/anytls/) |
| `sudoku` | [Sudoku](/docs/config/outbounds/sudoku/) |
| `naive` | [NaiveProxy](/docs/config/outbounds/naive/) |
| `tsubasa` | [Tsubasa](/docs/config/outbounds/tsubasa/) |
| `wireguard` | [WireGuard](/docs/config/outbounds/wireguard/) |
| `tailscale` | [Tailscale](/docs/config/outbounds/tailscale/) |

## 可传输的流量

每个出站有一个级别，表示它能传输哪些流量．高级别包含低级别的全部流量．

| 级别 | 流量 | 出站 |
| --- | --- | --- |
| `L4T` | TCP | `http`、`https`，以及设置了 `allow-udp: false` 的节点 |
| `L4UT` | TCP 和 UDP | `socks5`、`ss`、`ss2022`、`hy2`、`tuic`、`vless`、`anytls`、`sudoku`、`naive`、`tsubasa` |
| `L3` | TCP、UDP 和 ping | `direct`、`direct-lab`、`wireguard`、`tailscale`、`lfp` |

规则选中的出站级别不足时，该流量会被拒绝．见[何时检查规则](/docs/config/route/#he-shi-jian-cha-gui-ze)．

## `rate-limit`

```yaml
outbounds:
  - name: edge
    type: socks5
    server: proxy.example.org
    port: 1080
    rate-limit:
      tx: 20Mbps    # 上传
      rx: 100Mbps   # 下载
```

限制经过该节点的总速率，所有连接共用．`reject` 以外的类型都支持．通过 [`dialer-proxy`](/docs/config/group/#dialer-proxy-allowed-dialer-group) 经过该节点的流量也计算在内．

**`rate-limit.enable`**: `boolean`

是否限速．默认为 `true`．设为 `false` 与不写 `rate-limit` 相同，不增加任何开销．

**`rate-limit.tx`** / **`rate-limit.rx`**: `string`

上传和下载的速率，例如 `20Mbps` 或 `2.5MB`，范围为 1 KiB/s 到 1 TiB/s．单位写法见 [qos](/docs/config/qos/#规则参数)．至少填写一个，没有填写的方向不限速．

- 下载超出限制时，UDP 包最多排队约 20 毫秒，之后丢弃．TCP 不丢数据，而是放慢读取，由接收窗口让对方减速．两种方式都会让对方降低发送速率．
- 上传超出限制时，TCP 放慢写入；UDP 每条流最多排队 128 个包，之后丢弃新包．
- 空闲之后可以突发 0.1 秒的流量．
- 计算的是应用数据，不含代理协议和 IP 头，所以网卡上的速率会略高．
- 限速的节点不走 `splice(2)`、DirTLS 直通和内核转发，CPU 占用会高一些．
- 内核自己直连发出的 DNS 查询不受限制．
- 要按规则限速，请使用 [qos](/docs/config/qos/)．两者同时设置时都生效．
