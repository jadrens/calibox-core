---
title: LFP 入站
sidebar_label: LFP
sidebar_position: 14.085
description: LFP 服务端，由内核转发 IP 数据包．
tag: inbounds
---

# LFP 入站

```yaml typical
inbounds:
  - name: local-lfp
    type: lfp
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID>'
    transport:
      type: reality
      config:
        server-names: [cover.example.org]
        target: 'cover.example.org:443'       # 其他访问者看到的网站
        private-key: '<X25519 private key>'
        short-ids: ['<short id>']
```

```yaml full
inbounds:
  - name: local-lfp                             # 名称，不能重复．必填
    type: lfp                                   # 必填
    listen: '0.0.0.0:443'                       # IP:port 或列表．必填
    # interface-name: eth0                      # 绑定网卡．默认：不绑定
    users:                                      # 至少一个
      - uuid: '<UUID>'                          # 不能重复
      # - user: alice                           # 或引用顶层 users
    # pool: [10.213.0.0/16]                     # 隧道使用的内网地址．默认：[10.213.0.0/16]
    # allow-private: false                      # 允许客户端访问服务端的内网．默认：false
    # unsent-buffer: 48KiB                      # 套接字中未发送的数据，4KiB-4MiB．默认：48KiB

    transport:                                  # 与 VLESS 入站相同．必填
      type: reality
      config:
        server-names: [cover.example.org]
        target: 'cover.example.org:443'
        private-key: '<X25519 private key>'
        short-ids: ['<short id>']
        # fallbacks:                            # 设置后，uuid 错误的连接也会回落．默认：[]
        #   - dest: '127.0.0.1:8443'
```

LFP 服务端．直连的 IP 数据包由内核转发，LFP 自己不终结 TCP 连接，因此网站测得的 TCP 延迟与 TLS 延迟一致．原理见 [LFP](/docs/protocols/lfp/)．

需要 Linux 5.2 及以上、`/dev/net/tun` 和 `CAP_NET_ADMIN`．启动时创建网卡 `lfp0`，添加 nftables 表 `calibox_lfp0`，并开启系统的 IP 转发．停止后全部恢复．

> 注意：如果系统的防火墙默认禁止转发，例如安装了 Docker 或启用了 `ufw`，需要放行 `lfp0`：`iptables -I FORWARD -i lfp0 -j ACCEPT` 和 `iptables -I FORWARD -o lfp0 -j ACCEPT`．

**`name`**: `string`

入站名称．必填，不能重复．

**`type`**: `string`

必填，填写 `lfp`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．可以写[多个端口](/docs/config/inbounds/#duo-ge-duan-kou)．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．不影响转发时使用的网卡．

**`users`**: `对象列表`

用户列表．必填，不能为空．每一项填写 `uuid`，或者用 `user` 引用顶层 [`users`](/docs/config/users/)，使用其 `uuid`．同一个 UUID 可以同时用于多台设备．

**`transport`**: `object`

传输方式及其参数．必填．支持 `reality`、`tls`、`ws`、`wss`、`xhttp`、`tcp` 和所有 `adtp-*`，写法与 [VLESS 入站](/docs/config/inbounds/vless/#transport)相同．

- `reality` 不能设置 `flow` 和 `ext`（它们只用于 VLESS）；`adtp-udp-quic` 和 `adtp-ftcp-tls` 支持 `transport.config.http-target`．
- LFP 自身不加密．`tcp` 和 `ws` 只应放在可信网络或加密的反向代理之后．

**`pool`**: `字符串列表`

隧道使用的内网地址段．默认为 `[10.213.0.0/16]`．填写一个 IPv4 网段，最多再加一个 IPv6 网段．不能与服务端直接连接的网络重叠，否则无法启动．前缀长度至少为 `8`．

需要 IPv6 时加上一个 IPv6 网段，例如 `[10.213.0.0/16, 'fd00:10::/64']`，服务端也必须能访问 IPv6．此时还会开启 IPv6 转发，并把值为 `1` 的 `accept_ra` 改为 `2`，避免服务端丢失自己的 IPv6 地址．

**`allow-private`**: `boolean`

是否允许客户端访问服务端所在的内网．默认为 `false`．无论如何设置，客户端都不能访问服务端本机、其他客户端和 `169.254.0.0/16`．

**`unsent-buffer`**: `string` 或 `integer`

外层 TCP 套接字中最多保留的未发送数据，影响下载．默认为 `48KiB`，取值范围为 `4KiB–4MiB`．不写单位时为字节数．

线路占满时，值越小，新连接的延迟越低．值太小时，高速线路可能达不到最高速度，可以改为 `128KiB` 或更大．另一个方向由[客户端](/docs/config/outbounds/lfp/)的同名选项决定．仅在 Linux 和 Android 上生效，对使用 UDP 的传输无效．

## 流量去向

每条连接的第一个数据包按 [`route`](/docs/config/route/) 选择出站：

| 选中的出站 | 处理方式 |
| --- | --- |
| `DIRECT`，以及没有设置网卡、源地址、`routing-mark` 和 `tcp-congestion` 的 `direct` | 由内核直接转发原始数据包，不终结连接 |
| `wireguard` 和 `lfp` | TCP 数据包直接送入该隧道，只改写地址和端口，不终结连接．UDP 和 ping 按下一行处理 |
| 其他 | 先还原成 TCP 连接和 UDP 会话，再交给该出站，与 [TUN](/docs/config/tun/) 相同．网站测得的 TCP 延迟与 TLS 延迟不再一致 |

[`qos`](/docs/config/qos/) 对该连接生效，或选中的 `load-balance` 组使用 `round-robin` 或 `sticky-sessions` 时，总是按最后一行处理．设置了 `traffic-limit` 的用户也是如此．

第一个数据包只有目标 IP，没有域名．开启 [`sniffer`](/docs/config/sniffer/) 后，需要嗅探的 TCP 和 UDP 按最后一行处理，域名规则和协议规则都能命中：

- `override-dest: true`（默认）：嗅探端口上的所有连接．
- `override-dest: false`：只有规则需要域名或协议才能判断的连接．把 IP 规则和端口规则放在前面，可以让更多连接留在内核．

没有开启时，域名规则只有在服务端的 `dns` 解析过该域名时才会命中．ping 按规则选择出站，不需要设置 `forward-icmp`．

开启 `mitm` 时，所有 TCP 都按最后一行处理．开启 `hijack-dns` 时，发往端口 53 的流量也是如此．

所有 TCP 和 UDP 都计入流量统计，并显示在连接列表中．前两行按数据包大小计算，包含 IP 头和重传．ping 和其他协议不计入．

## 未知用户

`uuid` 不正确时，服务端的处理取决于 `transport`：

| `transport` | 处理方式 |
| --- | --- |
| 设置了 `fallbacks` 的 `reality` | 转发到匹配的回落目标 |
| 其他 | 回复拒绝，然后断开 |

只有 `target` 而没有 `fallbacks` 的 `reality` 属于后者．没有通过 REALITY 验证的连接始终转发到 `target`．
