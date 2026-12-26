---
title: Tailscale 出站
sidebar_label: Tailscale
sidebar_position: 15.095
description: 加入 Tailscale 或 Headscale 网络，不需要创建网卡．
tag: outbounds
---

# Tailscale 出站

```yaml typical
outbounds:
  - name: tailnet
    type: tailscale
    auth-key: '<auth key>'

route:
  - DOMAIN-SUFFIX,ts.net,tailnet        # MagicDNS 名称
  - DST-IP-CIDR,100.64.0.0/10,tailnet   # 设备的 IPv4 地址
  - MATCH,DIRECT
```

```yaml full
outbounds:
  - name: tailnet                                      # 名称，不能重复．必填
    type: tailscale                                    # 必填
    auth-key: '<auth key>'                             # 默认：打开日志中的网址登录
    # hostname: calibox                                # 本设备的名称．默认：calibox
    # control-url: https://controlplane.tailscale.com  # 使用 Headscale 时填写．默认：Tailscale 的服务器
    # state-dir: ./tailscale/tailnet                   # 保存本设备的密钥．默认：data-dir 下的 tailscale/<name>
    # exit-node: home-server                           # 名称 | IP | auto:any．默认：无
    # enable-accept-routes: true                       # 使用其他设备的子网路由．默认：true
    # enable-ephemeral: false                          # 离线后很快删除本设备．默认：false
    # dns: ['tls://198.51.100.53']                     # 用于 tailnet 以外的域名．默认：见下文 dns
    # ca-file: ./certs/ca.pem                          # 内置根证书之外的 CA，用于 Headscale．默认：无
    # enable-udp: true                                 # 默认：true

    <!-- quote: yaml-dial -->

route:
  - DOMAIN-SUFFIX,ts.net,tailnet             # MagicDNS 名称
  - DST-IP-CIDR,100.64.0.0/10,tailnet        # 设备的 IPv4 地址
  - DST-IP-CIDR,fd7a:115c:a1e0::/48,tailnet  # 设备的 IPv6 地址
  - MATCH,DIRECT                             # 其余连接
```

作为一台独立设备加入 [Tailscale](https://tailscale.com) 或 [Headscale](https://headscale.net) 网络．它自带 TCP/IP 协议栈，不需要 root，不创建网卡或修改系统路由，也不需要安装 Tailscale 客户端．

| 功能 | 是否支持 |
| --- | --- |
| 访问其他设备的 TCP 和 UDP（IPv4、IPv6） | 支持 |
| MagicDNS 名称，如 `home`、`home.example.ts.net` | 支持 |
| 其他设备提供的子网路由 | 支持 |
| 出口节点（exit node） | 支持，Mullvad 出口节点除外 |
| 直连和中继（DERP） | 支持 |
| 使用认证密钥或在浏览器中登录 | 支持 |
| 其他设备主动连接本设备 | 不支持 |
| 作为出口节点或子网路由器 | 不支持 |
| ping | 支持 |
| Tailnet Lock | 不支持．不会校验其他设备的签名，本设备需要手动签名 |
| 设备中继（peer relay） | 不支持，改用 DERP |

首次使用该出站时才会登录，需要几秒钟．没有设备能到达目标地址时会报错，不会改为直连．因此请只把 tailnet 的流量路由到该出站，或者设置 `exit-node`．

> 警告：能使用该出站的人都能访问你的 tailnet．如果与他人共用代理，请通过 tailnet 的访问规则加以限制．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `tailscale`．

**`auth-key`**: `string`

将本设备加入 tailnet 的密钥，在 Tailscale 管理后台或通过 `headscale preauthkeys create` 创建．可选．

- 省略时，内核会在日志中以警告输出一个网址，打开后即可登录．登录之前，连接会失败，错误信息中包含同一网址．
- 只在设备尚未登录时使用．登录后不再需要，除非登录过期或设备被删除．

**`hostname`**: `string`

本设备在 tailnet 中的名称．默认为 `calibox`．最多 `63` 个字母、数字或连字符．

**`control-url`**: `string`

控制服务器的地址．默认为 `https://controlplane.tailscale.com`．使用 Headscale 时需要填写．`http://` 只应在可信的网络中使用，否则其他服务器可以冒充你的服务器．

**`state-dir`**: `string`

保存本设备密钥的目录，相对于配置文件．默认为 [`data-dir`](/docs/config/config/) 下的 `tailscale/<name>`．

- 请妥善保管：拿到 `tailscale.json` 的人可以冒充本设备．
- 删除该目录或修改 `control-url` 后，会作为新设备重新登录．
- 每个 Tailscale 出站必须使用不同的目录．不要在两台电脑上同时使用同一份副本．

**`exit-node`**: `string`

访问 tailnet 以外的地址时使用的设备．可选．省略时，访问这些地址会报错．

- 可以填写设备名称、完整名称、IP 或 `auto:any`．`auto:any` 会使用在线的出口节点，并优先选择中继较近的．
- 该设备必须已声明为出口节点，并经管理员批准．

**`enable-accept-routes`**: `boolean`

是否使用其他设备提供的子网路由，如 `192.168.1.0/24`．默认为 `true`．不会改动你的系统，哪些连接进入该出站由 [`route`](/docs/config/route/) 决定．

**`enable-ephemeral`**: `boolean`

本设备离线后，服务器是否很快将其删除．默认为 `false`．Headscale 会忽略该选项，请改用 `headscale preauthkeys create --ephemeral` 创建密钥．

**`dns`**: `字符串列表`

该出站收到不属于 tailnet 的域名时查询的 DNS 服务器．可选．语法与 [WireGuard 出站](/docs/config/outbounds/wireguard/)相同．

域名按以下顺序解析，使用第一个适用的来源：

1. tailnet 中的设备名称和 DNS 记录
2. tailnet 为该域名指定的服务器（split DNS）
3. `dns`
4. tailnet 的全局 DNS 服务器
5. 内核的 `dns.proxy-ns`

第 2 至 4 步的服务器，如果有设备或 `exit-node` 能到达，则通过 tailnet 访问，否则直接访问．

以上解析的前提是内核把域名而不是 IP 交给该出站．`fake-ip` 模式即是如此，`fake-ip-filter` 中的域名除外．使用 `redir-host` 时，请在 `dns.ns` 中加入 [`ts://<name>`](/docs/config/dns/#ts)，客户端就能得到设备的真实地址．

**`ca-file`**: `string`

PEM 文件，包含用于 `control-url` 及其中继的附加 CA，相对于配置文件．可选．仅在 Headscale 使用私有 CA 签发的证书时需要．

**`enable-udp`**: `boolean`

是否允许 UDP．默认为 `true`．设为 `false` 后也不能传输 ping．

**`interface-name`**: `string`

出站套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．

**`bind-address`**: `string` | `字符串列表`

出站使用的源地址．可选．可以填写一个单播 IP，也可以用 `[ipv4, ipv6]` 数组指定双栈地址．

只填写一个地址族时，会过滤掉其他地址族的目标地址．没有同族地址时返回 `AddrNotAvailable`．

**`routing-mark`**: `integer`

覆盖进程级的 `SO_MARK`．可选．取值范围为 `1–2147483647`．

**`dialer-proxy`**: `string`

用于连接控制服务器和中继的前置出站名或 `dialer` 组名．可选，省略时由本机直接拨号．不能填写 `null`．

设置后，所有流量都通过 TCP 中继传输，不会建立直连，因此前置出站不需要支持 UDP．

详见 [groups / 组](/docs/config/group/#dialer-proxy-yu-allowed-dialer-group)．

**`allowed-dialer-group`**: `字符串列表`

允许 `PUT /dialers/{name}` 切换到的 `dialer` 组白名单．可选，省略时允许全部 `dialer` 组．设为 `[]` 时禁止动态覆盖．不能填写 `null`．
