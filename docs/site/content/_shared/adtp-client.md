**`psk`**: `string`

32 字节的预共享密钥，使用 64 位十六进制或 Base64 编码．`cipher` 不为 `none` 时必填，其余情况可选．

**`sni`**: `string`

伪装的 ClientHello 中的服务器名．仅用于 `adtp-udp-quic`，且必填．线路上的观察者能看到它．

**`server-addr`**: `string`

连接到该 `IP:port`，不使用 `server` 和 `port`．可选．

**`bind-addr`**: `string`

本地绑定的地址与源端口．可选．

**`enable-zero-rtt`**: `boolean`

是否在握手完成前发送首包数据，使新连接少用一个 RTT．只包括以 TLS `ClientHello` 开头的流和 UDP 数据报，原因见[首包数据](/docs/protocols/adtp/#shou-bao-shu-ju-0-rtt)．默认为 `true`，在 `adtp-udp-quic` 上默认为 `false`，因为它会改变[连接的外形](/docs/protocols/adtp/#adtp-udp-quic-de-wei-zhuang)．

**`max-pool-connections`**: `integer`

底层 ADTP 连接池的并发连接数．默认为 `1`．

**`sockets`**: `integer`

单个 ADTP 连接同时使用的本地载体套接字数，取值范围 `1–8`，默认为 `1`．各套接字的五元组不同，可能走不同路由，每条路径单独做拥塞控制．同时支持 `adtp-udp`、`adtp-udp-obfs`、`adtp-udp-quic` 与 `adtp-ftcp-*`（`driver` / `tun` / `raw`）．启用大于 `1` 时要求 `bind-addr` 省略端口或使用 `0`（`adtp-ftcp-tun` 还要求自动分配 `tun-name` 与 `tun-ip`）．

**`hop-interval-sec`**: `integer`

端口跳跃轮换间隔（秒），`0` 表示关闭，或取值 `5–3600`．默认为 `0`．同时支持 `adtp-udp`、`adtp-udp-obfs`、`adtp-udp-quic` 与 `adtp-ftcp-*`．每次轮换先在后台建立并验证新路径（Fake-TCP 载体先完成三次握手与 `PathChallenge`/`PathResponse`），再切换过去，旧五元组继续接收 6 秒，实现零丢包切换．

**`hop-ports`**: `string`

可选的目的端口集合（如 `'8443,20000-20100'`），用于多套接字与端口跳跃时在 `server-addr` 同一 IP 上切换目标端口．需要同时设置 `hop-interval-sec >= 5` 或 `sockets > 1`．

**`handshake-timeout-ms`**: `integer`

握手超时，单位为毫秒．默认为 `5000`，必须 `>= 100`．

**`protocol-version`**: `integer`

ADTP 协议版本号．默认为 `2`．两端必须使用相同的版本，版本 1 已不再支持．

> 提示：客户端没有特权时，可以通过 [`config.on-unprivileged`](/docs/config/config/#config-on-unprivileged) 选择报错、回落到 `adtp-udp`、回落到 TCP 或禁用该节点．
