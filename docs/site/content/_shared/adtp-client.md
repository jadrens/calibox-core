**`psk`**: `string`

32 字节的预共享密钥．`cipher` 不为 `none` 时必填，其余情况可选．

**`bind-addr`**: `string`

本地绑定的地址与源端口．可选．

**`enable-zero-rtt`**: `boolean`

客户端是否发送 0-RTT 首包．默认为 `true`．

**`max-pool-connections`**: `integer`

底层 ADTP 连接池的并发连接数．默认为 `1`．

**`handshake-timeout-ms`**: `integer`

握手超时，单位为毫秒．默认为 `5000`，必须 `>= 100`．

**`protocol-version`**: `integer`

ADTP 协议版本号．默认为 `1`．

> 提示：客户端没有特权时，可以通过 [`config.on-unprivileged`](/docs/config/config/#config-on-unprivileged) 选择报错、回落到 `adtp-udp`、回落到 TCP 或禁用该节点．
