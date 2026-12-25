**`enable-tfo`**: `boolean`

是否把握手和首包数据放进 `SYN`，使新连接少用一个 RTT．仅用于 `adtp-ftcp-*`，两端都要开启．原理与限制见 [TCP Fast Open](/docs/protocols/adtp/#tcp-fast-open)．默认为 `false`．
