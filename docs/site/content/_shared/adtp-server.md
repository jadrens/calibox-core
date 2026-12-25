**`psks`**: `字符串列表`

32 字节预共享密钥的列表，使用 64 位十六进制或 Base64 编码．`cipher` 不为 `none` 时至少填写一项．`cipher` 为 `none` 时可选，用于握手认证．

**`allow-zero-rtt`**: `boolean`

是否接受客户端在握手完成前发送的数据．关闭后客户端在握手后重发，多用一个 RTT．默认为 `true`．

**`replay-window-ms` / `replay-cache-capacity`**: `integer`

握手防重放的时间窗口与缓存容量．默认分别为 `30000` 和 `65536`．时间窗口的取值范围为 `1–300000` 毫秒，缓存至少为 `16` 条．

**`allow-udp-fallback`**: `boolean`

是否在同一端口上兼收原生 `adtp-udp` 报文．默认为 `false`．仅用于 `adtp-ftcp-driver`．

**`max-paths`**: `integer`

单个客户端连接允许同时存在的已验证路径上限，取值范围 `1–8`，默认为 `8`．设为 `1` 可禁用多套接字与端口跳跃验证．
