**`psks`**: `字符串列表`

32 字节预共享密钥的列表，使用 64 位十六进制或 Base64 编码．`cipher` 不为 `none` 时至少填写一项．`cipher` 为 `none` 时可选，用于握手认证．

**`target`**: `string`

向陌生人展示的 HTTP/3 网站，填写 `host:port` 或本地端口．仅用于 `adtp-udp-quic`，可选．不能证明持有 PSK 的流量在 UDP 层转发到该网站，因此主动探测者看到的是它的证书．它应与客户端的 `sni` 是同一个网站，且必须支持 HTTP/3．省略时不回应陌生人．见 [`adtp-udp-quic` 的伪装](/docs/protocols/adtp/#adtp-udp-quic-de-wei-zhuang)．

**`allow-zero-rtt`**: `boolean`

是否接受客户端在握手完成前发送的数据．关闭后客户端在握手后重发，多用一个 RTT．默认为 `true`．

**`replay-window-ms` / `replay-cache-capacity`**: `integer`

握手防重放的时间窗口与缓存容量．默认分别为 `30000` 和 `65536`．时间窗口的取值范围为 `1–300000` 毫秒，缓存至少为 `16` 条．

**`allow-udp-fallback`**: `boolean`

是否在同一端口上兼收原生 `adtp-udp` 报文．默认为 `false`．仅用于 `adtp-ftcp-driver`．

**`max-paths`**: `integer`

单个客户端连接允许同时存在的已验证路径上限，取值范围 `1–8`，默认为 `8`．设为 `1` 可禁用多套接字与端口跳跃验证．
