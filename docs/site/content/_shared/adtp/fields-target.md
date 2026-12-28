**`target`**: `string`

向陌生人展示的真实网站，填写 `host:port` 或本地端口（不能指向监听端口自身）．用于 `adtp-udp-quic`（可选，目标需支持 HTTP/3；省略时不回应陌生人）和 `adtp-ftcp-tls`（必填，目标需支持 TLS 1.3；不能通过认证、重放、非 TLS 或迟迟收不齐握手的 TCP 连接从第 0 字节起原样转发到该地址，服务端还会探测它 `ServerHello` 之后的记录个数与长度）．它应与客户端的 `sni` 是同一个网站．见 [`adtp-udp-quic` 的伪装](/docs/protocols/adtp/#adtp-udp-quic-de-wei-zhuang) 与 [`adtp-ftcp-tls` 的伪装](/docs/protocols/adtp/#adtp-ftcp-tls-de-wei-zhuang)．
