**`target`**: `string`

向陌生人展示的 HTTP/3 网站，填写 `host:port` 或本地端口．仅用于 `adtp-udp-quic`，可选．不能证明持有 PSK 的流量在 UDP 层转发到该网站，因此主动探测者看到的是它的证书．它应与客户端的 `sni` 是同一个网站，且必须支持 HTTP/3．省略时不回应陌生人．见 [`adtp-udp-quic` 的伪装](/docs/protocols/adtp/#adtp-udp-quic-de-wei-zhuang)．
