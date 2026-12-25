**`target`**: `string`

The HTTP/3 website to show to strangers, as `host:port` or a local port. Only valid for `adtp-udp-quic`. Optional. Traffic that does not prove knowledge of a PSK is relayed to it at UDP level, so an active prober sees its certificate. It should be the same website as the `sni` of the clients, and must support HTTP/3. Without it, strangers get no answer. See [The disguise of `adtp-udp-quic`](/docs/protocols/adtp/#the-disguise-of-adtp-udp-quic).
