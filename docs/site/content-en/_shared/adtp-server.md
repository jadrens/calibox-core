**`psks`**: `list of strings`

The 32-byte pre-shared keys, written as 64 hex characters or Base64. At least one is required when `cipher` is not `none`. With `none` they are optional and authenticate the handshake.

**`target`**: `string`

The HTTP/3 website to show to strangers, as `host:port` or a local port. Only valid for `adtp-udp-quic`. Optional. Traffic that does not prove knowledge of a PSK is relayed to it at UDP level, so an active prober sees its certificate. It should be the same website as the `sni` of the clients, and must support HTTP/3. Without it, strangers get no answer. See [The disguise of `adtp-udp-quic`](/docs/protocols/adtp/#the-disguise-of-adtp-udp-quic).

**`allow-zero-rtt`**: `boolean`

Whether to accept data that clients send before the handshake is complete. If not, they send it again afterwards, which takes one more RTT. Default value is `true`.

**`replay-window-ms` / `replay-cache-capacity`**: `integer`

The time window and cache size for handshake replay protection. The defaults are `30000` and `65536`. The time window is `1–300000` milliseconds, and the cache holds at least `16` entries.

**`allow-udp-fallback`**: `boolean`

Whether to also accept native `adtp-udp` packets on the same port. Default value is `false`. This option is only valid for `adtp-ftcp-driver`.

**`max-paths`**: `integer`

Maximum concurrent validated paths accepted per client connection (`1–8`, default `8`). Set to `1` to keep connections strictly single-path.
