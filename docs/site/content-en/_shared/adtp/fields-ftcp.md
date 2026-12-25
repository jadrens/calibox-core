**`enable-tfo`**: `boolean`

Whether to send the handshake and the first data inside the `SYN`, which saves one round trip on a new connection. Only for `adtp-ftcp-*`, and needed on both ends. See [TCP Fast Open](/docs/protocols/adtp/#tcp-fast-open) for how it works and its limits. Default value is `false`.
