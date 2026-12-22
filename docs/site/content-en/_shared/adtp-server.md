**`psks`**: `list of strings`

The 32-byte pre-shared keys, written as 64 hex characters or Base64. At least one is required when `cipher` is not `none`. With `none` they are optional and authenticate the handshake.

**`allow-zero-rtt`**: `boolean`

Whether to accept 0-RTT first packets from clients. Default value is `true`.

**`replay-window-ms` / `replay-cache-capacity`**: `integer`

The time window and cache size for handshake replay protection. The defaults are `30000` and `65536`.

**`allow-udp-fallback`**: `boolean`

Whether to also accept native `adtp-udp` packets on the same port. Default value is `false`. This option is only valid for `adtp-ftcp-*`.
