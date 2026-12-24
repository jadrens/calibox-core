**`psk`**: `string`

The 32-byte pre-shared key, written as 64 hex characters or Base64. Required when `cipher` is not `none`, and optional otherwise.

**`server-addr`**: `string`

Connects to this `IP:port` instead of `server` and `port`. Optional.

**`bind-addr`**: `string`

The local address and source port to bind to. Optional.

**`enable-zero-rtt`**: `boolean`

Whether to send data in 0-RTT first packets. Default value is `true`.

**`max-pool-connections`**: `integer`

The number of underlying ADTP connections in the pool. Default value is `1`.

**`handshake-timeout-ms`**: `integer`

The handshake timeout, in milliseconds. Default value is `5000`. Must be `>= 100`.

**`protocol-version`**: `integer`

The ADTP protocol version. Default value is `2`. Both ends must use the same version. Version 1 is no longer supported.

> Tip: [`config.on-unprivileged`](/docs/config/config/#config-on-unprivileged) controls what happens without privileges. The node can fail, fall back to `adtp-udp`, fall back to TCP, or be disabled.
