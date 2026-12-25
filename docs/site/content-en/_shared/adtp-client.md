**`psk`**: `string`

The 32-byte pre-shared key, written as 64 hex characters or Base64. Required when `cipher` is not `none`, and optional otherwise.

**`sni`**: `string`

The server name in the ClientHello of the disguise. Only valid for `adtp-udp-quic`, where it is required. An observer on the path can see it.

**`server-addr`**: `string`

Connects to this `IP:port` instead of `server` and `port`. Optional.

**`bind-addr`**: `string`

The local address and source port to bind to. Optional.

**`enable-zero-rtt`**: `boolean`

Whether to send data before the handshake is complete, which saves a new connection one RTT. This only applies to streams that start with a TLS `ClientHello` and to UDP datagrams, see [Data in the First Flight](/docs/protocols/adtp/#data-in-the-first-flight-0-rtt). Default value is `true`. On `adtp-udp-quic` it is `false`, because the option changes [what the connection looks like](/docs/protocols/adtp/#the-disguise-of-adtp-udp-quic).

**`max-pool-connections`**: `integer`

The number of underlying ADTP connections in the pool. Default value is `1`.

**`sockets`**: `integer`

Concurrent local carrier sockets per ADTP connection (`1–8`, default `1`). Each socket has its own 5-tuple, which may take its own route, and its own congestion control. Works with `adtp-udp`, `adtp-udp-obfs`, `adtp-udp-quic` and `adtp-ftcp-*` (`driver`, `tun`, `raw`). Values above `1` require an ephemeral `bind-addr` port (`0` or omitted), and automatic `tun-name`/`tun-ip` on `adtp-ftcp-tun`.

**`hop-interval-sec`**: `integer`

Optional port-hopping rotation interval in seconds (`0` disables, or `5–3600`). Default value is `0`. Works with `adtp-udp`, `adtp-udp-obfs`, `adtp-udp-quic` and `adtp-ftcp-*`. Each hop binds and pre-validates a fresh path in the background (completing Fake-TCP 3-way handshake and `PathChallenge`/`PathResponse`) before switching over. The old 5-tuple is still accepted for 6 seconds, so the cutover loses nothing.

**`hop-ports`**: `string`

Optional destination port list or ranges (e.g. `'8443,20000-20100'`) on the same server IP for multi-socket and port-hopping. Requires `hop-interval-sec >= 5` or `sockets > 1`.

**`handshake-timeout-ms`**: `integer`

The handshake timeout, in milliseconds. Default value is `5000`. Must be `>= 100`.

**`protocol-version`**: `integer`

The ADTP protocol version. Default value is `2`. Both ends must use the same version. Version 1 is no longer supported.

> Tip: [`config.on-unprivileged`](/docs/config/config/#config-on-unprivileged) controls what happens without privileges. The node can fail, fall back to `adtp-udp`, fall back to TCP, or be disabled.
