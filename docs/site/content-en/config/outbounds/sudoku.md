---
title: Sudoku Outbound
sidebar_position: 9
---

# Sudoku Outbound

Connects to a [Sudoku](/docs/protocols/sudoku/) (v2 / `tsudoku/1`) server. Only Sudoku v2 (with `server-key`) is supported; `calibox-core convert` skips legacy Sudoku v1 nodes from Clash / Mihomo configs with an explicit warning.

```yaml
outbounds:
  - name: sudoku-out
    type: sudoku
    server: example.com
    port: 443
    private-key: '<user private key>'            # Or use user: alice from top-level users
    server-key: '<server public key>'
    # udp-mode: on                               # on | off | force. Default: on
    # conns: 2                                   # 1..64. Default: 2
    # padding-rate: 0.1                          # 0..1. Default: 0
    # table-type: prefer-ascii                   # prefer-ascii | prefer-entropy. Default: prefer-ascii
    # httpmask:
    #   enable: false                            # Default: false
    #   tls: true                                # Required when udp-mode is force (HTTP/3)
    #   host: cdn.example.com
    # tls:
    #   server-name: cdn.example.com
    # allow-udp: true                            # Default: true
    # tfo: off                                   # off | on | auto
    # dialer-proxy: front-hop
```

## Fields

**`server`**: `string` / **`port`**: `integer`

Server hostname or IP address and port (`1`–`65535`). With `httpmask`, `server` can be a CDN edge IP while `httpmask.host` sets the HTTP `Host` header and TLS SNI. Required.

**`private-key`**: `string`

The user's 43-character unpadded URL-safe Base64 private key (or reference `sudoku-key` via `user` from top-level [`users`](/docs/config/users/)). The server only stores the derived `credential`.

**`server-key`**: `string`

The server's 43-character unpadded URL-safe Base64 public key, verified during the X25519 handshake. Required.

**`udp-mode`**: `'on'` | `'off'` | `'force'`

Transport selection. Default value is `'on'`:

- `'on'`: TCP over the `tsumux` TCP session pool; UDP over native UDP (QUIC inside Sudoku datagrams).
- `'off'`: Both TCP and UDP over the `tsumux` TCP session pool (UDP over TCP).
- `'force'`: Both TCP and UDP over native UDP; when `httpmask` is enabled, sessions run over HTTP/3 (`httpmask.tls: true` required).

**`conns`**: `integer`

Maximum sessions in the `tsumux` pool (`1`–`64`, default `2`), dialed lazily on demand.

**`padding-rate`**: `number`

Uplink padding symbol rate in `[0, 1]`. Default value is `0`.

**`table-type`**: `'prefer-ascii'` | `'prefer-entropy'`

Wire byte layout. Default value is `'prefer-ascii'`. `'prefer-entropy'` uses the low-entropy ASCII layout for both the handshake and session data; the server detects either layout automatically.

**`httpmask`**: `object`

Optional HTTP tunnel (`httpht`):

- `enable` (`boolean`): Enable HTTP masking (defaults to `true` when the `httpmask` block is present).
- `tls` (`boolean`): Use HTTPS (HTTP/1.1, HTTP/2, or HTTP/3 under `udp-mode: force`). Default value is `false`.
- `host` (`string`, optional): `Host` / `:authority` header and default TLS SNI (`domain` or `domain:port`, without scheme or path).

**`tls`**: `object`

Client TLS verification options when `httpmask.tls` is `true`: `server-name`, `alpn`, `ca-file`, `ca`, `pin-sha256`, `client-cert-file`, `client-key-file`, `client-cert`, `client-key`, `ech-config`, `disable-sni`, and `disable-cert-verify`.

**`allow-udp`**: `boolean`

Allow UDP relay over this outbound. Default value is `true`.

**`tfo`**: `'off'` | `'on'` | `'auto'` / **`happy-eyeballs`**: `object` / **`tcp-congestion`**: `string`

TCP Fast Open, Happy Eyeballs, and TCP congestion control settings for outbound connections. Optional.
