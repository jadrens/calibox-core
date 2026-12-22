---
title: inbounds
sidebar_position: 14
---

# inbounds

```yaml
inbounds:
  - name: local-mixed
    type: mixed
    listen: '127.0.0.1:17897'
    interface-name: eth0
    users:
      - username: my-username
        password: my-password
```

A list of inbound listeners. Required. Must not be empty. Inbounds use `deny_unknown_fields`, so unknown fields are rejected. `bind-address` is not allowed.

| `type` | Reference |
| --- | --- |
| `http` / `https` / `socks5` / `mixed` / `tproxy` | Sections below |
| `ss` / `ss2022` | [Shadowsocks](#shadowsocks) |
| `hy2` | [Hysteria 2](#hysteria-2) |
| `vless` | [VLESS](#vless) |

## Common Fields

**`name`**: `string`

The name of the inbound. Required. It must be unique. It is referenced by `IN-NAME`, `proxy.tun.inbound` and `proxy.system-proxy.inbound`.

**`type`**: `string`

The protocol of the inbound. Required. Available values: `http`, `https`, `socks5`, `mixed`, `tproxy`, `ss`, `ss2022`, `hy2`, `vless`.

**`listen`**: `string`

The address to listen on, written as `IP:port`. Required. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1..=15` bytes long. Optional. Requires `CAP_NET_RAW`. Inbounds on different interfaces can use the same port.

**`users`**: \[[UserObject](#userobject)\]

The users allowed to connect. Optional. If not specified, authentication is disabled.

### UserObject

```yaml
inbounds:
  - # ...
    users:
      - username: my-username
        password: my-password
      - user: alice
      - user: { id: 7 }
```

**`username`**: `string`

The username, written inline. Cannot be used with `user`.

**`password`**: `string`

The password, written inline. Cannot be used with `user`.

**`user`**: `string` | `{ name: string }` | `{ id: string | uint64 }`

A reference to an entry in the top-level `users`.

## HTTP

```yaml
inbounds:
  - name: local-http
    type: http
    listen: '127.0.0.1:17890'
    users:
      - username: my-username
        password: my-password
```

An HTTP/1.1 and `CONNECT` proxy. TCP only. It returns `407` when authentication fails and `502` when dialing fails. It never falls back to a direct connection.

**`users`**: \[[UserObject](#userobject)\]

The users for Basic authentication. Optional. `username` cannot contain `:`.

## HTTPS

```yaml
inbounds:
  - name: local-https
    type: https
    listen: '127.0.0.1:17892'
    tls:
      cert: ./certs/fullchain.pem
      key: ./certs/key.pem
    users:
      - username: my-username
        password: my-password
```

An HTTP/1.1 and `CONNECT` proxy over TLS. TCP only. Of the HTTP, SOCKS5 and Mixed inbounds, only `type: https` accepts `tls`.

**`tls`**: [TlsObject](#tlsobject)

The certificate and private key of the server. Required.

**`users`**: \[[UserObject](#userobject)\]

The users for Basic authentication. Optional.

### TlsObject

```yaml
tls:
  cert: ./certs/fullchain.pem
  key: ./certs/key.pem
```

**`cert`**: `string`

The path of the PEM certificate chain. Required. Relative paths are resolved from the directory of the YAML file.

**`key`**: `string`

The path of the PEM private key. Required. Relative paths are resolved from the directory of the YAML file.

## SOCKS5

```yaml
inbounds:
  - name: local-socks
    type: socks5
    listen: '127.0.0.1:17891'
    users:
      - username: my-username
        password: my-password
```

A SOCKS5 proxy that supports TCP `CONNECT` and `UDP ASSOCIATE`. The handshake timeout is `30s`. Each control connection can have at most `64` UDP target sessions, and the idle timeout is `60s`.

**`users`**: \[[UserObject](#userobject)\]

The users for RFC 1929 authentication. Optional. `username` and `password` must be `1..=255` bytes long.

## Mixed

```yaml
inbounds:
  - name: local-mixed
    type: mixed
    listen: '127.0.0.1:17897'
    users:
      - username: my-username
        password: my-password
```

Accepts SOCKS5 and HTTP/1.1 on the same port. A connection whose first byte is `0x05` is handled as SOCKS5, and any other connection as HTTP/1.1.

**`users`**: \[[UserObject](#userobject)\]

The users allowed to connect. Optional. `username` must be `1..=255` bytes long and cannot contain `:`.

## TPROXY

```yaml
inbounds:
  - name: local-tproxy
    type: tproxy
    listen: '127.0.0.1:17899'
    enable-tcp: true
    enable-udp: true
    max-udp-sessions: 2048
    enable-endpoint-independent-nat: false
```

A transparent proxy that uses `IP_TRANSPARENT` / `IPV6_TRANSPARENT` and `IP_RECVORIGDSTADDR`. Linux and Android only. Requires `CAP_NET_ADMIN`.

> Note: The core does not create the matching `ip rule`, `ip route local 0.0.0.0/0 dev lo` and `nftables` `tproxy` rules. They must be maintained externally and must bypass `routing-mark`.

**`enable-tcp`**: `bool`

Whether to accept TCP. Default value is `true`. At least one of `enable-tcp` and `enable-udp` must be enabled.

**`enable-udp`**: `bool`

Whether to accept UDP. Default value is `true`. `SO_MARK` is set on reply sockets automatically. The pool holds at most `256` reply sockets.

**`max-udp-sessions`**: `usize`

The maximum number of UDP sessions. Default value is `2048`. Must be `>= 1`.

**`enable-endpoint-independent-nat`**: `bool`

Whether to use Fullcone NAT for UDP sessions whose target is an IP address and which connect directly. Default value is `false`.

## Shadowsocks

```yaml
inbounds:
  - name: local-ss
    type: ss
    listen: '127.0.0.1:17895'
    cipher: aes-128-gcm
    password: 'passwd'
    enable-udp: true
    enable-tfo: false

  - name: local-ss2022
    type: ss2022
    listen: '127.0.0.1:17896'
    cipher: 2022-blake3-aes-128-gcm
    password: '<Base64 key>'
```

`ss` is SIP004 AEAD and `ss2022` is SIP022. Both use the same fields. They differ only in the values of `cipher` and the format of `password`. See [Shadowsocks](/docs/protocols/shadowsocks/) for protocol details.

**`cipher`**: `string`

The encryption method. Required. The available values depend on `type`:

- `ss` standard ciphers: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`.
- `ss` ciphers specific to Calibox: `none`, `plain`, `chacha8-lite`, `chacha8-ietf-poly1305`, `chacha12-ietf-poly1305`.
- `ss2022` standard ciphers: `2022-blake3-aes-128-gcm` (16B key), `2022-blake3-aes-256-gcm` (32B key), `2022-blake3-chacha20-poly1305` (32B key).
- `ss2022` ciphers specific to Calibox, with a 16B or 32B key: `2022-blake3-none`, `2022-blake3-chacha8-lite`, `2022-blake3-chacha8-poly1305`, `2022-blake3-chacha12-poly1305`.

> Note: Ciphers specific to Calibox are not compatible with standard clients. They only work between two Calibox endpoints.

**`password`**: `string`

The shared password for `ss`, or the Base64 master key for `ss2022`. Cannot be used with `user`.

For `ss`, the password can be empty when `cipher` is `none` or `plain`. For `ss2022`, the key length must match `cipher`.

**`user`**: `string` | `object`

A reference to an entry in the top-level `users`. Optional. Cannot be used with `password`.

**`enable-udp`**: `bool`

Whether to enable UDP. Default value is `true`. When enabled, the inbound listens for native UDP on the same port and accepts UoT (UDP-over-TCP).

**`enable-tfo`**: `bool`

Whether to enable TCP Fast Open. Default value is `false`.

**`transport`**: [SsTransportObject](#sstransportobject)

The transport of the connection. If not specified, the default is `tcp`.

### SsTransportObject

```yaml
transport:
  type: tcp-plug-obfs
  config:
    mode: http
    host: cover.example.org
    uri: /
```

**`type`**: `string`

The type of the transport. Default value is `tcp`. Available values:

- `tcp`: native TCP.
- `tcp-plug-obfs`: the built-in simple-obfs. `config` accepts `mode` (`http` or `tls`, default `http`), `host` and `uri` (default `/`).
- `ws-plug-v2ray`: the built-in v2ray-plugin. `config` accepts `mode` (always `websocket`), `host`, `path` (default `/`), `tls` (default `false`), `certificate` and `private-key`. The last two are required when `tls: true`.
- `tcp-plug-sip003`: an external SIP003 plugin process. `config` accepts `plugin`, the executable, and `opts`, which is passed through `SS_PLUGIN_OPTIONS`. It does not support `interface-name`.
- `adtp-udp`, `adtp-ftcp-mimic`, `adtp-ftcp-tun`: carried over ADTP. See [ADTP](#adtp) for `config`.

**`config`**: `object` | `string`

The settings of the transport, which depend on `type`. Plugin transports also accept a SIP003 string separated by semicolons. It must be omitted for `tcp`.

## Hysteria 2

```yaml
inbounds:
  - name: local-hy2
    type: hy2
    listen: '0.0.0.0:443'
    users:
      - auth: 'user_1'
    enable-udp: true
    enable-zero-rtt: false
    hop-ports: '20000-20010'
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
    security:
      type: masque
      config:
        type: '404'
    quic:
      congestion: bbr
      bbr-profile: standard
```

A Hysteria 2 inbound, based on QUIC and HTTP3. It listens on UDP. See [Hysteria 2](/docs/protocols/hysteria2/) for protocol details.

**`users`**: `[object]`

The users allowed to connect. Required. Must not be empty. Each item is either an inline `auth: string` or a `user` reference to the top-level `users`.

**`enable-udp`**: `bool`

Whether to relay UDP over QUIC Datagrams. Default value is `true`.

**`udp-idle-timeout`**: `u64`

The idle timeout of UDP sessions, in seconds. Default value is `60`. The valid range is `2..=600`. `0` uses the default.

**`enable-zero-rtt`**: `bool`

Whether to accept 0-RTT from clients. Default value is `false`. When enabled, a client that holds a session ticket can send authentication and its first data together with the `ClientHello`.

**`hop-ports`**: `string`

Additional ports to listen on for port hopping, such as `'20000-20010'`. Optional. At most `256` sockets are allowed.

**`tls`**: [Hy2TlsObject](#hy2tlsobject)

The server certificates. Required.

**`security`**: [Hy2SecurityObject](#hy2securityobject)

The obfuscation or masquerade settings. Default value is `{ type: none }`.

**`quic`**: [QuicObject](#quicobject)

The QUIC congestion control and window settings. Optional.

### Hy2TlsObject

```yaml
tls:
  alpn: [h3]
  client-ca-file: ./certs/client-ca.pem
  certs:
    - cert-file: ./certs/fullchain.pem
      key-file: ./certs/key.pem
      server-names: [a.example.org, '*.a.example.org']
```

**`certs`**: `[object]`

The certificates of the server. Required. Must not be empty. Each item accepts these fields:

- `cert-file`, or `cert` with inline PEM lines.
- `key-file`, or `key` with inline PEM lines.
- `server-names`, which is optional. If not specified, the SAN or CN of the certificate is used.

An exact name is matched first, then a single-level wildcard. If neither matches, the first item is used.

**`alpn`**: `[string]`

The TLS ALPN list. Default value is `[h3]`.

**`client-ca-file` / `client-ca`**: `string` / `[string]`

The CA used to verify client certificates. Setting it enables mTLS. Optional. Only one of the two fields can be set.

### Hy2SecurityObject

```yaml
security:
  type: obfs
  config:
    type: salamander
    password: '<obfs password>'
```

**`type`**: `string`

The type of the security layer. Available values: `none`, `obfs`, `masque`. Default value is `none`.

- `obfs`: obfuscates packets. The client must use the same settings.
  - `config.type`: always `salamander`.
  - `config.password`: `4..=4096` bytes long.
  - `max-packet-size`: optional, in the range `1208..=65507`.
- `masque`: answers unauthenticated HTTP/3 requests with a decoy response. The values of `config.type` are:
  - `'404'`: always returns 404.
  - `string`: returns fixed text. Accepts `status-code` (default `200`), `headers` and `content`.
  - `file`: serves the static directory `dir`.
  - `proxy`: forwards requests to the upstream `url` (`http://`, `https://` or `unix:`). Also accepts `enable-rewrite-host`, `enable-x-forwarded` and `disable-cert-verify`.

### QuicObject

```yaml
quic:
  congestion: bbr
  bbr-profile: standard
  max-idle-timeout: 30
  keep-alive-period: 10
```

**`congestion`**: `string`

The congestion control algorithm. Available values: `bbr`, `cubic`, `reno`, `brutal`, `force-brutal`. Default value is `bbr`.

**`bbr-profile`**: `string`

The BBR profile. This option is only valid when `congestion` is set to `bbr`. Available values: `standard`, `aggressive`, `conservative`. Default value is `standard`.

**`brutal`**: `object`

The Brutal settings. This option is only valid when `congestion` is set to `brutal` or `force-brutal`. Accepts `up`, `down` (such as `64 Mbps`) and `disable-loss-compensation` (default `false`). `force-brutal` requires `up`.

**`cwnd`**: `u32`

The initial congestion window, in packets. Optional. The valid range is `4..=20000`. Cannot be used with `brutal` or `force-brutal`.

**`udp-mtu`**: `u16`

The UDP MTU. Optional. The valid range is `1200..=1452`. With Salamander, the upper bound is 8 lower.

**`init-stream-receive-window` / `max-stream-receive-window` / `init-connection-receive-window` / `max-connection-receive-window`**: `u64`

The initial and maximum receive windows of streams and connections, in bytes. Optional. `0` uses the default. Any other value must be `>= 16384`.

**`max-idle-timeout`**: `u64`

The idle timeout of the connection, in seconds. Default value is `30`. The valid range is `4..=120`.

**`keep-alive-period`**: `u64`

The keep-alive interval, in seconds. Default value is `10`. The valid range is `2..=60`. `0` disables keep-alive.

**`max-incoming-streams`**: `u64`

The maximum number of concurrent bidirectional streams the peer can open. Default value is `128`.

**`disable-path-mtu-discovery` / `disable-gso`**: `bool`

Whether to disable path MTU discovery or GSO. Default value is `false` for both.

**`disable-chrome-parrot`**: `bool`

Whether to disable the Chrome fingerprint. On the server it must be `true` or omitted, because the fingerprint only applies to clients.

## VLESS

```yaml
inbounds:
  - name: local-vless
    type: vless
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID>'
    transport:
      type: dirtls-reality-vision
      config:
        server-name: cover.example.org
        target: 'cover.example.org:443'
        private-key: '<X25519 private key>'
        splice-secret: '<shared splice secret>'
        short-ids: ['<short id>', '']
```

A VLESS inbound. It supports the DirTLS, standard REALITY, TLS, WS, WSS, XHTTP, raw TCP and ADTP transports. See [VLESS / DirTLS](/docs/protocols/dirtls/) for protocol details.

**`users`**: `[object]`

The users allowed to connect. Required. Must not be empty. Each item is either a `uuid` or a `user` reference.

With REALITY transports, an item can also set `transconf-override` to override `flow` and `vision-seed` for that user.

**`decryption`**: `string`

The inner encryption. Default value is `none`. Set it to `mlkem768x25519plus.<native|xorpub|random>....` for post-quantum encryption. In that case DirTLS splicing and `splice(2)` are not used.

**`enable-udp`**: `bool`

Whether to accept UDP over XUDP. Default value is `true`.

**`enable-tfo`**: `bool`

Whether to enable TCP Fast Open. Default value is `false`.

**`transport`**: [VlessServerTransportObject](#vlessservertransportobject)

The transport of the connection. If not specified, the default is raw `tcp`.

### VlessServerTransportObject

**`type`**: `string`

The type of the transport. Available values:

- `dirtls-reality-vision`: REALITY with DirTLS splicing and Vision. Requires `splice-secret`.
- `reality-vision`: standard Xray REALITY with Vision. `splice-secret` must be omitted.
- `tls`, `ws`, `wss`, `xhttp`, `tcp`: standard transports.
- `adtp-udp`, `adtp-ftcp-mimic`, `adtp-ftcp-tun`: see [ADTP](#adtp).

**`config`**: [RealityServerObject](#realityserverobject) | `object`

The settings of the transport. The fields depend on `type`:

- `tls`: the same as [Hy2TlsObject](#hy2tlsobject).
- `ws`: `path` (default `/`), `headers`, `max-early-data` (`1..=65536`), `early-data-header-name`.
- `wss`: the fields of `ws`, plus `tls`, which is required.
- `xhttp`: `host`, `path`, `mode` (`auto`, `packet-up`, `stream-up` or `stream-one`), `x-padding-*`, `session-id-*`, `sc-*`, `h2-params`, `tls`. The fields follow `xhttpSettings` in Xray. `tls` is optional. Without it the inbound uses plain h2c, which is suitable behind a reverse proxy.

### RealityServerObject

```yaml
config:
  flow: xtls-rprx-vision
  server-names: [cover.example.org]
  target: 'cover.example.org:443'
  private-key: '<X25519 private key>'
  splice-secret: '<shared splice secret>'
  short-ids: ['<short id>', '']
  max-time-diff: 60000
  xver: 0
  fallbacks:
    - name: cover.example.org
      dest: '127.0.0.1:8443'
  vision-seed:
    packets: 2
    scheme: ['0=128-256', 'stop=2']
  tcp-congestion:
    algorithm: bbr
    prefer: ebpf
    bbr-profile: standard
    warm-start: true
```

**`server-name` / `server-names`**: `string` / `[string]`

The SNIs borrowed from the target site that clients may use. Required. Only one of the two fields can be set.

**`target`**: `string`

The fallback target, which also serves as the certificate template. Required. Accepts `host:port`, a local port or a Unix socket.

**`private-key`**: `string`

The X25519 private key, in Base64URL. Required.

**`splice-secret`**: `string`

The shared splice secret. Required for `dirtls-reality-vision`. It must be omitted for `reality-vision`.

**`short-id` / `short-ids`**: `string` / `[string]`

The short IDs that clients may use. Only one of the two fields can be set. Each is a hex string of even length with `0..=16` characters. At most `16` items are allowed.

**`flow`**: `string`

The flow control mode. Optional. The only available value is `xtls-rprx-vision`.

**`mldsa65-seed`**: `string`

The 32-byte ML-DSA-65 seed, in Base64URL. Optional. It must differ from `private-key`.

**`max-time-diff`**: `u64`

The maximum difference between the client timestamp and the server time, in milliseconds. Optional.

**`ver-limit`**: `{ enable, min, max }`

The range of client versions to accept. Optional. Clients outside the range fall back to `target`.

**`xver`**: `u8`

The PROXY protocol version used when falling back to `target`. Available values: `0`, `1`, `2`. Default value is `0`.

**`fallbacks`**: `[object]`

Fallback targets selected by `name` (SNI), `alpn` and `path`. Optional. Each item also accepts `dest`, `xver`, and the rate limits `rxcap` and `txcap`. A rate limit contains `after`, `rate` and `burst-rate`.

**`vision-seed`**: [VisionSeedObject](#visionseedobject)

The Vision padding settings. Optional. Both transports support this option.

**`tcp-congestion`**: [TcpCongestionObject](#tcpcongestionobject)

TCP congestion control for each connection. Optional. If not specified, `dirtls-reality-vision` uses `algorithm: bbr` and `reality-vision` keeps the OS default. Both transports support this option.

### VisionSeedObject

```yaml
vision-seed:
  packets: 2
  regular-min: 8
  regular-max: 16
  long-min: 16
  long-max: 32
  delay-min-ms: 0
  delay-max-ms: 1
  interval-ms: 1
  scheme: ['0=128-256', '1=256', 'stop=2']
```

Sets the padding length and timing of the Vision handshake phase. It must be placed in `transport.config` or `users[].transconf-override`.

**`packets`**: `u8`

The number of packets in the padding phase. The maximum is `64`.

**`regular-min` / `regular-max`**: `u16`

The range of random padding for regular packets. The maximum is `2048`. `regular-max` defaults to `256`.

**`long-min` / `long-max`**: `u16`

The range of random padding for long packets. The maximum is `2048`. `long-max` defaults to `512`.

**`delay-min-ms` / `delay-max-ms`**: `u16`

The range of the random delay, in milliseconds. The maximum is `100`.

**`interval-ms`**: `u16`

The interval between fragments, in milliseconds. The maximum is `100`.

**`scheme`**: `[string]`

The frame sizes of each packet, written as `'<index>=<len>'` or `'<index>=<min>-<max>'`. `'stop=<N>'` sets the number of packets after which padding stops.

### TcpCongestionObject

```yaml
tcp-congestion:
  algorithm: bbr
  prefer: ebpf
  bbr-profile: standard
  warm-start: true
  bbr-overrides:
    warm-cwnd-cap: 768
    warm-rounds: 1

# Or fixed-rate Brutal
tcp-congestion:
  algorithm: brutal
  prefer: ebpf
  brutal-rate: 100 Mbps
  brutal-cwnd-gain: 2.0
```

Applies to the current TCP socket and never changes the global `sysctl`. Each side is configured independently. See `tools/tcp-cc/README.md` for building, loading and runtime tuning.

**`algorithm`**: `string`

The congestion control algorithm. Available values:

- `bbr`: the default on `dirtls-reality-vision`.
- `brutal`: sends at a fixed rate.
- `system`: does not override the OS setting. No other field is accepted.

**`prefer`**: `string`

Which implementation is tried first. Available values: `ebpf`, `kernel`. Default value is `ebpf`. The other implementation is used as the fallback. If neither is available, the OS default is kept.

The table lists the names in the order they are tried:

| `algorithm` | `prefer: ebpf` | `prefer: kernel` |
| --- | :---: | :---: |
| `bbr` | `cb_bbr*`, then `bbr` | `bbr`, then `cb_bbr*` |
| `brutal` | `cb_brutal`, then `brutal` | `brutal`, then `cb_brutal` |

**`bbr-profile`**: `string`

The BBR profile. This option is only valid with `algorithm: bbr`. Available values: `conservative`, `standard`, `aggressive`, `insane`. Default value is `standard`. The kernel `bbr` ignores it.

| Profile | TCP name | Startup pacing / cwnd | Stall rounds | Send warm cap (pkts) | RX-only warm cap (pkts) | Warm pacing / BDP | Max warm rounds |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `conservative` | `cb_bbr_cons` | `2.25 / 2` | `2` | `96` | `16` | `75% / 75%` | `3` |
| `standard` | `cb_bbr` | `2.77 / 2` | `3` | `384` | `32` | `100% / 100%` | `4` |
| `aggressive` | `cb_bbr_aggr` | `3.5 / 2.5` | `4` | `1536` | `64` | `100% / 100%` | `6` |
| `insane` | `cb_bbr_insane` | `5 / 3` | `5` | No profile cap | `96` | `125% / 125%` | `8` |

**`warm-start`**: `bool`

Whether to start from the peak rate learned from earlier connections. Default value is `true`. This option is only valid with `algorithm: bbr` on eBPF. Learned peaks are keyed by `(scope, net_gen, peer IP)`.

**`brutal-rate`**: `string` | `u64`

The target sending rate. Required for `algorithm: brutal`. The valid range is `500 Kbps..=1 Tbps`.

**`brutal-cwnd-gain`**: `f64`

The window gain for `algorithm: brutal`. Optional. Default value is `2.0`. The valid range is `0.5..=8.0`.

**`bbr-overrides`**: `object`

Overrides individual BBR parameters for each socket. Optional. This option is only valid with `algorithm: bbr` on eBPF. Omitted keys keep the value of the selected `bbr-profile`. An explicit `0` is applied as is. Unknown or duplicate keys cause an error.

The values are captured per socket. They do not change the shared profile table, and later `ctl.py set` calls do not affect them. Gain multipliers are limited to `16` and rounded to `1/256`. After rounding they must be `> 0`, except for `extra-acked-gain`.

| Group | Keys | Bounds / Notes |
| --- | --- | --- |
| Gains (8) | `startup-pacing-gain`, `startup-cwnd-gain`, `drain-gain`, `cwnd-gain`, `probe-up-gain`, `probe-down-gain`, `full-bw-thresh` | `0 < gain <= 16` (must be `> 0` after rounding) |
| Gain | `extra-acked-gain` | `0 <= gain <= 16` (can be `0` after rounding) |
| Model thresholds (6) | `full-bw-cnt` | `1..=255` (consecutive rounds without growth) |
| | `startup-loss-pct`, `loss-thresh-pct` | `0..=100` (loss percentage that triggers) |
| | `min-rtt-win-ms` | `1..=3600000` (min-RTT filter window, ms) |
| | `probe-rtt-ms` | `0..=60000` (ProbeRTT duration, ms) |
| | `cwnd-min-target` | `1..=65535` (minimum cwnd, packets) |
| Warm start (6) | `warm-cwnd-cap` | `0..=4294967295` (cap from send history, packets; `0` removes the profile cap) |
| | `warm-rx-cwnd-cap` | `0..=4294967295` (cap from receive history only, packets; `0` disables expansion) |
| | `warm-pacing-pct`, `warm-bdp-pct` | `0..=1000` (pacing / BDP percentage during warm start) |
| | `warm-rounds` | `0..=255` (maximum warm start rounds) |
| | `downgrade-pct` | `0..=100` (delivery ratio percentage for downgrading the peak) |

## ADTP

```yaml
inbounds:
  - name: vless-adtp
    type: vless
    listen: '0.0.0.0:8443'
    users:
      - uuid: '<UUID>'
    transport:
      type: adtp-ftcp-mimic
      config:
        cipher: none
        mode: fec
        dial: 0
        startup: normal
```

ADTP is a `transport` for `ss`, `ss2022` and `vless`, not a separate inbound type. This section describes the server side of `transport.config`. See [ADTP](/docs/protocols/adtp/) for protocol details.

**`transport.type`**: `string`

The carrier used by ADTP. Available values:

- `adtp-udp`: plain UDP. No privileges are required.
- `adtp-ftcp-mimic`: Fake-TCP with eBPF TCX/XDP. Requires `CAP_BPF`, `CAP_NET_ADMIN` and Linux 5.10+.
- `adtp-ftcp-tun`: Fake-TCP with a userspace TUN and `nf_tables` NAT. Requires `CAP_NET_ADMIN`.

**`cipher`**: `string`

The encryption method of ADTP. Default value is `none`, which avoids encrypting twice when the upper layer is already encrypted. Other available values: `auto`, `auto-fast`, `chacha20-poly1305`, `aes-128-gcm`, `chacha8-poly1305`, `chacha12-poly1305`, `chacha8-lite`.

**`psks`**: `[string]`

The 32-byte pre-shared keys, written as 64 hex characters or Base64. At least one is required when `cipher` is not `none`. With `none` they are optional and authenticate the handshake.

**`mode`**: `string`

How lost packets are recovered. Default value is `fec`. Available values:

- `fec`: forward error correction.
- `retransmit`: retransmission only.

**`dial`**: `i8`

The balance between residual loss and throughput. Default value is `0`. The valid range is `-100..=100`. Values `< 0` lower residual loss, and values `> 0` favor throughput. A non-zero value is only valid in `fec` mode.

**`startup`**: `string`

The startup preset of the local sender. Available values: `conservative`, `normal`, `aggressive`, `insane`. Default value is `normal`.

The preset is not negotiated with the peer. The client setting controls upload and the server setting controls download. In both `fec` and `retransmit` modes, presets other than `normal` require `congestion.algo` to be `auto` or `bbr3`, and `ml-startup: false`.

| Preset | Initial `cwnd` | Initial `pacing` | Growth per 4B ACKed | Send warm cap |
| --- | :---: | :---: | :---: | :---: |
| `conservative` | `12 KiB` | `32 MiB/s` | `50%` | `128 KiB` |
| `normal` | `24 KiB` | `64 MiB/s` | `175%` | `512 KiB` |
| `aggressive` | `48 KiB` | `128 MiB/s` | `250%` | `2 MiB` |
| `insane` | `96 KiB` | `256 MiB/s` | `400%` | Transport cap |

**`startup-overrides`**: `object`

Overrides individual startup parameters of the local sender. Optional. There are **22** fields in total. Omitted fields keep the value of the `startup` preset, and unknown keys cause an error.

This option requires `auto`/`bbr3` and `ml-startup: false`. `warm-cap-kib` must not be smaller than the final initial cwnd.

- 5 fields for both FEC and Retransmit: `initial-cwnd-kib` (`6..=1024`), `initial-pacing-mib-s` (`1..=1024`), `ack-growth-percent` (`1..=800`), `warm-cap-kib` (`6..=32768`), `probe-limit-percent` (`0..=400`, `0` disables it).
- 8 fields for `mode: fec` only: `fec-warm-percent` (`1..=100`), `fec-reopen-percent` (`100..=400`), `fec-slow-percent` (`1..=100`), `fec-slow-delay-us` (`1..=15000`), `fec-max-rounds` (`1..=64`), `fec-validation-rounds` (`1..=8`), `fec-validation-growth-percent` (`0..=100`), `fec-validation-cap-percent` (`100..=200`).
- 9 fields for `mode: retransmit` only: `retx-warm-percent` (`1..=100`), `retx-warm-bdp-percent` (`1..=200`), `retx-warm-cap-mb-s` (`1..=1024`), `retx-pacing-gain-percent` (`100..=800`), `retx-cwnd-gain-percent` (`100..=800`), `retx-progress-percent` (`101..=200`), `retx-stall-rounds` (`1..=32`), `retx-flight-limit-percent` (`0..=800`, `0` adds no cap), `retx-early-brake` (`bool`).

**`fec`**: `object`

The FEC settings. Optional. This option is only valid in `fec` mode. Fields:

- `codec`: `rlc-gf256`, `rs-block`, `xor-tail` or `none`. Default value is `rlc-gf256`.
- `policy`: `auto`, `fixed` or `off`. Default value is `auto`.
- `max-window`: the valid range is `1..=64`. Default value is `32`.
- `fixed-redundancy-bps`: default value is `2000`.
- `fixed-k` / `fixed-m`: only valid when `codec` is `rs-block` and `policy` is `fixed`.
- `recovery`: how redundancy is decided when `policy` is `auto`. Default value is `analytic`. Available values:
  - `analytic`: retransmission only while the sender is backlogged, and the `legacy` rule otherwise.
  - `legacy`: redundancy based on `dial` and the measured loss.
  - `delay-model`: retransmission only while backlogged, and a delay and overhead cost model otherwise.
  - `online`: `delay-model` with the redundancy price tuned at runtime.
  - `neural`: `delay-model` adjusted by a built-in neural network.
- `overhead-price-milli`: the price of redundancy in the cost model, in thousandths. Higher values send less redundancy. Default value is `250`. Used by `delay-model`, `online` and `neural`.
- `exogenous-delay-filter`: whether to exclude delay that does not respond to rate changes, such as Wi-Fi jitter, from the queue estimate. Default value is `true`.

**`congestion`**: `object`

The congestion control settings. Optional. This option is only valid in `retransmit` mode. Fields:

- `algo`: `auto`, `bbr3`, `copa`, `brutal-guarded` or `brutal`. Default value is `auto`.
- `warm-start`: whether to warm start from the local send history. Default value is `true`.
- `rx-warm-start`: whether to use the receive history of the reverse direction as a warm start hint. Default value is `true`.
- `ml-startup`: whether an ML model selects the startup tier dynamically. Default value is `false`. It is only valid with `auto`/`bbr3`, and it disables `startup-overrides`.
- `up-bps`, `down-bps`: the upload and download rates.
- `guard-delay-ms`: the valid range is `1..=5000`. Default value is `45`.

**`mtu`**: `{ initial, max }`

The initial and maximum MTU. Default value is `{ initial: 1380, max: 1460 }`.

**`allow-zero-rtt`**: `bool`

Whether to accept 0-RTT first packets from clients. Default value is `true`.

**`replay-window-ms` / `replay-cache-capacity`**: `u64`

The time window and cache size for handshake replay protection. The defaults are `30000` and `65536`.

**`allow-udp-fallback`**: `bool`

Whether to also accept native `adtp-udp` packets on the same port. Default value is `false`. This option is only valid for `adtp-ftcp-*`.

**`ebpf-iface` / `ebpf-object`**: `string`

The interface to attach to and the eBPF object to load. Optional. These options are only valid for `adtp-ftcp-mimic`. If not specified, the interface is detected from the routes and the object is `built-in`.

**`tun-name` / `tun-ip`**: `string`

The name of the dedicated TUN interface and its point-to-point CIDR. Optional. These options are only valid for `adtp-ftcp-tun`. If not specified, `100.127.x.1/30` is assigned automatically.

**`max-streams`**: `u32`

The maximum number of concurrent streams per connection. Default value is `256`.

**`max-datagram-size`**: `u16`

The maximum datagram size. Default value is `1200`.

**`keepalive-interval-sec` / `idle-timeout-sec`**: `u64`

The keepalive interval and the idle timeout, in seconds. The defaults are `15` and `120`.

**`path-cache-capacity` / `path-cache-ttl-secs`**: `u64`

The capacity and TTL of the path profile cache, which is keyed by peer IP. The TTL is in seconds. The defaults are `256` and `1800`. FEC profiles expire after the TTL.

**`algo-switch-caps`**: `u8`

The capability bitmask for dynamic algorithm negotiation. Default value is `7`.

**`supported-versions`**: `[u16]`

The ADTP protocol versions accepted during negotiation. Default value is `[1]`.

**`perf`**: `object`

Window and pool settings for this node. Optional. They override the values from the global `perf`.
