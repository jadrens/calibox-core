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

Required non-empty list of inbound listeners. All inbounds enforce `deny_unknown_fields` and forbid `bind-address`.

| `type` | Reference |
| --- | --- |
| `http` / `https` / `socks5` / `mixed` / `tproxy` | Sections below |
| `ss` / `ss2022` | [Shadowsocks](#shadowsocks) |
| `hy2` | [Hysteria 2](#hysteria-2) |
| `vless` | [VLESS](#vless) |
| `adtp-*` | [ADTP](#adtp) |

## Common Fields

**`name`**: `string`

Required unique identifier referenced by `IN-NAME`, `proxy.tun.inbound`, and `proxy.system-proxy.inbound`.

**`type`**: `string`

Required protocol: `http` | `https` | `socks5` | `mixed` | `tproxy` | `ss` | `ss2022` | `hy2` | `vless`.

**`listen`**: `string`

Required `IP:port`. Ports `< 1024` require `CAP_NET_BIND_SERVICE`.

**`interface-name`**: `string`

Optional `1..=15` byte interface name for `SO_BINDTODEVICE` (`CAP_NET_RAW`). Distinct interfaces may share the same port.

**`users`**: \[[UserObject](#userobject)\]

Optional authentication list; unauthenticated when omitted.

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

Inline username (mutually exclusive with `user`).

**`password`**: `string`

Inline password (mutually exclusive with `user`).

**`user`**: `string` | `{ name: string }` | `{ id: string | uint64 }`

Reference to a top-level `users` entry.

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

HTTP/1.1 and `CONNECT` proxy (TCP only). Returns `407` on auth failure and `502` on dial failure (never falls back to direct).

**`users`**: \[[UserObject](#userobject)\]

Optional Basic auth list (`username` cannot contain `:`).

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

TLS-wrapped HTTP/1.1 and `CONNECT` proxy (TCP only). Only `type: https` accepts `tls`.

**`tls`**: [TlsObject](#tlsobject)

Required server certificate and private key.

**`users`**: \[[UserObject](#userobject)\]

Optional Basic auth list.

### TlsObject

```yaml
tls:
  cert: ./certs/fullchain.pem
  key: ./certs/key.pem
```

**`cert`**: `string`

Required PEM certificate chain path (relative to YAML directory).

**`key`**: `string`

Required PEM private key path (relative to YAML directory).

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

Supports TCP `CONNECT` and `UDP ASSOCIATE`. Handshake timeout `30s`; max `64` UDP target sessions per control connection; `60s` idle timeout.

**`users`**: \[[UserObject](#userobject)\]

Optional RFC 1929 auth list (`username` and `password` must be `1..=255` bytes).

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

Detects SOCKS5 on first byte `0x05`; otherwise handles HTTP/1.1.

**`users`**: \[[UserObject](#userobject)\]

Optional auth list (`username` excludes `:` and is `1..=255` bytes).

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

Linux / Android only (`IP_TRANSPARENT` / `IPV6_TRANSPARENT` and `IP_RECVORIGDSTADDR`). Requires `CAP_NET_ADMIN`.

> Note: Maintain matching `ip rule`, `ip route local 0.0.0.0/0 dev lo`, and `nftables` `tproxy` rules externally while bypassing `routing-mark`.

**`enable-tcp`**: `bool`

Default `true`. At least one of `enable-tcp` or `enable-udp` must be enabled.

**`enable-udp`**: `bool`

Default `true`. Reply sockets automatically apply `SO_MARK` (pool limit `256`).

**`max-udp-sessions`**: `usize`

Default `2048` (`>= 1`).

**`enable-endpoint-independent-nat`**: `bool`

Default `false`. Enables Fullcone NAT for direct-IP UDP sessions.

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

`ss` is SIP004 AEAD and `ss2022` is SIP022. Both share the same fields; only `cipher` values and the `password` format differ. Protocol details: [Shadowsocks](/docs/protocols/shadowsocks/).

**`cipher`**: `string`

Required.

- `ss`: standard `aes-128-gcm` | `aes-256-gcm` | `chacha20-ietf-poly1305`; Calibox-only `none` | `plain` | `chacha8-lite` | `chacha8-ietf-poly1305` | `chacha12-ietf-poly1305`.
- `ss2022`: standard `2022-blake3-aes-128-gcm` (16B key) | `2022-blake3-aes-256-gcm` (32B) | `2022-blake3-chacha20-poly1305` (32B); Calibox-only `2022-blake3-none` | `2022-blake3-chacha8-lite` | `2022-blake3-chacha8-poly1305` | `2022-blake3-chacha12-poly1305` (16B or 32B).

> Note: Calibox-only suites are not compatible with standard clients and only work between two Calibox endpoints.

**`password`**: `string`

Pre-shared password for `ss` (may be empty for `none` / `plain`); Base64 master key for `ss2022`, length must match `cipher`. Mutually exclusive with `user`.

**`user`**: `string` | `object`

Optional. References a top-level `users` entry. Mutually exclusive with `password`.

**`enable-udp`**: `bool`

Default `true`. Also listens on native UDP on the same port and accepts UoT (UDP-over-TCP).

**`enable-tfo`**: `bool`

Default `false`. Enables TCP Fast Open.

**`transport`**: [SsTransportObject](#sstransportobject)

Optional. Defaults to `tcp`.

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

Default `tcp`. Values:

- `tcp`: native TCP.
- `tcp-plug-obfs`: built-in simple-obfs. `config`: `mode` (`http` default | `tls`), `host`, `uri` (default `/`).
- `ws-plug-v2ray`: built-in v2ray-plugin. `config`: `mode` (always `websocket`), `host`, `path` (default `/`), `tls` (default `false`), `certificate`, `private-key` (required when `tls: true`).
- `tcp-plug-sip003`: external SIP003 plugin process. `config`: `plugin` (executable), `opts` (passed via `SS_PLUGIN_OPTIONS`). Does not support `interface-name`.
- `adtp-udp` | `adtp-ftcp-mimic` | `adtp-ftcp-tun`: carried over ADTP; see [ADTP](#adtp) for `config`.

**`config`**: `object` | `string`

Depends on `type`; plugin transports also accept a SIP003 semicolon string. Must be omitted for `tcp`.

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

Hysteria 2 (QUIC / HTTP3) inbound, listening on UDP. Protocol details: [Hysteria 2](/docs/protocols/hysteria2/).

**`users`**: `[object]`

Required, non-empty. Each item is an inline `auth: string` or a `user` reference to top-level `users`.

**`enable-udp`**: `bool`

Default `true`. Allows UDP relay over QUIC Datagrams.

**`udp-idle-timeout`**: `u64`

Default `60`. UDP session idle timeout in seconds (`2..=600`, `0` uses the default).

**`enable-zero-rtt`**: `bool`

Default `false`. Allows client 0-RTT: clients holding a session ticket may send auth and first-packet data with the `ClientHello`.

**`hop-ports`**: `string`

Optional. Extra listening ports for port hopping, e.g. `'20000-20010'`, up to `256` sockets.

**`tls`**: [Hy2TlsObject](#hy2tlsobject)

Required. Server certificates.

**`security`**: [Hy2SecurityObject](#hy2securityobject)

Default `{ type: none }`. Obfuscation or masquerade.

**`quic`**: [QuicObject](#quicobject)

Optional. QUIC congestion control and window settings.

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

Required, non-empty. Each item provides `cert-file` / `cert` (inline PEM lines) and `key-file` / `key`, plus optional `server-names` (defaults to the certificate SAN / CN). Matching order: exact name > single-level wildcard > first item.

**`alpn`**: `[string]`

Default `[h3]`.

**`client-ca-file` / `client-ca`**: `string` / `[string]`

Optional, pick one. Enables mTLS client certificate verification.

### Hy2SecurityObject

```yaml
security:
  type: obfs
  config:
    type: salamander
    password: '<obfs password>'
```

**`type`**: `string`

`none` (default) | `obfs` | `masque`.

- `obfs`: `config.type` is always `salamander`; `config.password` is `4..=4096` bytes; optional `max-packet-size` (`1208..=65507`). The client must match.
- `masque`: unauthenticated HTTP/3 requests get a decoy response. `config.type`:
  - `'404'`: always 404.
  - `string`: fixed text, with `status-code` (default `200`), `headers`, `content`.
  - `file`: serve a static directory, with `dir`.
  - `proxy`: reverse proxy to an upstream, with `url` (`http://` / `https://` / `unix:`), `enable-rewrite-host`, `enable-x-forwarded`, `disable-cert-verify`.

### QuicObject

```yaml
quic:
  congestion: bbr
  bbr-profile: standard
  max-idle-timeout: 30
  keep-alive-period: 10
```

**`congestion`**: `string`

Default `bbr`. `bbr` | `cubic` | `reno` | `brutal` | `force-brutal`.

**`bbr-profile`**: `string`

Default `standard`. Only for `bbr`: `standard` | `aggressive` | `conservative`.

**`brutal`**: `object`

Only for `brutal` / `force-brutal`. `up`, `down` (e.g. `64 Mbps`), `disable-loss-compensation` (default `false`). `force-brutal` requires `up`.

**`cwnd`**: `u32`

Optional. Initial congestion window in packets (`4..=20000`); cannot be combined with `brutal` / `force-brutal`.

**`udp-mtu`**: `u16`

Optional. `1200..=1452`; the upper bound drops by 8 with Salamander.

**`init-stream-receive-window` / `max-stream-receive-window` / `init-connection-receive-window` / `max-connection-receive-window`**: `u64`

Optional. Stream and connection receive windows in bytes (`0` uses the default, non-zero `>= 16384`).

**`max-idle-timeout`**: `u64`

Default `30`. Idle timeout in seconds (`4..=120`).

**`keep-alive-period`**: `u64`

Default `10`. Keep-alive interval in seconds (`2..=60`, `0` disables).

**`max-incoming-streams`**: `u64`

Default `128`. Max concurrent bidirectional streams opened by the peer.

**`disable-path-mtu-discovery` / `disable-gso`**: `bool`

Default `false`.

**`disable-chrome-parrot`**: `bool`

Must be `true` or omitted on the server; Chrome fingerprinting is client-only.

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

VLESS inbound with DirTLS, standard REALITY, TLS, WS, WSS, XHTTP, raw TCP, and ADTP transports. Protocol details: [VLESS / DirTLS](/docs/protocols/dirtls/).

**`users`**: `[object]`

Required, non-empty. Each item is a `uuid` or a `user` reference; optional `transconf-override` overrides `flow` and `vision-seed` per user (REALITY transports only).

**`decryption`**: `string`

Default `none`. Or `mlkem768x25519plus.<native|xorpub|random>....` post-quantum inner encryption, which bypasses DirTLS splicing and `splice(2)`.

**`enable-udp`**: `bool`

Default `true`. Allows UDP over XUDP.

**`enable-tfo`**: `bool`

Default `false`.

**`transport`**: [VlessServerTransportObject](#vlessservertransportobject)

Optional. Defaults to raw `tcp`.

### VlessServerTransportObject

**`type`**: `string`

- `dirtls-reality-vision`: REALITY + DirTLS splicing + Vision; requires `splice-secret`.
- `reality-vision`: standard Xray REALITY + Vision; `splice-secret` must be removed.
- `tls` / `ws` / `wss` / `xhttp` / `tcp`: standard transports.
- `adtp-udp` / `adtp-ftcp-mimic` / `adtp-ftcp-tun`: see [ADTP](#adtp).

**`config`**: [RealityServerObject](#realityserverobject) | `object`

Depends on `type`:

- `tls`: same as [Hy2TlsObject](#hy2tlsobject).
- `ws`: `path` (default `/`), `headers`, `max-early-data` (`1..=65536`), `early-data-header-name`.
- `wss`: `ws` fields plus required `tls`.
- `xhttp`: `host`, `path`, `mode` (`auto` | `packet-up` | `stream-up` | `stream-one`), `x-padding-*`, `session-id-*`, `sc-*`, `h2-params`, optional `tls` (plain h2c when omitted, suitable behind a reverse proxy). Fields align with Xray `xhttpSettings`.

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

Required, pick one. Allowed borrowed SNIs.

**`target`**: `string`

Required. Fallback and certificate template target (`host:port`, local port, or Unix socket).

**`private-key`**: `string`

Required. X25519 private key (Base64URL).

**`splice-secret`**: `string`

Required for `dirtls-reality-vision`; must be omitted for `reality-vision`.

**`short-id` / `short-ids`**: `string` / `[string]`

Pick one. Even-length hex, `0..=16` chars, up to `16` items.

**`flow`**: `string`

Optional, only `xtls-rprx-vision`.

**`mldsa65-seed`**: `string`

Optional. 32-byte ML-DSA-65 seed (Base64URL), must differ from `private-key`.

**`max-time-diff`**: `u64`

Optional. Max client timestamp skew (ms).

**`ver-limit`**: `{ enable, min, max }`

Optional. Client version gate; failing clients fall back to `target`.

**`xver`**: `u8`

Default `0`. PROXY protocol version when falling back to `target`: `0` | `1` | `2`.

**`fallbacks`**: `[object]`

Optional. Fallback targets matched by `name` (SNI) / `alpn` / `path`, with `dest`, `xver`, and optional `rxcap` / `txcap` rate limits (`after`, `rate`, `burst-rate`).

**`vision-seed`**: [VisionSeedObject](#visionseedobject)

Optional. `dirtls-reality-vision` only.

**`tcp-congestion`**: [TcpCongestionObject](#tcpcongestionobject)

Optional. Per-connection TCP congestion control (supported on both `dirtls-reality-vision` and `reality-vision`): omitted defaults to `algorithm: bbr` on `dirtls-reality-vision` and keeps the OS default on `reality-vision`.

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

Customizes padding length and timing during the Vision handshake phase. Must be placed under `transport.config` or `users[].transconf-override`.

**`packets`**: `u8`

Number of packets in the padding phase (max `64`).

**`regular-min` / `regular-max`**: `u16`

Random padding range for regular packets (max `2048`; `regular-max` defaults to `256`).

**`long-min` / `long-max`**: `u16`

Random padding range for long packets (max `2048`; `long-max` defaults to `512`).

**`delay-min-ms` / `delay-max-ms`**: `u16`

Random delay range (max `100` ms).

**`interval-ms`**: `u16`

Interval between fragments (max `100` ms).

**`scheme`**: `[string]`

Per-packet frame sizes: `'<index>=<len>'`, `'<index>=<min>-<max>'`; `'stop=<N>'` sets the stop packet count.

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

Applies only to the current TCP socket (never mutates global `sysctl`) and is independent on each side. See `tools/tcp-cc/README.md` for building, loading, and runtime tuning.

**`algorithm`**: `string`

`bbr` (default on `dirtls-reality-vision`) | `brutal` | `system` (disables overrides; accepts no other fields).

**`prefer`**: `string`

Default `ebpf` (eBPF first, fall back to kernel) | `kernel` (kernel first, fall back to eBPF). Keeps OS default when neither is available:

| `algorithm` | `prefer: ebpf` | `prefer: kernel` |
| --- | :---: | :---: |
| `bbr` | `cb_bbr*` → `bbr` | `bbr` → `cb_bbr*` |
| `brutal` | `cb_brutal` → `brutal` | `brutal` → `cb_brutal` |

**`bbr-profile`**: `string`

Default `standard`, `algorithm: bbr` only: `conservative` | `standard` | `aggressive` | `insane` (kernel `bbr` ignores profiles).

| Profile | TCP name | Startup pacing / cwnd | Stall rounds | Send warm cap (pkts) | RX-only warm cap (pkts) | Warm pacing / BDP | Max warm rounds |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `conservative` | `cb_bbr_cons` | `2.25 / 2` | `2` | `96` | `16` | `75% / 75%` | `3` |
| `standard` | `cb_bbr` | `2.77 / 2` | `3` | `384` | `32` | `100% / 100%` | `4` |
| `aggressive` | `cb_bbr_aggr` | `3.5 / 2.5` | `4` | `1536` | `64` | `100% / 100%` | `6` |
| `insane` | `cb_bbr_insane` | `5 / 3` | `5` | No profile cap | `96` | `125% / 125%` | `8` |

**`warm-start`**: `bool`

Default `true`, `algorithm: bbr` + eBPF only. Enables learned peak warm start keyed by `(scope, net_gen, peer IP)`.

**`brutal-rate`**: `string` | `u64`

Required for `algorithm: brutal`. Target sending rate in `500 Kbps..=1 Tbps`.

**`brutal-cwnd-gain`**: `f64`

Default `2.0`, optional for `algorithm: brutal`. Window gain in `0.5..=8.0`.

**`bbr-overrides`**: `object`

Optional, `algorithm: bbr` + eBPF only. Per-socket snapshot overrides: omitted keys keep the selected `bbr-profile` default, explicit `0` applies; never mutates the shared profile table and is unaffected by later `ctl.py set` calls (unknown or duplicate keys error). Gain multipliers cap at `16`, round to `1/256`, and must remain `> 0` except `extra-acked-gain`.

| Group | Keys | Bounds / Notes |
| --- | --- | --- |
| Gains (8) | `startup-pacing-gain`, `startup-cwnd-gain`, `drain-gain`, `cwnd-gain`, `probe-up-gain`, `probe-down-gain`, `full-bw-thresh` | `0 < gain <= 16` (rounded `> 0`) |
| Gain | `extra-acked-gain` | `0 <= gain <= 16` (rounded `0` allowed) |
| Model thresholds (6) | `full-bw-cnt` | `1..=255` (consecutive non-growing rounds) |
| | `startup-loss-pct`, `loss-thresh-pct` | `0..=100` (loss trigger percent) |
| | `min-rtt-win-ms` | `1..=3600000` (min-RTT filter window ms) |
| | `probe-rtt-ms` | `0..=60000` (ProbeRTT duration ms) |
| | `cwnd-min-target` | `1..=65535` (minimum cwnd packets) |
| Warm start (6) | `warm-cwnd-cap` | `0..=4294967295` (send-history cap pkts; `0` removes profile cap) |
| | `warm-rx-cwnd-cap` | `0..=4294967295` (RX-only cap pkts; `0` disables expansion) |
| | `warm-pacing-pct`, `warm-bdp-pct` | `0..=1000` (warm-start pacing / BDP percent) |
| | `warm-rounds` | `0..=255` (max warm-start rounds) |
| | `downgrade-pct` | `0..=100` (peak downgrade delivery ratio percent) |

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

ADTP is not a standalone inbound type; it is a `transport` for `ss` / `ss2022` / `vless`. This section covers the server-side `transport.config`. Protocol details: [ADTP](/docs/protocols/adtp/).

**`transport.type`**: `string`

- `adtp-udp`: plain UDP, no privileges required.
- `adtp-ftcp-mimic`: eBPF TCX/XDP Fake-TCP; requires `CAP_BPF` + `CAP_NET_ADMIN`, Linux 5.10+.
- `adtp-ftcp-tun`: user-space TUN + `nf_tables` NAT Fake-TCP; requires `CAP_NET_ADMIN`.

**`cipher`**: `string`

Default `none` (avoids double encryption when the upper layer is already encrypted). `auto` | `auto-fast` | `chacha20-poly1305` | `aes-128-gcm` | `chacha8-poly1305` | `chacha12-poly1305` | `chacha8-lite`.

**`psks`**: `[string]`

32-byte pre-shared keys (64 hex chars or Base64). At least one when `cipher` is not `none`; optional with `none` for handshake authentication.

**`mode`**: `string`

Default `fec`. `fec` (forward error correction) | `retransmit` (retransmission only).

**`dial`**: `i8`

Default `0`. `-100..=100`, non-zero only in `fec` mode: `< 0` lowers residual loss, `> 0` favors throughput.

**`startup`**: `string`

Default `normal`. Per-sender local startup preset (no wire negotiation: client controls upload, server controls download): `conservative` | `normal` | `aggressive` | `insane`. Non-default presets require `fec` or `retransmit` with `auto`/`bbr3` and `ml-startup: false`.

| Preset | Initial `cwnd` | Initial `pacing` | Growth per 4B ACKed | Send warm cap |
| --- | :---: | :---: | :---: | :---: |
| `conservative` | `12 KiB` | `32 MiB/s` | `50%` | `128 KiB` |
| `normal` | `24 KiB` | `64 MiB/s` | `175%` | `512 KiB` |
| `aggressive` | `48 KiB` | `128 MiB/s` | `250%` | `2 MiB` |
| `insane` | `96 KiB` | `256 MiB/s` | `400%` | Transport cap |

**`startup-overrides`**: `object`

Optional, **22** fields total. Per-sender startup parameter overrides (requires `auto`/`bbr3` and `ml-startup: false`; omitted fields keep the `startup` preset, unknown keys error, `warm-cap-kib` must cover the final initial cwnd):

- **Common (5, FEC & Retransmit)**: `initial-cwnd-kib` (`6..=1024`), `initial-pacing-mib-s` (`1..=1024`), `ack-growth-percent` (`1..=800`), `warm-cap-kib` (`6..=32768`), `probe-limit-percent` (`0..=400`, `0` disables).
- **`mode: fec` only (8)**: `fec-warm-percent` (`1..=100`), `fec-reopen-percent` (`100..=400`), `fec-slow-percent` (`1..=100`), `fec-slow-delay-us` (`1..=15000`), `fec-max-rounds` (`1..=64`), `fec-validation-rounds` (`1..=8`), `fec-validation-growth-percent` (`0..=100`), `fec-validation-cap-percent` (`100..=200`).
- **`mode: retransmit` only (9)**: `retx-warm-percent` (`1..=100`), `retx-warm-bdp-percent` (`1..=200`), `retx-warm-cap-mb-s` (`1..=1024`), `retx-pacing-gain-percent` (`100..=800`), `retx-cwnd-gain-percent` (`100..=800`), `retx-progress-percent` (`101..=200`), `retx-stall-rounds` (`1..=32`), `retx-flight-limit-percent` (`0..=800`, `0` adds no cap), `retx-early-brake` (`bool`).

**`fec`**: `object`

Optional, `fec` mode only. `codec` (`rlc-gf256` default | `rs-block` | `xor-tail` | `none`), `policy` (`auto` default | `fixed` | `off`), `max-window` (`1..=64`, default `32`), `fixed-redundancy-bps` (default `2000`), `fixed-k` / `fixed-m` (`rs-block` + `fixed`).

**`congestion`**: `object`

Optional, `retransmit` mode only. `algo` (`auto` default | `bbr3` | `copa` | `brutal-guarded` | `brutal`), `warm-start` (default `true`, local send-history warm start), `rx-warm-start` (default `true`, reverse receive-history warm-start hint), `ml-startup` (default `false`, ML dynamic startup tier selection, `auto`/`bbr3` only; disables `startup-overrides`), `up-bps`, `down-bps`, `guard-delay-ms` (`1..=5000`, default `45`).

**`mtu`**: `{ initial, max }`

Default `{ initial: 1380, max: 1460 }`.

**`allow-zero-rtt`**: `bool`

Default `true`. Accepts client 0-RTT first packets.

**`replay-window-ms` / `replay-cache-capacity`**: `u64`

Default `30000` / `65536`. Handshake anti-replay window and cache size.

**`allow-udp-fallback`**: `bool`

Default `false`. `adtp-ftcp-*` only: also accepts native `adtp-udp` packets on the same port.

**`ebpf-iface` / `ebpf-object`**: `string`

Optional, `adtp-ftcp-mimic` only. Attach interface (auto-detected from routes when omitted) and eBPF object (default `built-in`).

**`tun-name` / `tun-ip`**: `string`

Optional, `adtp-ftcp-tun` only. Dedicated TUN name and point-to-point CIDR (auto-assigned `100.127.x.1/30` when omitted).

**`max-streams`**: `u32`

Default `256`. Max concurrent streams per connection.

**`max-datagram-size`**: `u16`

Default `1200`.

**`keepalive-interval-sec` / `idle-timeout-sec`**: `u64`

Default `15` / `120`.

**`path-cache-capacity` / `path-cache-ttl-secs`**: `u64`

Default `256` / `1800`. Per-peer-IP path profile cache (FEC profiles expire by TTL).

**`algo-switch-caps`**: `u8`

Default `7`. Dynamic algorithm negotiation capability bitmask.

**`supported-versions`**: `[u16]`

Default `[1]`. Allowed ADTP protocol versions for negotiation.

**`perf`**: `object`

Optional. Per-node overrides for window and pool settings derived from the global `perf`.
